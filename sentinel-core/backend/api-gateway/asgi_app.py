"""FastAPI application for the API gateway."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import os
import re
import socket
import struct
import threading
import time
from collections import Counter
from collections.abc import Iterator
from contextlib import asynccontextmanager
from functools import lru_cache

import anyio
import anyio.to_thread
import requests
from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address
from starlette.types import Receive, Scope, Send

import alert_store
import chain_store
import expected_store
import gateway_core as core
import optional_services


# What blocks runs in threads. Each open live view of the console holds one all the
# time, so those have threads of their own and cannot use up the others.
_THREADS = 100
_STREAMS = 60
_STREAMS_EACH = 10
_streams: Counter[object] = Counter()  # user -> live views open
_streams_lock = threading.Lock()


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    anyio.to_thread.current_default_thread_limiter().total_tokens = _THREADS
    yield


asgi = FastAPI(title="SENTINEL API Gateway", lifespan=_lifespan)
_COPILOT_PATHS = {
    "ask": "/copilot/ask",
    "confirm": "/copilot/confirm",
    "propose": "/copilot/propose",
    "summarize": "/copilot/summarize",
}
# Read-only copilot paths reachable over GET (the auto-triage approval queue).
_COPILOT_GET_PATHS = {
    "proposals": "/copilot/proposals",
}
asgi.add_middleware(
    CORSMiddleware,
    allow_origins=core._load_cors_origins(),
    allow_methods=["*"],
    allow_headers=["*"],
)


_proxy_cache: dict[str, tuple[float, set[str]]] = {}


def _trusted_proxies() -> set[str]:
    """Addresses whose X-Forwarded-For is believed. None unless configured.

    GATEWAY_TRUSTED_PROXIES lists names or addresses. Names are looked up again
    every few seconds, since a container's address changes when it is replaced.
    """
    names = os.environ.get("GATEWAY_TRUSTED_PROXIES", "")
    cached = _proxy_cache.get(names)
    if cached and time.monotonic() < cached[0]:
        return cached[1]
    found: set[str] = set()
    for position, name in enumerate((n.strip() for n in names.split(",")), 1):
        if not name:
            continue
        try:
            found.update(str(i[4][0]) for i in socket.getaddrinfo(name, None))
        except OSError:
            core.logger.warning(
                "entry %d of GATEWAY_TRUSTED_PROXIES cannot be resolved", position
            )
    _proxy_cache[names] = (time.monotonic() + 10, found)
    return found


@lru_cache(maxsize=1)
def _bridge_address() -> str | None:
    """This container's default gateway. Docker shows it as the source of every
    connection made through a port published on the host's loopback."""
    try:
        with open("/proc/net/route", encoding="ascii") as routes:
            for line in routes:
                fields = line.split()
                if len(fields) > 2 and fields[1] == "00000000":
                    return socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
    except (OSError, ValueError) as exc:
        # Not Linux, or no route. Then no address is known to be the bridge.
        core.logger.debug("no default gateway found: %r", exc)
    return None


def _client(request: Request) -> tuple[str, bool]:
    """The client's address, and whether others may be behind it too.

    A forwarded address counts only when a trusted proxy sent it, and then only
    the last one, which that proxy added itself. The rest is the client's word.
    """
    address = get_remote_address(request)
    proxies = _trusted_proxies()
    if address in proxies:
        chain = ",".join(request.headers.getlist("x-forwarded-for")).split(",")
        try:
            address = str(ipaddress.ip_address(chain[-1].strip()))
        except ValueError:
            return address, True
    return address, address in proxies or address == _bridge_address()


def _client_address(request: Request) -> str:
    return _client(request)[0]


def _client_key(request: Request) -> str:
    """One allowance per signed-in session. Many can share one address, so the
    address alone would be shared."""
    token = request.headers.get("authorization")
    if token:
        return "session:" + hashlib.sha256(token.encode()).hexdigest()[:32]
    return _client_address(request)


# Per route and session. An open console polls several routes every few seconds.
limiter = Limiter(
    key_func=_client_key,
    default_limits=[os.environ.get("GATEWAY_RATE_LIMIT", "300/minute")],
    storage_uri=core.CONFIG["REDIS_URL"],
)
asgi.state.limiter = limiter
asgi.add_middleware(SlowAPIMiddleware)


@asgi.middleware("http")
async def request_metrics(request: Request, call_next):
    """Record request counts and response duration for the ASGI runtime."""
    started_at = time.time()
    await run_in_threadpool(core.record_request, request.url.path, request.method)
    response = await call_next(request)
    duration = time.time() - started_at
    response.headers["X-Response-Time"] = f"{duration:.3f}s"
    core.logger.info(
        "%s %s - %s - %.3fs",
        request.method,
        request.url.path,
        response.status_code,
        duration,
    )
    return response


@asgi.exception_handler(RateLimitExceeded)
async def rate_limit_handler(
    _request: Request, _exc: RateLimitExceeded
) -> JSONResponse:
    return JSONResponse(
        {
            "error": "Rate limit exceeded",
            "message": "Too many requests. Please try again later.",
        },
        status_code=429,
    )


@asgi.exception_handler(404)
async def not_found(request: Request, _exc: object) -> JSONResponse:
    return JSONResponse(
        {
            "error": "Endpoint not found",
            "message": f"The requested endpoint {request.url.path} does not exist",
        },
        status_code=404,
    )


def _too_many_bad_tokens(request: Request) -> bool:
    """Sessions are limited by token, so invented tokens are counted by address.
    Otherwise a new one per request would never reach any limit."""
    return _count("bad_tokens", _client_address(request)) > 120


def _count(what: str, client: str) -> int:
    """Add one to this minute's count for a client and return it."""
    return _add_to(f"gateway:{what}:{client}:{int(time.time() // 60)}")


def _add_to(key: str) -> int:
    count = core.redis_client.incr(key)
    core.redis_client.expire(key, 120)
    return int(count)


_SSO_COOKIE = "sentinel_sso"  # set by auth-service
_AUTH_REQUESTS_PER_MINUTE = 300
_FAILED_SIGN_INS_PER_MINUTE = 60


async def _admit(request: Request) -> str | None:
    """Whether to pass this client's request on to the auth service. If so, it counts
    as a failed sign-in, under the key returned, until ``_settle`` says otherwise. So
    many at the same moment cannot all pass before the first has failed.

    Only the gateway knows who is asking: auth-service sees everyone at the
    gateway's address, and there limits each account instead. An address that
    many share is never refused, or one of them could keep the others out.
    """
    client, shared = _client(request)
    if (
        not shared
        and await run_in_threadpool(_count, "auth", client) > _AUTH_REQUESTS_PER_MINUTE
    ):
        return None
    key = f"gateway:auth_failed:{client}:{int(time.time() // 60)}"
    if await run_in_threadpool(_add_to, key) <= _FAILED_SIGN_INS_PER_MINUTE:
        return key
    core.logger.warning(
        "over %d failed sign-ins this minute from %s",
        _FAILED_SIGN_INS_PER_MINUTE,
        client,
    )
    if shared:
        await asyncio.sleep(2)
        return key
    await run_in_threadpool(core.redis_client.decr, key)
    return None


async def _settle(key: str, failed: bool) -> None:
    if not failed:
        await run_in_threadpool(core.redis_client.decr, key)


def require_current_user(
    request: Request, *, allow_query_token: bool = False
) -> dict[str, object] | JSONResponse:
    """Resolve the authenticated user using gateway token semantics.

    SEC-09: a JWT in ``?token=`` leaks via access logs, the Referer header, and
    proxy caches, so query-param tokens are honored only when
    ``allow_query_token`` is set. That opt-in is used solely by the SSE stream
    routes, where the browser ``EventSource`` API cannot send an Authorization
    header.
    """
    auth_header = request.headers.get("authorization")
    token = None
    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1]
    elif allow_query_token and request.query_params.get("token"):
        token = request.query_params.get("token")
    if not token:
        return JSONResponse({"error": "Authorization token required"}, status_code=401)

    try:
        response = requests.post(
            f"{core.CONFIG['AUTH_SERVICE_URL']}/api/v1/auth/verify",
            headers={"Authorization": f"Bearer {token}"},
            timeout=5,
        )
        if response.status_code != 200:
            if _too_many_bad_tokens(request):
                return JSONResponse({"error": "Rate limit exceeded"}, status_code=429)
            return JSONResponse({"error": "Invalid token"}, status_code=401)
        user_info = response.json()
        request.state.verified_token = token
        return dict(user_info["user"])
    except requests.exceptions.RequestException:
        return JSONResponse(
            {"error": "Authentication service unavailable"}, status_code=503
        )


def require_role(
    request: Request, *allowed_roles: str
) -> dict[str, object] | JSONResponse:
    """Resolve an authenticated user and require one of these roles."""
    current_user = require_current_user(request)
    if isinstance(current_user, JSONResponse):
        return current_user
    if current_user.get("role") not in allowed_roles:
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    return current_user


@lru_cache(maxsize=1)
def _stream_threads() -> anyio.CapacityLimiter:
    return anyio.CapacityLimiter(_STREAMS)


def _next_frame(frames: Iterator[str]) -> str | None:
    try:
        return next(frames, None)
    except GeneratorExit:  # ended from within
        return None


async def _asgi_sse_stream(channel: str, heartbeat_type: str):
    """What a live view shows, read in a thread kept for such views."""
    frames = core._sse_pubsub_stream(channel, heartbeat_type)
    try:
        while True:
            frame = await anyio.to_thread.run_sync(
                _next_frame, frames, limiter=_stream_threads()
            )
            if frame is None:
                return
            yield frame
    finally:
        # Nothing may be awaited here: whoever ends this may not be who ran it.
        threading.Thread(target=frames.close, daemon=True).start()


class _LiveView(StreamingResponse):
    """Gives its place back when it ends, also if it never got to send anything."""

    user: object = None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            with _streams_lock:
                _streams[self.user] -= 1
                if not _streams[self.user]:
                    del _streams[self.user]


def _live_view(
    current_user: dict[str, object], channel: str, heartbeat_type: str
) -> JSONResponse | StreamingResponse:
    user = current_user.get("id")
    view = _LiveView(
        _asgi_sse_stream(channel, heartbeat_type),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
    view.user = user
    with _streams_lock:
        if _streams[user] < _STREAMS_EACH and _streams.total() < _STREAMS:
            _streams[user] += 1
            return view
    return JSONResponse({"error": "Too many live views are open"}, status_code=429)


def _forward_auth_headers(request: Request) -> dict[str, str]:
    """Return the verified bearer token for downstream requests."""
    auth_header = request.headers.get("Authorization")
    if auth_header:
        return {"Authorization": auth_header}
    verified_token = getattr(request.state, "verified_token", None)
    if verified_token:
        return {"Authorization": f"Bearer {verified_token}"}
    return {}


async def _proxy_to(
    base_url: str,
    path_suffix: str,
    request: Request,
    current_user: dict[str, object] | None = None,
    body: object | None = None,
) -> Response:
    """Forward an ASGI request using the gateway proxy semantics.

    ``body`` replaces what the client sent, for a POST.
    """
    suffix = path_suffix.strip("/")
    if not core._PROXY_SUFFIX_RE.fullmatch(suffix):
        return JSONResponse({"error": "Invalid proxy path"}, status_code=400)

    clean_suffix = "/".join(token for token in suffix.split("/") if token)
    url = base_url.rstrip("/") + "/" + clean_suffix
    headers = _forward_auth_headers(request)
    if current_user and current_user.get("tenant_id"):
        headers["X-Tenant-ID"] = str(current_user["tenant_id"])

    params = dict(request.query_params)
    params.pop("token", None)
    try:
        if request.method == "GET":
            response = await run_in_threadpool(
                requests.get, url, headers=headers, params=params, timeout=30
            )
        elif request.method == "POST":
            response = await run_in_threadpool(
                requests.post,
                url,
                headers=headers,
                json=await _json_body(request) if body is None else body,
                params=params,
                timeout=30,
            )
        elif request.method == "PUT":
            response = await run_in_threadpool(
                requests.put,
                url,
                headers=headers,
                json=await _json_body(request),
                timeout=30,
            )
        elif request.method == "DELETE":
            response = await run_in_threadpool(
                requests.delete, url, headers=headers, timeout=30
            )
        else:
            return JSONResponse({"error": "Method not allowed"}, status_code=405)
        if not response.content:
            return Response(status_code=response.status_code)
        return JSONResponse(response.json(), status_code=response.status_code)
    except requests.exceptions.RequestException:
        return JSONResponse({"error": "Backend service unavailable"}, status_code=503)


async def _json_body(request: Request) -> object | None:
    try:
        return await request.json()
    except Exception:
        return None


async def _validate_json_request(
    request: Request,
    required_fields: list[str] | None = None,
) -> JSONResponse | dict[str, object]:
    content_type = request.headers.get("content-type", "").split(";", 1)[0]
    if content_type != "application/json":
        return JSONResponse(
            {"error": "Content-Type must be application/json"}, status_code=400
        )

    data = await _json_body(request)
    if not isinstance(data, dict):
        return JSONResponse(
            {"error": "Content-Type must be application/json"}, status_code=400
        )

    if required_fields:
        missing = [field for field in required_fields if field not in data]
        if missing:
            return JSONResponse(
                {"error": f"Missing required fields: {', '.join(missing)}"},
                status_code=400,
            )
    return data


@asgi.get("/health")
def health_check() -> dict[str, object]:
    """Health check endpoint for the gateway."""
    return {
        "status": "healthy",
        "timestamp": time.time(),
        "request_stats": core.get_request_stats(),
    }


@asgi.get("/readyz")
def readyz() -> dict[str, str]:
    """Readiness probe for the ASGI runtime."""
    return {"status": "ready"}


@asgi.post("/api/v1/auth/verify")
def auth_verify(request: Request) -> JSONResponse:
    """Verify authentication token through the auth service."""
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    try:
        response = requests.post(
            f"{core.CONFIG['AUTH_SERVICE_URL']}/api/v1/auth/verify",
            headers={"Authorization": f"Bearer {token}"},
            timeout=5,
        )
        return JSONResponse(response.json(), status_code=response.status_code)
    except requests.exceptions.RequestException:
        return JSONResponse({"error": "Auth service unavailable"}, status_code=503)


@asgi.api_route(
    "/api/v1/auth/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE"],
)
@limiter.exempt  # limited by _admit
async def auth_proxy(path: str, request: Request) -> Response:
    """Proxy authentication requests to auth service."""
    if path.startswith("/") or not core._AUTH_PATH_RE.fullmatch(path):
        return JSONResponse({"error": "Invalid path"}, status_code=400)
    attempt = await _admit(request)
    if attempt is None:
        return JSONResponse(
            {"error": "Too many attempts. Please try again later."}, status_code=429
        )

    auth_url = f"{core.CONFIG['AUTH_SERVICE_URL']}/api/v1/auth/{path}"
    headers = {}
    auth_header = request.headers.get("Authorization")
    if auth_header:
        headers["Authorization"] = auth_header
    # Ties an SSO login to the browser that began it. No other cookie is used.
    sso_cookie = request.cookies.get(_SSO_COOKIE, "")
    if re.fullmatch(r"[A-Za-z0-9_-]{1,128}", sso_cookie):
        headers["Cookie"] = f"{_SSO_COOKIE}={sso_cookie}"

    failed = False
    try:
        if request.method == "GET":
            params = dict(request.query_params)
            params.pop("token", None)
            response = await run_in_threadpool(
                requests.get, auth_url, params=params, headers=headers, timeout=30
            )
        elif request.method == "POST":
            # The body is optional: logging out has none.
            response = await run_in_threadpool(
                requests.post,
                auth_url,
                json=await _json_body(request),
                headers=headers,
                timeout=30,
            )
        elif request.method == "PUT":
            response = await run_in_threadpool(
                requests.put,
                auth_url,
                json=await _json_body(request),
                headers=headers,
                timeout=30,
            )
        else:
            response = await run_in_threadpool(
                requests.delete, auth_url, headers=headers, timeout=30
            )
        failed = response.status_code in (401, 403)
        if response.status_code == 429:  # comes as a page, not as JSON
            return JSONResponse({"error": "Rate limit exceeded"}, status_code=429)
        if not response.content:
            return Response(status_code=response.status_code)
        reply = JSONResponse(response.json(), status_code=response.status_code)
        cookie = response.headers.get("Set-Cookie")
        if isinstance(cookie, str) and cookie.startswith(f"{_SSO_COOKIE}="):
            reply.headers["Set-Cookie"] = cookie
        return reply
    except requests.exceptions.RequestException:
        return JSONResponse({"error": "Auth service unavailable"}, status_code=503)
    finally:
        with anyio.CancelScope(shield=True):
            await _settle(attempt, failed)


@asgi.get("/api/v1/threats")
def get_threats(request: Request) -> JSONResponse:
    """Get detected threats."""
    current_user = require_current_user(request)
    if isinstance(current_user, JSONResponse):
        return current_user

    params = dict(request.query_params)
    params.pop("token", None)
    try:
        response = requests.get(
            f"{core.CONFIG['DATA_COLLECTOR_URL']}/api/v1/threats",
            headers=_forward_auth_headers(request),
            params=params,
        )
        return JSONResponse(response.json(), status_code=response.status_code)
    except requests.exceptions.RequestException:
        return JSONResponse(
            {"error": "Data collector service unavailable"}, status_code=503
        )


@asgi.post("/api/v1/threats")
async def create_threat(request: Request) -> JSONResponse:
    """Create a new threat (manual entry)."""
    current_user = await run_in_threadpool(require_role, request, "admin")
    if isinstance(current_user, JSONResponse):
        return current_user

    try:
        response = await run_in_threadpool(
            requests.post,
            f"{core.CONFIG['DATA_COLLECTOR_URL']}/api/v1/threats",
            headers=_forward_auth_headers(request),
            json=await request.json(),
        )
        return JSONResponse(response.json(), status_code=response.status_code)
    except requests.exceptions.RequestException:
        return JSONResponse(
            {"error": "Data collector service unavailable"}, status_code=503
        )


@asgi.get("/api/v1/threats/{threat_id}")
async def get_threat(threat_id: int, request: Request) -> Response:
    """Get specific threat details."""
    current_user = await run_in_threadpool(require_current_user, request)
    if isinstance(current_user, JSONResponse):
        return current_user
    return await _proxy_to(
        core.CONFIG["DATA_COLLECTOR_URL"],
        f"/api/v1/threats/{threat_id}",
        request,
        current_user,
    )


@asgi.get("/api/v1/alerts")
def get_alerts(request: Request) -> JSONResponse:
    """Get system alerts."""
    current_user = require_current_user(request)
    if isinstance(current_user, JSONResponse):
        return current_user

    params = dict(request.query_params)
    params.pop("token", None)
    try:
        response = requests.get(
            f"{core.CONFIG['ALERT_SERVICE_URL']}/api/v1/alerts",
            headers=_forward_auth_headers(request),
            params=params,
        )
        return JSONResponse(response.json(), status_code=response.status_code)
    except requests.exceptions.RequestException:
        return JSONResponse({"error": "Alert service unavailable"}, status_code=503)


@asgi.post("/api/v1/alerts")
async def create_alert(request: Request) -> JSONResponse:
    """Create a new alert."""
    current_user = await run_in_threadpool(require_role, request, "admin")
    if isinstance(current_user, JSONResponse):
        return current_user

    try:
        response = await run_in_threadpool(
            requests.post,
            f"{core.CONFIG['ALERT_SERVICE_URL']}/api/v1/alerts",
            headers=_forward_auth_headers(request),
            json=await request.json(),
        )
        return JSONResponse(response.json(), status_code=response.status_code)
    except requests.exceptions.RequestException:
        return JSONResponse({"error": "Alert service unavailable"}, status_code=503)


@asgi.get("/api/v1/alerts/stats")
def get_alert_stats(request: Request) -> JSONResponse:
    """Proxy alert stats."""
    current_user = require_current_user(request)
    if isinstance(current_user, JSONResponse):
        return current_user

    try:
        response = requests.get(
            f"{core.CONFIG['ALERT_SERVICE_URL']}/api/v1/alerts/statistics",
            headers=_forward_auth_headers(request),
            params=dict(request.query_params),
        )
        return JSONResponse(response.json(), status_code=response.status_code)
    except requests.exceptions.RequestException:
        return JSONResponse({"error": "Alert service unavailable"}, status_code=503)


@asgi.get("/api/v1/alerts/{alert_id}")
async def get_alert(alert_id: int, request: Request) -> Response:
    """Get specific alert details."""
    current_user = await run_in_threadpool(require_current_user, request)
    if isinstance(current_user, JSONResponse):
        return current_user

    return await _proxy_to(
        core.CONFIG["ALERT_SERVICE_URL"],
        f"/api/v1/alerts/{alert_id}",
        request,
        current_user,
    )


@asgi.post("/api/v1/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: int, request: Request) -> Response:
    """Acknowledge an alert."""
    current_user = await run_in_threadpool(require_role, request, "admin")
    if isinstance(current_user, JSONResponse):
        return current_user

    return await _proxy_to(
        core.CONFIG["ALERT_SERVICE_URL"],
        f"/api/v1/alerts/{alert_id}/acknowledge",
        request,
        current_user,
    )


@asgi.post("/api/v1/alerts/{alert_id}/resolve")
async def resolve_alert(alert_id: int, request: Request) -> Response:
    """Resolve an alert."""
    current_user = await run_in_threadpool(require_role, request, "admin")
    if isinstance(current_user, JSONResponse):
        return current_user

    return await _proxy_to(
        core.CONFIG["ALERT_SERVICE_URL"],
        f"/api/v1/alerts/{alert_id}/resolve",
        request,
        current_user,
    )


@asgi.put("/api/v1/alerts/{alert_id}")
async def update_alert(alert_id: int, request: Request) -> Response:
    """Update alert status."""
    current_user = await run_in_threadpool(require_role, request, "admin")
    if isinstance(current_user, JSONResponse):
        return current_user

    return await _proxy_to(
        core.CONFIG["ALERT_SERVICE_URL"],
        f"/api/v1/alerts/{alert_id}",
        request,
        current_user,
    )


@asgi.get("/api/v1/stats")
@asgi.get("/api/v1/statistics")
def get_statistics(request: Request) -> JSONResponse:
    """Aggregate statistics. A figure that could not be read is null, not zero."""
    current_user = require_current_user(request)
    if isinstance(current_user, JSONResponse):
        return current_user

    try:
        downstream = core._fetch_downstream_stats()
        stats = {
            "requests": core.get_request_stats(),
            "threats_detected": downstream.get("threats_detected"),
            "alerts_total": downstream.get("alerts_total"),
            "alerts_by_severity": downstream.get("alerts_by_severity"),
            "alerts_by_status": downstream.get("alerts_by_status"),
            "policies_total": downstream.get("policies_total"),
            "policies_by_action": downstream.get("policies_by_action"),
            "system_health": "healthy",
            "timestamp": time.time(),
        }
        return JSONResponse(stats, status_code=200)
    except RuntimeError:
        return JSONResponse(
            {"error": "Statistics service misconfigured"}, status_code=503
        )
    except Exception:
        return JSONResponse({"error": "Statistics retrieval failed"}, status_code=500)


@asgi.get("/api/v1/stream/threats", response_model=None)
def stream_threats(request: Request) -> JSONResponse | StreamingResponse:
    """Stream real-time threat events via Redis pub/sub."""
    # EventSource cannot set headers, so SSE accepts ?token= (see SEC-09 note).
    current_user = require_current_user(request, allow_query_token=True)
    if isinstance(current_user, JSONResponse):
        return current_user
    return _live_view(current_user, core.SSE_CHANNEL_THREATS, "threat_heartbeat")


@asgi.get("/api/v1/stream/alerts", response_model=None)
def stream_alerts(request: Request) -> JSONResponse | StreamingResponse:
    """Stream real-time alert events via Redis pub/sub."""
    # EventSource cannot set headers, so SSE accepts ?token= (see SEC-09 note).
    current_user = require_current_user(request, allow_query_token=True)
    if isinstance(current_user, JSONResponse):
        return current_user
    return _live_view(current_user, core.SSE_CHANNEL_ALERTS, "alert_heartbeat")


@asgi.get("/api/v1/policies")
async def get_policies(request: Request) -> Response:
    current_user = await run_in_threadpool(require_current_user, request)
    if isinstance(current_user, JSONResponse):
        return current_user
    return await _proxy_to(
        core.CONFIG["POLICY_SERVICE_URL"],
        "/api/v1/policies",
        request,
        current_user,
    )


@asgi.get("/api/v1/policies/{policy_id}")
async def get_policy(policy_id: str, request: Request) -> Response:
    current_user = await run_in_threadpool(require_current_user, request)
    if isinstance(current_user, JSONResponse):
        return current_user
    return await _proxy_to(
        core.CONFIG["POLICY_SERVICE_URL"],
        f"/api/v1/policies/{policy_id}",
        request,
        current_user,
    )


@asgi.post("/api/v1/policies")
async def create_policy(request: Request) -> Response:
    current_user = await run_in_threadpool(require_role, request, "admin")
    if isinstance(current_user, JSONResponse):
        return current_user
    validation = await _validate_json_request(
        request, ["name", "action", "source", "destination"]
    )
    if isinstance(validation, JSONResponse):
        return validation
    return await _proxy_to(
        core.CONFIG["POLICY_SERVICE_URL"],
        "/api/v1/policies",
        request,
        current_user,
    )


@asgi.put("/api/v1/policies/{policy_id}")
async def update_policy(policy_id: str, request: Request) -> Response:
    current_user = await run_in_threadpool(require_role, request, "admin")
    if isinstance(current_user, JSONResponse):
        return current_user
    return await _proxy_to(
        core.CONFIG["POLICY_SERVICE_URL"],
        f"/api/v1/policies/{policy_id}",
        request,
        current_user,
    )


@asgi.delete("/api/v1/policies/{policy_id}")
async def delete_policy(policy_id: str, request: Request) -> Response:
    current_user = await run_in_threadpool(require_role, request, "admin")
    if isinstance(current_user, JSONResponse):
        return current_user
    return await _proxy_to(
        core.CONFIG["POLICY_SERVICE_URL"],
        f"/api/v1/policies/{policy_id}",
        request,
        current_user,
    )


@asgi.get("/api/v1/frameworks")
async def get_frameworks(request: Request) -> Response:
    current_user = await run_in_threadpool(require_current_user, request)
    if isinstance(current_user, JSONResponse):
        return current_user
    return await _proxy_to(
        core.CONFIG["COMPLIANCE_ENGINE_URL"],
        "/api/v1/frameworks",
        request,
        current_user,
    )


@asgi.get("/api/v1/frameworks/{framework_id}")
async def get_framework(framework_id: str, request: Request) -> Response:
    current_user = await run_in_threadpool(require_current_user, request)
    if isinstance(current_user, JSONResponse):
        return current_user
    return await _proxy_to(
        core.CONFIG["COMPLIANCE_ENGINE_URL"],
        f"/api/v1/frameworks/{framework_id}",
        request,
        current_user,
    )


@asgi.post("/api/v1/assess")
async def compliance_assess(request: Request) -> Response:
    return await _auth_proxy(
        request, core.CONFIG["COMPLIANCE_ENGINE_URL"], "/api/v1/assess"
    )


@asgi.post("/api/v1/gap-analysis")
async def compliance_gap_analysis(request: Request) -> Response:
    return await _auth_proxy(
        request,
        core.CONFIG["COMPLIANCE_ENGINE_URL"],
        "/api/v1/gap-analysis",
    )


@asgi.post("/api/v1/reports")
async def compliance_reports(request: Request) -> Response:
    return await _auth_proxy(
        request, core.CONFIG["COMPLIANCE_ENGINE_URL"], "/api/v1/reports"
    )


@asgi.get("/api/v1/reports/history")
async def compliance_reports_history(request: Request) -> Response:
    return await _auth_proxy(
        request,
        core.CONFIG["COMPLIANCE_ENGINE_URL"],
        "/api/v1/reports/history",
    )


@asgi.post("/api/v1/map-policy")
async def compliance_map_policy(request: Request) -> Response:
    return await _auth_proxy(
        request,
        core.CONFIG["COMPLIANCE_ENGINE_URL"],
        "/api/v1/map-policy",
    )


@asgi.post("/api/v1/explain/detection")
async def xai_explain_detection(request: Request) -> Response:
    return await _auth_proxy(
        request,
        core.CONFIG["XAI_SERVICE_URL"],
        "/api/v1/explain/detection",
    )


@asgi.post("/api/v1/explain/policy")
async def xai_explain_policy(request: Request) -> Response:
    return await _auth_proxy(
        request,
        core.CONFIG["XAI_SERVICE_URL"],
        "/api/v1/explain/policy",
    )


@asgi.get("/api/v1/audit-trail")
async def xai_audit_trail(request: Request) -> Response:
    return await _auth_proxy(
        request, core.CONFIG["XAI_SERVICE_URL"], "/api/v1/audit-trail"
    )


@asgi.post("/api/v1/report/compliance")
async def xai_report_compliance(request: Request) -> Response:
    return await _auth_proxy(
        request,
        core.CONFIG["XAI_SERVICE_URL"],
        "/api/v1/report/compliance",
    )


@asgi.get("/api/v1/xai/statistics")
async def xai_statistics(request: Request) -> Response:
    return await _auth_proxy(
        request, core.CONFIG["XAI_SERVICE_URL"], "/api/v1/statistics"
    )


@asgi.post("/api/v1/detect")
async def ai_detect(request: Request) -> Response:
    return await _auth_proxy(request, core.CONFIG["AI_ENGINE_URL"], "/api/v1/detect")


@asgi.post("/api/v1/detect/batch")
async def ai_detect_batch(request: Request) -> Response:
    return await _auth_proxy(
        request, core.CONFIG["AI_ENGINE_URL"], "/api/v1/detect/batch"
    )


@asgi.post("/api/v1/decide")
async def drl_decide(request: Request) -> Response:
    return await _auth_proxy(request, core.CONFIG["DRL_ENGINE_URL"], "/api/v1/decide")


@asgi.post("/api/v1/decide/batch")
async def drl_decide_batch(request: Request) -> Response:
    return await _auth_proxy(
        request, core.CONFIG["DRL_ENGINE_URL"], "/api/v1/decide/batch"
    )


@asgi.get("/api/v1/action-space")
async def drl_action_space(request: Request) -> Response:
    return await _auth_proxy(
        request, core.CONFIG["DRL_ENGINE_URL"], "/api/v1/action-space"
    )


@asgi.get("/api/v1/state-space")
async def drl_state_space(request: Request) -> Response:
    return await _auth_proxy(
        request, core.CONFIG["DRL_ENGINE_URL"], "/api/v1/state-space"
    )


@asgi.post("/api/v1/hardening/scan")
async def hardening_scan(request: Request) -> Response:
    return await _responder_proxy(
        request,
        core.CONFIG["HARDENING_SERVICE_URL"],
        "/scan",
    )


@asgi.get("/api/v1/hardening/posture")
async def hardening_posture(request: Request) -> Response:
    return await _auth_proxy(
        request,
        core.CONFIG["HARDENING_SERVICE_URL"],
        "/posture",
    )


@asgi.post("/api/v1/hardening/remediate/{check_id}")
async def hardening_remediate(check_id: str, request: Request) -> Response:
    # The service takes a list, and without one remediates every failed check.
    return await _role_proxy(
        request,
        core.CONFIG["HARDENING_SERVICE_URL"],
        "/harden",
        body={"check_ids": [check_id]},
    )


# HIDS events quote other users' command lines, so they are for responders too.
@asgi.get("/api/v1/hids/events")
async def hids_events(request: Request) -> Response:
    return await _responder_proxy(request, core.CONFIG["HIDS_AGENT_URL"], "/events")


@asgi.get("/api/v1/hids/alerts")
async def hids_alerts(request: Request) -> Response:
    return await _responder_proxy(request, core.CONFIG["HIDS_AGENT_URL"], "/fim/alerts")


@asgi.get("/api/v1/hids/status")
async def hids_status(request: Request) -> Response:
    return await _responder_proxy(request, core.CONFIG["HIDS_AGENT_URL"], "/status")


@asgi.get("/api/v1/admin/users")
async def admin_get_users(request: Request) -> Response:
    return await _role_proxy(
        request, core.CONFIG["AUTH_SERVICE_URL"], "/api/v1/auth/users"
    )


@asgi.put("/api/v1/admin/users/{user_id}")
async def admin_update_user(user_id: int, request: Request) -> Response:
    return await _role_proxy(
        request,
        core.CONFIG["AUTH_SERVICE_URL"],
        f"/api/v1/auth/users/{user_id}",
    )


@asgi.get("/api/v1/traffic")
async def get_traffic(request: Request) -> Response:
    return await _auth_proxy(
        request, core.CONFIG["DATA_COLLECTOR_URL"], "/api/v1/traffic"
    )


@asgi.get("/api/v1/tenants")
async def tenants_list(request: Request) -> Response:
    return await _auth_proxy(
        request, core.CONFIG["AUTH_SERVICE_URL"], "/api/v1/tenants"
    )


@asgi.post("/api/v1/tenants")
async def tenants_create(request: Request) -> Response:
    return await _role_proxy(
        request, core.CONFIG["AUTH_SERVICE_URL"], "/api/v1/tenants"
    )


@asgi.get("/api/v1/tenants/{tenant_pk}")
async def tenant_get(tenant_pk: int, request: Request) -> Response:
    return await _auth_proxy(
        request,
        core.CONFIG["AUTH_SERVICE_URL"],
        f"/api/v1/tenants/{tenant_pk}",
    )


@asgi.put("/api/v1/tenants/{tenant_pk}")
async def tenant_update(tenant_pk: int, request: Request) -> Response:
    return await _role_proxy(
        request,
        core.CONFIG["AUTH_SERVICE_URL"],
        f"/api/v1/tenants/{tenant_pk}",
    )


@asgi.delete("/api/v1/tenants/{tenant_pk}")
async def tenant_delete(tenant_pk: int, request: Request) -> Response:
    return await _role_proxy(
        request,
        core.CONFIG["AUTH_SERVICE_URL"],
        f"/api/v1/tenants/{tenant_pk}",
    )


@asgi.api_route("/api/v1/integrations", methods=["GET", "POST"])
async def integrations(request: Request) -> Response:
    url = core.CONFIG["ALERT_SERVICE_URL"]
    if request.method == "GET":
        return await _auth_proxy(request, url, "/api/v1/integrations")
    # Adding one sends every later alert to the address it names.
    return await _role_proxy(request, url, "/api/v1/integrations")


@asgi.delete("/api/v1/integrations/{integration_id}")
async def integration_delete(integration_id: str, request: Request) -> Response:
    return await _role_proxy(
        request,
        core.CONFIG["ALERT_SERVICE_URL"],
        f"/api/v1/integrations/{integration_id}",
    )


@asgi.post("/api/v1/integrations/{integration_id}/test")
async def integration_test(integration_id: str, request: Request) -> Response:
    return await _role_proxy(
        request,
        core.CONFIG["ALERT_SERVICE_URL"],
        f"/api/v1/integrations/{integration_id}/test",
    )


@asgi.api_route("/api/v1/copilot/{path:path}", methods=["POST"])
async def copilot_proxy(path: str, request: Request) -> Response:
    return await _copilot_proxy(request, path)


@asgi.get("/api/v1/copilot/{path:path}")
async def copilot_proxy_get(path: str, request: Request) -> Response:
    return await _copilot_proxy_get(request, path)


# Chains show other users' command lines. Masking secrets in them is best effort,
# so they are for responders, not every account.
_CHAIN_ROLES = {"admin", "operator", "security_analyst"}


def _require_chain_reader(request: Request) -> dict[str, object] | JSONResponse:
    current_user = require_current_user(request)
    if isinstance(current_user, JSONResponse):
        return current_user
    if current_user.get("role") not in _CHAIN_ROLES:
        return JSONResponse({"error": "Insufficient permissions"}, status_code=403)
    return current_user


# Own limit: an open console polls these, which would exhaust the shared default.
@asgi.get("/api/v1/chains")
@limiter.limit("120/minute")
def get_chains(request: Request) -> JSONResponse:
    """List attack chains, most recently active first."""
    current_user = _require_chain_reader(request)
    if isinstance(current_user, JSONResponse):
        return current_user
    try:
        chains = chain_store.list_chains(limit=_query_int(request, "limit", 50))
    except chain_store.ChainStoreError:
        return JSONResponse({"error": "Chain store unavailable"}, status_code=503)
    return JSONResponse({"chains": chains}, status_code=200)


@asgi.get("/api/v1/node/overview")
def node_overview(request: Request) -> JSONResponse:
    """Counts only, no command lines, so any signed-in user may see it."""
    current_user = require_current_user(request)
    if isinstance(current_user, JSONResponse):
        return current_user
    try:
        data = chain_store.overview(
            core.redis_client, os.environ.get("NODE_EVENT_STREAM", "node:events")
        )
    except chain_store.ChainStoreError:
        return JSONResponse({"error": "Node status unavailable"}, status_code=503)
    return JSONResponse(data, status_code=200)


@asgi.get("/api/v1/node/services")
def node_services(request: Request) -> JSONResponse:
    """Which optional services exist here, so the console can leave out the rest."""
    current_user = require_current_user(request)
    if isinstance(current_user, JSONResponse):
        return current_user
    return JSONResponse(
        {
            "services": optional_services.states(core.redis_client, core.CONFIG),
            "version": os.environ.get("SENTINEL_VERSION") or None,
        },
        status_code=200,
    )


# Alert summaries quote command lines, so the same roles apply as for chains.
@asgi.get("/api/v1/node/alerts")
@limiter.limit("120/minute")
def get_node_alerts(request: Request) -> JSONResponse:
    """Alerts raised on this node, newest first."""
    current_user = _require_chain_reader(request)
    if isinstance(current_user, JSONResponse):
        return current_user
    severity = request.query_params.get("severity") or None
    status = request.query_params.get("status") or None
    if severity and severity not in alert_store.SEVERITIES:
        return JSONResponse({"error": "Unknown severity"}, status_code=400)
    if status and status not in alert_store.STATUSES:
        return JSONResponse({"error": "Unknown status"}, status_code=400)
    kind = request.query_params.get("kind") or None
    if kind and not re.fullmatch(r"[0-9a-f]{32}", kind):
        return JSONResponse({"error": "Unknown kind"}, status_code=400)
    try:
        page = alert_store.list_alerts(
            severity=severity,
            status=status,
            limit=_query_int(request, "limit", 50),
            offset=_query_int(request, "offset", 0),
            grouped=request.query_params.get("grouped") == "true",
            kind=kind,
        )
    except chain_store.ChainStoreError:
        return JSONResponse({"error": "Alert store unavailable"}, status_code=503)
    return JSONResponse(page, status_code=200)


@asgi.post("/api/v1/node/alerts/{alert_id}/{verb}")
def change_node_alert(alert_id: int, verb: str, request: Request) -> JSONResponse:
    """Record that someone has taken on or finished with an alert.

    With ``?like=new`` or ``?like=acknowledged``, with every alert up to this one
    that is of its kind and has that status. That is what a grouped list shows as
    one, and the page says which status it showed.
    """
    like = request.query_params.get("like")
    if like is not None and like not in ("new", "acknowledged"):
        return JSONResponse({"error": "Unknown status"}, status_code=400)
    status = {"acknowledge": "acknowledged", "resolve": "resolved"}.get(verb)
    if status is None:
        return JSONResponse({"error": "Endpoint not found"}, status_code=404)
    current_user = _require_chain_reader(request)
    if isinstance(current_user, JSONResponse):
        return current_user
    if not 0 < alert_id < 2**63:
        return JSONResponse({"error": "Alert not found"}, status_code=404)
    actor = f"user:{current_user.get('id')}"
    resolved = JSONResponse({"error": "Alert is already resolved"}, status_code=409)
    try:
        previous = alert_store.current_status(alert_id)
        if previous is None:
            return JSONResponse({"error": "Alert not found"}, status_code=404)
        many: dict[str, int] = {}
        if like:
            previous = like
            many = {"at_most": alert_store.count_like(alert_id, like)}
            if not many["at_most"]:
                return JSONResponse(
                    {"error": "Someone has handled these meanwhile"}, status_code=409
                )
        elif previous == "resolved":
            return resolved
        # Audited first, so no change can exist without a record of it.
        core.audit_log(
            core.AuditCategory.ALERT,
            f"node_alert_{status}",
            actor=actor,
            resource=f"node_alert:{alert_id}",
            tenant_id=current_user.get("tenant_id"),
            detail={"alert_id": alert_id, "from": previous, "to": status, **many},
        )
        name = str(current_user.get("username") or actor)[:255]
        if like:
            changed = alert_store.set_status_like(alert_id, like, status, name)
        else:
            changed = alert_store.set_status(alert_id, status, name)
    except (chain_store.ChainStoreError, core.AuditLogError):
        return JSONResponse({"error": "The change could not be saved"}, status_code=503)
    if not changed:
        return resolved
    return JSONResponse({"id": alert_id, "status": status}, status_code=200)


@asgi.get("/api/v1/node/expected")
@limiter.limit("120/minute")
def get_expected(request: Request) -> JSONResponse:
    """Activity an admin has said is normal here, so it raises no alert."""
    current_user = _require_chain_reader(request)
    if isinstance(current_user, JSONResponse):
        return current_user
    try:
        entries = expected_store.list_entries()
    except chain_store.ChainStoreError:
        return JSONResponse({"error": "Alert store unavailable"}, status_code=503)
    return JSONResponse({"entries": entries}, status_code=200)


@asgi.post("/api/v1/node/expected")
async def add_expected(request: Request) -> JSONResponse:
    current_user = await run_in_threadpool(require_role, request, "admin")
    if isinstance(current_user, JSONResponse):
        return current_user
    return await run_in_threadpool(
        _add_expected, current_user, await _json_body(request)
    )


def _add_expected(current_user: dict[str, object], data: object) -> JSONResponse:
    try:
        entry = expected_store.validate(data)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    try:
        if expected_store.count_active() >= expected_store.MAX_ACTIVE:
            return JSONResponse(
                {"error": f"There can be at most {expected_store.MAX_ACTIVE} entries"},
                status_code=409,
            )
        # Audited first, so nothing is ever silenced without a record of it.
        _audit_expected("expected_activity_added", current_user, entry)
        entry_id = expected_store.add(**entry, created_by=_name(current_user))
    except (chain_store.ChainStoreError, core.AuditLogError):
        return JSONResponse({"error": "The change could not be saved"}, status_code=503)
    return JSONResponse({"id": entry_id}, status_code=201)


@asgi.post("/api/v1/node/expected/{entry_id}/end")
def end_expected(entry_id: int, request: Request) -> JSONResponse:
    current_user = require_role(request, "admin")
    if isinstance(current_user, JSONResponse):
        return current_user
    if not 0 < entry_id < 2**63:
        return JSONResponse({"error": "Entry not found"}, status_code=404)
    try:
        ended = expected_store.is_active(entry_id)
        if ended:
            _audit_expected("expected_activity_ended", current_user, {"id": entry_id})
            ended = expected_store.end(entry_id, _name(current_user))
    except (chain_store.ChainStoreError, core.AuditLogError):
        return JSONResponse({"error": "The change could not be saved"}, status_code=503)
    if not ended:
        return JSONResponse({"error": "No such entry in force"}, status_code=404)
    return JSONResponse({"id": entry_id}, status_code=200)


def _name(user: dict[str, object]) -> str:
    return str(user.get("username") or f"user:{user.get('id')}")[:255]


def _audit_expected(
    action: str, user: dict[str, object], detail: dict[str, object]
) -> None:
    try:
        core.audit_log(
            core.AuditCategory.CONFIG_CHANGE,
            action,
            actor=f"user:{user.get('id')}",
            resource="node_expected",
            tenant_id=user.get("tenant_id"),
            detail=detail,
        )
    except Exception as exc:  # it does not wrap a failure to connect
        raise core.AuditLogError(action) from exc


@asgi.get("/api/v1/chains/{chain_id}")
@limiter.limit("120/minute")
def get_chain(chain_id: str, request: Request) -> JSONResponse:
    """One chain with its process graph and the alerts raised along it."""
    current_user = _require_chain_reader(request)
    if isinstance(current_user, JSONResponse):
        return current_user
    try:
        chain = chain_store.get_chain(chain_id)
    except chain_store.ChainStoreError:
        return JSONResponse({"error": "Chain store unavailable"}, status_code=503)
    if chain is None:
        return JSONResponse({"error": "Chain not found"}, status_code=404)
    return JSONResponse(chain, status_code=200)


# --- containment. The policy orchestrator authenticates the user again, checks
# the role, records and acts. Nothing is decided here.


@asgi.post("/api/v1/enforcement")
async def enforce_proposal(request: Request) -> Response:
    """Carry out a signed proposal that an admin has approved."""
    return await _role_proxy(request, core.CONFIG["POLICY_SERVICE_URL"], "enforcement")


@asgi.get("/api/v1/containment")
@limiter.limit("120/minute")
async def list_containment(request: Request) -> Response:
    return await _auth_proxy(
        request, core.CONFIG["POLICY_SERVICE_URL"], "api/v1/containment"
    )


@asgi.post("/api/v1/containment/preview")
async def preview_containment(request: Request) -> Response:
    """What an action would affect, before anyone approves it."""
    return await _role_proxy(
        request, core.CONFIG["POLICY_SERVICE_URL"], "api/v1/containment/preview"
    )


@asgi.post("/api/v1/containment/process")
async def freeze_process(request: Request) -> Response:
    return await _role_proxy(
        request, core.CONFIG["POLICY_SERVICE_URL"], "api/v1/containment/process"
    )


@asgi.post("/api/v1/containment/address")
async def block_address(request: Request) -> Response:
    return await _role_proxy(
        request, core.CONFIG["POLICY_SERVICE_URL"], "api/v1/containment/address"
    )


@asgi.post("/api/v1/containment/{action_id}/{verb}")
async def change_containment(action_id: str, verb: str, request: Request) -> Response:
    """Release an action now, or keep it past its expiry."""
    paths = {
        "release": f"api/v1/containment/{action_id}/release",
        "keep": f"api/v1/enforcement-actions/{action_id}/confirm",
    }
    if verb not in paths:
        return JSONResponse({"error": "Endpoint not found"}, status_code=404)
    return await _role_proxy(request, core.CONFIG["POLICY_SERVICE_URL"], paths[verb])


# Reading the log changes nothing, and an auditor has no other use for an account.
@asgi.get("/api/v1/audit/events")
def get_audit_events(request: Request) -> JSONResponse:
    current_user = require_role(request, "admin", "auditor")
    if isinstance(current_user, JSONResponse):
        return current_user

    records = core.query_audit_log(
        category=request.query_params.get("category"),
        start_time=_query_float(request, "start_time"),
        end_time=_query_float(request, "end_time"),
        actor=request.query_params.get("actor"),
        limit=min(_query_int(request, "limit", 100), 1000),
        offset=_query_int(request, "offset", 0),
        tenant_id=current_user.get("tenant_id"),
    )
    return JSONResponse({"events": records, "count": len(records)}, status_code=200)


@asgi.get("/api/v1/audit/stats")
def audit_statistics(request: Request) -> JSONResponse:
    current_user = require_role(request, "admin", "auditor")
    if isinstance(current_user, JSONResponse):
        return current_user
    return JSONResponse(
        core.get_audit_stats(tenant_id=current_user.get("tenant_id")),
        status_code=200,
    )


@asgi.post("/api/v1/audit/verify")
async def audit_verify_integrity(request: Request) -> JSONResponse:
    current_user = await run_in_threadpool(require_role, request, "admin", "auditor")
    if isinstance(current_user, JSONResponse):
        return current_user
    data = await _json_body(request)
    records = data.get("records", []) if isinstance(data, dict) else []
    results = [
        {"id": record.get("id"), "valid": core.verify_integrity(record)}
        for record in records
        if isinstance(record, dict)
    ]
    return JSONResponse({"results": results, "total": len(results)}, status_code=200)


@asgi.get("/api/v1/audit/categories")
def audit_categories(request: Request) -> JSONResponse:
    current_user = require_role(request, "admin", "auditor")
    if isinstance(current_user, JSONResponse):
        return current_user
    return JSONResponse(
        {"categories": [category.value for category in core.AuditCategory]},
        status_code=200,
    )


@asgi.get("/api/v1/test-rate-limit")
@limiter.limit("5 per minute")
def test_rate_limit(request: Request) -> dict[str, object]:
    """Test rate limiting functionality."""
    return {"message": "Rate limit test successful", "timestamp": time.time()}


async def _responder_proxy(
    request: Request, base_url: str, path_suffix: str
) -> Response:
    current_user = await run_in_threadpool(_require_chain_reader, request)
    if isinstance(current_user, JSONResponse):
        return current_user
    return await _proxy_to(base_url, path_suffix, request, current_user)


async def _auth_proxy(request: Request, base_url: str, path_suffix: str) -> Response:
    current_user = await run_in_threadpool(require_current_user, request)
    if isinstance(current_user, JSONResponse):
        return current_user
    return await _proxy_to(base_url, path_suffix, request, current_user)


async def _role_proxy(
    request: Request, base_url: str, path_suffix: str, body: object | None = None
) -> Response:
    current_user = await run_in_threadpool(require_role, request, "admin")
    if isinstance(current_user, JSONResponse):
        return current_user
    return await _proxy_to(base_url, path_suffix, request, current_user, body)


async def _copilot_proxy(request: Request, path: str) -> Response:
    """Forward an authenticated copilot request with verified internal identity."""
    # The copilot quotes the same command lines as the chain pages. Confirming
    # records a human approval, so it takes the role that may approve.
    current_user = (
        await run_in_threadpool(require_role, request, "admin")
        if path == "confirm"
        else await run_in_threadpool(_require_chain_reader, request)
    )
    if isinstance(current_user, JSONResponse):
        return current_user

    upstream_path = _COPILOT_PATHS.get(path)
    if upstream_path is None:
        return JSONResponse({"error": "Endpoint not found"}, status_code=404)

    user_id = current_user.get("id")
    if user_id is None:
        return JSONResponse(
            {"error": "Authenticated user identity unavailable"}, status_code=503
        )

    try:
        headers = {
            "X-Internal-Service-Token": core.get_internal_service_token(),
            "X-Actor": f"user:{user_id}",
            "X-Role": str(current_user.get("role") or ""),
        }
    except RuntimeError:
        return JSONResponse({"error": "Copilot service unavailable"}, status_code=503)

    tenant_id = current_user.get("tenant_id")
    if tenant_id is not None:
        headers["X-Tenant-Id"] = str(tenant_id)

    try:
        response = await run_in_threadpool(
            requests.post,
            core.CONFIG["LLM_GATEWAY_URL"].rstrip("/") + upstream_path,
            headers=headers,
            json=await _json_body(request),
            timeout=30,
        )
    except requests.exceptions.RequestException:
        return JSONResponse({"error": "Copilot service unavailable"}, status_code=503)

    if response.status_code >= 500:
        return JSONResponse({"error": "Copilot service error"}, status_code=502)
    if not response.content:
        return Response(status_code=response.status_code)
    try:
        return JSONResponse(response.json(), status_code=response.status_code)
    except ValueError:
        return JSONResponse({"error": "Copilot service error"}, status_code=502)


async def _copilot_proxy_get(request: Request, path: str) -> Response:
    """Forward a read-only copilot GET (the approval queue) with verified
    internal identity. Mirrors _copilot_proxy but never carries a body and only
    honors the GET-allowlisted paths."""
    current_user = await run_in_threadpool(_require_chain_reader, request)
    if isinstance(current_user, JSONResponse):
        return current_user

    upstream_path = _COPILOT_GET_PATHS.get(path)
    if upstream_path is None:
        return JSONResponse({"error": "Endpoint not found"}, status_code=404)

    user_id = current_user.get("id")
    if user_id is None:
        return JSONResponse(
            {"error": "Authenticated user identity unavailable"}, status_code=503
        )

    try:
        headers = {
            "X-Internal-Service-Token": core.get_internal_service_token(),
            "X-Actor": f"user:{user_id}",
            "X-Role": str(current_user.get("role") or ""),
        }
    except RuntimeError:
        return JSONResponse({"error": "Copilot service unavailable"}, status_code=503)

    tenant_id = current_user.get("tenant_id")
    if tenant_id is not None:
        headers["X-Tenant-Id"] = str(tenant_id)

    try:
        response = await run_in_threadpool(
            requests.get,
            core.CONFIG["LLM_GATEWAY_URL"].rstrip("/") + upstream_path,
            headers=headers,
            params={"limit": request.query_params.get("limit", "50")},
            timeout=10,
        )
    except requests.exceptions.RequestException:
        return JSONResponse({"error": "Copilot service unavailable"}, status_code=503)

    if response.status_code >= 500:
        return JSONResponse({"error": "Copilot service error"}, status_code=502)
    if not response.content:
        return Response(status_code=response.status_code)
    try:
        return JSONResponse(response.json(), status_code=response.status_code)
    except ValueError:
        return JSONResponse({"error": "Copilot service error"}, status_code=502)


def _query_int(request: Request, name: str, default: int) -> int:
    try:
        return int(request.query_params.get(name, default))
    except (TypeError, ValueError):
        return default


def _query_float(request: Request, name: str) -> float | None:
    value = request.query_params.get(name)
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return None
