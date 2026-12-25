"""Every route the gateway forwards to must exist in the service behind it."""

import os
import re
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import urlsplit

import fakeredis
import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(__file__))
from test_api_gateway_asgi import _response, asgi, asgi_app  # noqa: E402

_BACKEND = Path(__file__).resolve().parents[1]
_SOURCES = {"data-collector": "collector.py"}
_ROUTE_RE = re.compile(
    r"^@app\.(?:route\(\s*\"(?P<path>[^\"]+)\"(?:,\s*methods=\[(?P<methods>[^\]]+)\])?"
    r"|(?P<verb>get|post|put|delete)\(\s*\"(?P<verb_path>[^\"]+)\")",
    re.M,
)
_FORWARDED = [
    (method, re.sub(r"\{[^}]+\}", "1", route.path))
    for route in asgi.routes
    if isinstance(route, APIRoute) and "{path:path}" not in route.path
    for method in sorted(route.methods)
]
_KNOWN_DEAD = {("POST", "/api/v1/threats"), ("GET", "/api/v1/threats/1")}


def _upstream_has(service, method, path):
    source = _BACKEND / service / _SOURCES.get(service, "app.py")
    for found in _ROUTE_RE.finditer(source.read_text(encoding="utf-8")):
        methods = found["methods"] or found["verb"] or "GET"
        pattern = re.sub(r"<[^>]+>", "[^/]+", found["path"] or found["verb_path"])
        if method in methods.upper() and re.fullmatch(pattern, path):
            return True
    return False


@pytest.fixture
def calls(monkeypatch):
    """Upstream calls, with an admin signed in."""
    made = []
    monkeypatch.setattr(asgi_app.core, "redis_client", fakeredis.FakeStrictRedis())
    monkeypatch.setattr(asgi_app.limiter, "enabled", False)
    monkeypatch.setattr(asgi_app.core, "query_audit_log", MagicMock(return_value=[]))
    monkeypatch.setattr(asgi_app.core, "get_audit_stats", MagicMock(return_value={}))
    monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "token")

    def send(method):
        def call(url, **kwargs):
            if url.endswith("/auth/verify"):
                return _response(200, {"user": {"id": 1, "role": "admin"}})
            made.append((method, urlsplit(url), kwargs.get("json")))
            return _response(200, {})

        return call

    verbs = ("get", "post", "put", "delete")
    patches = [patch(f"requests.{v}", side_effect=send(v.upper())) for v in verbs]
    for p in patches:
        p.start()
    yield made
    for p in patches:
        p.stop()


@pytest.mark.parametrize("method, path", _FORWARDED)
def test_forwarded_routes_exist_upstream(calls, method, path):
    if "stream" in path or path.startswith(("/api/v1/chains", "/api/v1/node")):
        pytest.skip("answered by the gateway itself")
    if (method, path) in _KNOWN_DEAD:
        pytest.xfail("data-collector only lists threats")
    body = {"name": "n", "action": "allow", "source": "any", "destination": "any"}
    TestClient(asgi, raise_server_exceptions=False).request(
        method, path, headers={"Authorization": "Bearer t"}, json=body
    )
    missing = [
        f"{verb} {url.netloc}{url.path}"
        for verb, url, _ in calls
        if not _upstream_has(url.hostname, verb, url.path)
    ]
    assert not missing


def test_remediating_one_check_names_only_that_check(calls):
    """Without the id, the service would remediate every failed check."""
    TestClient(asgi).post(
        "/api/v1/hardening/remediate/CIS-1.1.1",
        headers={"Authorization": "Bearer t"},
        json={"check_ids": ["other"]},
    )
    assert [(url.path, sent) for _, url, sent in calls] == [
        ("/harden", {"check_ids": ["CIS-1.1.1"]})
    ]
