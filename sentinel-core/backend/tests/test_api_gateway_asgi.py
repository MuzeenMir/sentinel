"""FastAPI parity tests for the api-gateway port."""

import os
import sys
import fnmatch
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests as _requests_lib
from fastapi.testclient import TestClient
from limits.storage import MemoryStorage
from limits.strategies import FixedWindowRateLimiter
from starlette.datastructures import Headers, QueryParams
from starlette.requests import Request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api-gateway"))

os.environ.setdefault("AUTH_SERVICE_URL", "http://auth-service:5000")
os.environ.setdefault("DATA_COLLECTOR_URL", "http://data-collector:5001")
os.environ.setdefault("ALERT_SERVICE_URL", "http://alert-service:5002")
os.environ.setdefault("POLICY_SERVICE_URL", "http://policy-orchestrator:5004")
os.environ.setdefault("COMPLIANCE_ENGINE_URL", "http://compliance-engine:5007")
os.environ.setdefault("XAI_SERVICE_URL", "http://xai-service:5006")
os.environ.setdefault("AI_ENGINE_URL", "http://ai-engine:5003")
os.environ.setdefault("DRL_ENGINE_URL", "http://drl-engine:5005")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379")

_redis_patcher = patch("redis.from_url")
_mock_redis_from_url = _redis_patcher.start()
_mock_redis_instance = MagicMock()
_mock_redis_from_url.return_value = _mock_redis_instance

import asgi_app  # noqa: E402
from asgi_app import asgi  # noqa: E402

_redis_patcher.stop()


@pytest.fixture()
def asgi_client():
    original_storage = asgi_app.limiter._storage
    original_limiter = asgi_app.limiter._limiter
    test_storage = MemoryStorage()
    asgi_app.limiter._storage = test_storage
    asgi_app.limiter._limiter = FixedWindowRateLimiter(test_storage)
    try:
        yield TestClient(asgi)
    finally:
        asgi_app.limiter._storage = original_storage
        asgi_app.limiter._limiter = original_limiter


@pytest.fixture(autouse=True)
def _patch_redis_clients():
    mock_rc = MagicMock()
    mock_rc.get.return_value = None
    mock_rc.scan_iter.return_value = iter([])
    mock_rc.incr.return_value = 1
    with patch.object(asgi_app.core, "redis_client", mock_rc):
        yield mock_rc


def test_health_returns_gateway_shape(asgi_client):
    asgi_response = asgi_client.get("/health")

    assert asgi_response.status_code == 200
    asgi_body = asgi_response.json()

    assert asgi_body["status"] == "healthy"
    assert isinstance(asgi_body["timestamp"], float)
    assert isinstance(asgi_body["request_stats"], dict)


def test_readyz_reports_ready(asgi_client):
    response = asgi_client.get("/readyz")

    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_asgi_middleware_records_requests_in_health_stats(asgi_client):
    redis_state = _StatefulRedis()

    with patch.object(asgi_app.core, "redis_client", redis_state):
        asgi_client.get("/readyz")
        asgi_client.get("/readyz")
        response = asgi_client.get("/health")

    assert response.status_code == 200
    assert response.json()["request_stats"]["/readyz:GET"] == 2


def test_gateway_core_is_framework_agnostic_and_asgi_does_not_import_flask_app():
    gateway_dir = Path(__file__).resolve().parents[1] / "api-gateway"
    core_source = (gateway_dir / "gateway_core.py").read_text(encoding="utf-8")
    asgi_source = (gateway_dir / "asgi_app.py").read_text(encoding="utf-8")

    assert "from flask" not in core_source
    assert "import flask" not in core_source
    assert "import app as flask_gateway" not in asgi_source


def test_auth_dependency_rejects_missing_token():
    request = _request()

    response = asgi_app.require_current_user(request)

    assert response.status_code == 401
    assert response.body == b'{"error":"Authorization token required"}'


@patch("requests.post", return_value=MagicMock(status_code=401))
def test_auth_dependency_rejects_invalid_token(_post):
    request = _request(headers={"authorization": "Bearer bad-token"})

    response = asgi_app.require_current_user(request)

    assert response.status_code == 401
    assert response.body == b'{"error":"Invalid token"}'


@patch(
    "requests.post",
    side_effect=_requests_lib.exceptions.ConnectionError("timeout"),
)
def test_auth_dependency_returns_503_when_auth_service_unavailable(_post):
    request = _request(headers={"authorization": "Bearer valid-token"})

    response = asgi_app.require_current_user(request)

    assert response.status_code == 503
    assert response.body == b'{"error":"Authentication service unavailable"}'


@patch("requests.post")
def test_auth_dependency_rejects_query_param_token_by_default(mock_post):
    # SEC-09: query-param JWTs leak via logs/Referer; rejected unless a route
    # explicitly opts in (only the header-less SSE streams do).
    request = _request(query_string="token=query-token")

    response = asgi_app.require_current_user(request)

    assert response.status_code == 401
    assert response.body == b'{"error":"Authorization token required"}'
    mock_post.assert_not_called()


@patch("requests.post")
def test_auth_dependency_accepts_query_param_token_when_allowed(mock_post):
    mock_post.return_value = _response(
        200, {"user": {"username": "sse-user", "role": "viewer", "tenant_id": 7}}
    )
    request = _request(query_string="token=query-token")

    user = asgi_app.require_current_user(request, allow_query_token=True)

    assert user == {"username": "sse-user", "role": "viewer", "tenant_id": 7}
    assert mock_post.call_args.kwargs["headers"] == {
        "Authorization": "Bearer query-token"
    }


def test_cors_preflight_uses_configured_allowlist(asgi_client):
    response = asgi_client.options(
        "/api/v1/test-rate-limit",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:3000"


def test_rate_limit_endpoint_returns_200(asgi_client):
    response = asgi_client.get("/api/v1/test-rate-limit")

    assert response.status_code == 200
    assert response.json()["message"] == "Rate limit test successful"


def test_rate_limiter_uses_shared_redis_storage():
    assert asgi_app.limiter._storage_uri == asgi_app.core.CONFIG["REDIS_URL"]


def test_gateway_core_configures_llm_gateway_url():
    assert asgi_app.core.CONFIG["LLM_GATEWAY_URL"] == "http://llm-gateway:5012"


def test_gateway_core_internal_service_token_accessor():
    with patch.dict(os.environ, {"INTERNAL_SERVICE_TOKEN": "shared-token"}):
        assert asgi_app.core.get_internal_service_token() == "shared-token"


def test_gateway_core_internal_service_token_accessor_fails_closed():
    with patch.dict(os.environ, {"INTERNAL_SERVICE_TOKEN": ""}):
        with pytest.raises(RuntimeError, match="INTERNAL_SERVICE_TOKEN"):
            asgi_app.core.get_internal_service_token()


def test_rate_limit_exceeded_returns_429(asgi_client):
    for _ in range(5):
        asgi_client.get("/api/v1/test-rate-limit")
    response = asgi_client.get("/api/v1/test-rate-limit")

    assert response.status_code == 429
    assert "rate limit" in response.json()["error"].lower()


@patch("requests.post")
def test_auth_login_proxy(mock_post, asgi_client):
    mock_post.return_value = _response(
        200, {"token": "jwt-token", "user": {"username": "admin"}}
    )

    response = asgi_client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "secret"},
    )

    assert response.status_code == 200
    assert response.json() == {"token": "jwt-token", "user": {"username": "admin"}}
    assert mock_post.call_args.args[0] == "http://auth-service:5000/api/v1/auth/login"
    assert mock_post.call_args.kwargs["json"] == {
        "username": "admin",
        "password": "secret",
    }


@patch("requests.get")
def test_auth_get_proxy_strips_query_token_and_forwards_header(mock_get, asgi_client):
    mock_get.return_value = _response(200, {"users": []})

    response = asgi_client.get(
        "/api/v1/auth/users?token=secret&foo=bar",
        headers={"Authorization": "Bearer valid-token"},
    )

    assert response.status_code == 200
    assert response.json() == {"users": []}
    assert mock_get.call_args.args[0] == "http://auth-service:5000/api/v1/auth/users"
    assert mock_get.call_args.kwargs["params"] == {"foo": "bar"}
    assert mock_get.call_args.kwargs["headers"] == {
        "Authorization": "Bearer valid-token"
    }


@patch("requests.post")
def test_auth_verify_proxy(mock_post, asgi_client):
    mock_post.return_value = _response(
        200, {"user": {"username": "u", "role": "admin"}}
    )

    response = asgi_client.post(
        "/api/v1/auth/verify",
        headers={"Authorization": "Bearer valid-token"},
    )

    assert response.status_code == 200
    assert response.json() == {"user": {"username": "u", "role": "admin"}}
    assert mock_post.call_args.args[0] == (
        "http://auth-service:5000/api/v1/auth/verify"
    )
    assert mock_post.call_args.kwargs["headers"] == {
        "Authorization": "Bearer valid-token"
    }
    assert mock_post.call_args.kwargs["timeout"] == 5


@patch(
    "requests.post",
    side_effect=_requests_lib.exceptions.ConnectionError("conn refused"),
)
def test_auth_proxy_service_unavailable(_post, asgi_client):
    response = asgi_client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "secret"},
    )

    assert response.status_code == 503
    assert response.json() == {"error": "Auth service unavailable"}


@patch("requests.get")
@patch("requests.post")
def test_get_threats_strips_query_token(mock_post, mock_get, asgi_client):
    mock_post.side_effect = _auth_verify_ok
    mock_get.return_value = _response(200, {"threats": [{"id": 1}], "total": 1})

    # Auth via header (SEC-09: query token no longer accepted on proxy routes);
    # a stray ?token= must still be stripped before forwarding downstream.
    response = asgi_client.get(
        "/api/v1/threats?token=valid-token&foo=bar",
        headers={"Authorization": "Bearer valid-token"},
    )

    assert response.status_code == 200
    assert response.json() == {"threats": [{"id": 1}], "total": 1}
    assert mock_get.call_args.args[0] == ("http://data-collector:5001/api/v1/threats")
    assert mock_get.call_args.kwargs["params"] == {"foo": "bar"}
    assert mock_get.call_args.kwargs["headers"] == {
        "Authorization": "Bearer valid-token"
    }


@patch("requests.post")
def test_create_threat_admin_proxy(mock_post, asgi_client):
    def side_effect(url, **kwargs):
        if "/auth/verify" in url:
            return _response(200, {"user": {"username": "admin", "role": "admin"}})
        return _response(201, {"id": 1})

    mock_post.side_effect = side_effect

    response = asgi_client.post(
        "/api/v1/threats",
        headers={"Authorization": "Bearer valid-token"},
        json={"type": "manual"},
    )

    assert response.status_code == 201
    assert response.json() == {"id": 1}
    assert mock_post.call_args.args[0] == ("http://data-collector:5001/api/v1/threats")
    assert mock_post.call_args.kwargs["headers"] == {
        "Authorization": "Bearer valid-token"
    }
    assert mock_post.call_args.kwargs["json"] == {"type": "manual"}


@patch("requests.post")
def test_create_threat_viewer_forbidden(mock_post, asgi_client):
    mock_post.return_value = _response(
        200, {"user": {"username": "viewer", "role": "viewer"}}
    )

    response = asgi_client.post(
        "/api/v1/threats",
        headers={"Authorization": "Bearer valid-token"},
        json={"type": "manual"},
    )

    assert response.status_code == 403
    assert response.json() == {"error": "Insufficient permissions"}


@patch("requests.get")
@patch("requests.post")
def test_get_alerts_strips_query_token(mock_post, mock_get, asgi_client):
    mock_post.side_effect = _auth_verify_ok
    mock_get.return_value = _response(200, {"alerts": []})

    response = asgi_client.get(
        "/api/v1/alerts?token=valid-token&status=open",
        headers={"Authorization": "Bearer valid-token"},
    )

    assert response.status_code == 200
    assert response.json() == {"alerts": []}
    assert mock_get.call_args.args[0] == "http://alert-service:5002/api/v1/alerts"
    assert mock_get.call_args.kwargs["params"] == {"status": "open"}


@patch("requests.get")
@patch("requests.post")
def test_get_alert_detail(mock_post, mock_get, asgi_client):
    mock_post.side_effect = _auth_verify_ok
    mock_get.return_value = _response(200, {"id": 7, "severity": "high"})

    response = asgi_client.get(
        "/api/v1/alerts/7", headers={"Authorization": "Bearer valid-token"}
    )

    assert response.status_code == 200
    assert response.json() == {"id": 7, "severity": "high"}
    assert mock_get.call_args.args[0] == "http://alert-service:5002/api/v1/alerts/7"


@patch("requests.post")
def test_create_alert_admin_proxy(mock_post, asgi_client):
    def side_effect(url, **kwargs):
        if "/auth/verify" in url:
            return _response(200, {"user": {"username": "admin", "role": "admin"}})
        return _response(201, {"id": 10})

    mock_post.side_effect = side_effect

    response = asgi_client.post(
        "/api/v1/alerts",
        headers={"Authorization": "Bearer valid-token"},
        json={"severity": "high"},
    )

    assert response.status_code == 201
    assert response.json() == {"id": 10}
    assert mock_post.call_args.args[0] == "http://alert-service:5002/api/v1/alerts"


@patch("requests.post")
def test_acknowledge_alert_admin_proxy(mock_post, asgi_client):
    def side_effect(url, **kwargs):
        if "/auth/verify" in url:
            return _response(200, {"user": {"username": "admin", "role": "admin"}})
        return _response(200, {"acknowledged": True})

    mock_post.side_effect = side_effect

    response = asgi_client.post(
        "/api/v1/alerts/7/acknowledge",
        headers={"Authorization": "Bearer valid-token"},
        json={"note": "seen"},
    )

    assert response.status_code == 200
    assert response.json() == {"acknowledged": True}
    assert mock_post.call_args.args[0] == (
        "http://alert-service:5002/api/v1/alerts/7/acknowledge"
    )


@patch("requests.post")
def test_resolve_alert_admin_proxy(mock_post, asgi_client):
    def side_effect(url, **kwargs):
        if "/auth/verify" in url:
            return _response(200, {"user": {"username": "admin", "role": "admin"}})
        return _response(200, {"resolved": True})

    mock_post.side_effect = side_effect

    response = asgi_client.post(
        "/api/v1/alerts/7/resolve",
        headers={"Authorization": "Bearer valid-token"},
        json={"resolution": "fixed"},
    )

    assert response.status_code == 200
    assert response.json() == {"resolved": True}
    assert mock_post.call_args.args[0] == (
        "http://alert-service:5002/api/v1/alerts/7/resolve"
    )


@patch("requests.put")
@patch("requests.post")
def test_update_alert_admin_proxy(mock_post, mock_put, asgi_client):
    mock_post.return_value = _response(
        200, {"user": {"username": "admin", "role": "admin"}}
    )
    mock_put.return_value = _response(200, {"updated": True})

    response = asgi_client.put(
        "/api/v1/alerts/7",
        headers={"Authorization": "Bearer valid-token"},
        json={"status": "ignored"},
    )

    assert response.status_code == 200
    assert response.json() == {"updated": True}
    assert mock_put.call_args.args[0] == "http://alert-service:5002/api/v1/alerts/7"


@patch("requests.get")
@patch("requests.post")
def test_get_alert_stats_proxy(mock_post, mock_get, asgi_client):
    mock_post.side_effect = _auth_verify_ok
    mock_get.return_value = _response(200, {"total_alerts": 3})

    response = asgi_client.get(
        "/api/v1/alerts/stats",
        headers={"Authorization": "Bearer valid-token"},
    )

    assert response.status_code == 200
    assert response.json() == {"total_alerts": 3}
    assert mock_get.call_args.args[0] == (
        "http://alert-service:5002/api/v1/alerts/statistics"
    )


@patch("requests.post")
def test_stats_aggregates_downstream(mock_post, asgi_client):
    mock_post.side_effect = _auth_verify_ok
    with patch.object(
        asgi_app.core,
        "_fetch_downstream_stats",
        return_value={
            "threats_detected": 5,
            "alerts_total": 2,
            "alerts_by_severity": {"high": 1},
            "alerts_by_status": {"open": 2},
            "policies_total": 3,
            "policies_by_action": {"block": 1},
        },
    ):
        response = asgi_client.get(
            "/api/v1/stats",
            headers={"Authorization": "Bearer valid-token"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["threats_detected"] == 5
    assert body["alerts_total"] == 2
    assert body["system_health"] == "healthy"


@patch("requests.post")
def test_statistics_alias_matches_stats(mock_post, asgi_client):
    mock_post.side_effect = _auth_verify_ok
    with patch.object(
        asgi_app.core,
        "_fetch_downstream_stats",
        return_value={"threats_detected": 1},
    ):
        response = asgi_client.get(
            "/api/v1/statistics",
            headers={"Authorization": "Bearer valid-token"},
        )

    assert response.status_code == 200
    assert response.json()["threats_detected"] == 1


@patch("requests.post")
def test_stats_runtime_misconfiguration_returns_503(mock_post, asgi_client):
    mock_post.side_effect = _auth_verify_ok
    with patch.object(
        asgi_app.core,
        "_fetch_downstream_stats",
        side_effect=RuntimeError("missing token"),
    ):
        response = asgi_client.get(
            "/api/v1/stats",
            headers={"Authorization": "Bearer valid-token"},
        )

    assert response.status_code == 503
    assert response.json() == {"error": "Statistics service misconfigured"}


@patch("requests.post")
def test_stream_threats_content_type(mock_post, asgi_client):
    mock_post.side_effect = _auth_verify_ok
    mock_pubsub = MagicMock()
    mock_pubsub.get_message = MagicMock(side_effect=[None, GeneratorExit()])
    mock_redis_conn = MagicMock()
    mock_redis_conn.pubsub.return_value = mock_pubsub

    with patch("redis.from_url", return_value=mock_redis_conn):
        with asgi_client.stream(
            "GET",
            "/api/v1/stream/threats",
            headers={"Authorization": "Bearer valid-token"},
        ) as response:
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("text/event-stream")
            assert "no-cache" in response.headers.get("cache-control", "")


def test_stream_threats_requires_auth(asgi_client):
    response = asgi_client.get("/api/v1/stream/threats")

    assert response.status_code == 401
    assert response.json() == {"error": "Authorization token required"}


@patch("requests.post")
def test_stream_threats_accepts_query_param_token(mock_post, asgi_client):
    # EventSource cannot set headers, so the SSE routes deliberately keep
    # ?token= support (the one place SEC-09's header-only rule can't apply).
    mock_post.side_effect = _auth_verify_ok
    mock_pubsub = MagicMock()
    mock_pubsub.get_message = MagicMock(side_effect=[None, GeneratorExit()])
    mock_redis_conn = MagicMock()
    mock_redis_conn.pubsub.return_value = mock_pubsub

    with patch("redis.from_url", return_value=mock_redis_conn):
        with asgi_client.stream(
            "GET", "/api/v1/stream/threats?token=valid-token"
        ) as response:
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("text/event-stream")


@patch("requests.post")
def test_non_stream_route_rejects_query_param_token(mock_post, asgi_client):
    # SEC-09: a JWT supplied only via ?token= must not authenticate a normal
    # proxy route — no header, no access.
    response = asgi_client.get("/api/v1/threats?token=valid-token")

    assert response.status_code == 401
    assert response.json() == {"error": "Authorization token required"}
    mock_post.assert_not_called()


def test_404_handler_matches_gateway_shape(asgi_client):
    response = asgi_client.get("/api/v1/nonexistent-endpoint")

    assert response.status_code == 404
    assert response.json() == {
        "error": "Endpoint not found",
        "message": "The requested endpoint /api/v1/nonexistent-endpoint does not exist",
    }


@patch("requests.get")
@patch("requests.post")
def test_get_threat_detail_proxy(mock_post, mock_get, asgi_client):
    mock_post.side_effect = _auth_verify_ok
    mock_get.return_value = _response(200, {"id": 42, "type": "brute_force"})

    response = asgi_client.get(
        "/api/v1/threats/42",
        headers={"Authorization": "Bearer valid-token"},
    )

    assert response.status_code == 200
    assert response.json() == {"id": 42, "type": "brute_force"}
    assert mock_get.call_args.args[0] == "http://data-collector:5001/api/v1/threats/42"


@patch("requests.post")
def test_create_policy_validates_required_fields(mock_post, asgi_client):
    mock_post.return_value = _response(
        200, {"user": {"username": "admin", "role": "admin"}}
    )

    response = asgi_client.post(
        "/api/v1/policies",
        headers={"Authorization": "Bearer valid-token"},
        json={"name": "incomplete"},
    )

    assert response.status_code == 400
    assert "missing required fields" in response.json()["error"].lower()


@patch("requests.post")
def test_create_policy_rejects_non_json(mock_post, asgi_client):
    mock_post.return_value = _response(
        200, {"user": {"username": "admin", "role": "admin"}}
    )

    response = asgi_client.post(
        "/api/v1/policies",
        headers={
            "Authorization": "Bearer valid-token",
            "Content-Type": "text/plain",
        },
        content="not json",
    )

    assert response.status_code == 400
    assert response.json() == {"error": "Content-Type must be application/json"}


@pytest.mark.parametrize(
    ("method", "path", "expected_url", "expected_status", "body"),
    [
        (
            "GET",
            "/api/v1/policies",
            "http://policy-orchestrator:5004/api/v1/policies",
            200,
            None,
        ),
        (
            "GET",
            "/api/v1/policies/p1",
            "http://policy-orchestrator:5004/api/v1/policies/p1",
            200,
            None,
        ),
        (
            "PUT",
            "/api/v1/policies/p1",
            "http://policy-orchestrator:5004/api/v1/policies/p1",
            200,
            {"action": "deny"},
        ),
        (
            "DELETE",
            "/api/v1/policies/p1",
            "http://policy-orchestrator:5004/api/v1/policies/p1",
            204,
            None,
        ),
        (
            "GET",
            "/api/v1/frameworks",
            "http://compliance-engine:5007/api/v1/frameworks",
            200,
            None,
        ),
        (
            "GET",
            "/api/v1/frameworks/cis",
            "http://compliance-engine:5007/api/v1/frameworks/cis",
            200,
            None,
        ),
        (
            "POST",
            "/api/v1/assess",
            "http://compliance-engine:5007/api/v1/assess",
            200,
            {"framework": "CIS"},
        ),
        (
            "POST",
            "/api/v1/gap-analysis",
            "http://compliance-engine:5007/api/v1/gap-analysis",
            200,
            {},
        ),
        (
            "POST",
            "/api/v1/reports",
            "http://compliance-engine:5007/api/v1/reports",
            200,
            {},
        ),
        (
            "GET",
            "/api/v1/reports/history",
            "http://compliance-engine:5007/api/v1/reports/history",
            200,
            None,
        ),
        (
            "POST",
            "/api/v1/map-policy",
            "http://compliance-engine:5007/api/v1/map-policy",
            200,
            {"policy_id": "p1"},
        ),
        (
            "POST",
            "/api/v1/explain/detection",
            "http://xai-service:5006/api/v1/explain/detection",
            200,
            {"detection_id": 1},
        ),
        (
            "POST",
            "/api/v1/explain/policy",
            "http://xai-service:5006/api/v1/explain/policy",
            200,
            {"policy_id": "p1"},
        ),
        (
            "GET",
            "/api/v1/audit-trail",
            "http://xai-service:5006/api/v1/audit-trail",
            200,
            None,
        ),
        (
            "POST",
            "/api/v1/report/compliance",
            "http://xai-service:5006/api/v1/report/compliance",
            200,
            {},
        ),
        (
            "GET",
            "/api/v1/xai/statistics",
            "http://xai-service:5006/api/v1/statistics",
            200,
            None,
        ),
        (
            "POST",
            "/api/v1/detect",
            "http://ai-engine:5003/api/v1/detect",
            200,
            {"packet": "sample"},
        ),
        (
            "POST",
            "/api/v1/detect/batch",
            "http://ai-engine:5003/api/v1/detect/batch",
            200,
            {"packets": []},
        ),
        (
            "POST",
            "/api/v1/decide",
            "http://drl-engine:5005/api/v1/decide",
            200,
            {"state": {}},
        ),
        (
            "POST",
            "/api/v1/decide/batch",
            "http://drl-engine:5005/api/v1/decide/batch",
            200,
            {"states": []},
        ),
        (
            "GET",
            "/api/v1/action-space",
            "http://drl-engine:5005/api/v1/action-space",
            200,
            None,
        ),
        (
            "GET",
            "/api/v1/state-space",
            "http://drl-engine:5005/api/v1/state-space",
            200,
            None,
        ),
        (
            "POST",
            "/api/v1/hardening/scan",
            "http://hardening-service:5011/scan",
            200,
            {},
        ),
        (
            "GET",
            "/api/v1/hardening/posture",
            "http://hardening-service:5011/posture",
            200,
            None,
        ),
        (
            "POST",
            "/api/v1/hardening/remediate/check-1",
            "http://hardening-service:5011/harden",
            200,
            {},
        ),
        (
            "GET",
            "/api/v1/hids/events",
            "http://hids-agent:5010/events",
            200,
            None,
        ),
        (
            "GET",
            "/api/v1/hids/alerts",
            "http://hids-agent:5010/fim/alerts",
            200,
            None,
        ),
        (
            "GET",
            "/api/v1/hids/status",
            "http://hids-agent:5010/status",
            200,
            None,
        ),
        (
            "GET",
            "/api/v1/admin/users",
            "http://auth-service:5000/api/v1/auth/users",
            200,
            None,
        ),
        (
            "PUT",
            "/api/v1/admin/users/1",
            "http://auth-service:5000/api/v1/auth/users/1",
            200,
            {"role": "viewer"},
        ),
        (
            "GET",
            "/api/v1/traffic",
            "http://data-collector:5001/api/v1/traffic",
            200,
            None,
        ),
        (
            "GET",
            "/api/v1/tenants",
            "http://auth-service:5000/api/v1/tenants",
            200,
            None,
        ),
        (
            "POST",
            "/api/v1/tenants",
            "http://auth-service:5000/api/v1/tenants",
            200,
            {"name": "tenant-a"},
        ),
        (
            "GET",
            "/api/v1/tenants/1",
            "http://auth-service:5000/api/v1/tenants/1",
            200,
            None,
        ),
        (
            "PUT",
            "/api/v1/tenants/1",
            "http://auth-service:5000/api/v1/tenants/1",
            200,
            {"status": "active"},
        ),
        (
            "DELETE",
            "/api/v1/tenants/1",
            "http://auth-service:5000/api/v1/tenants/1",
            204,
            None,
        ),
        (
            "GET",
            "/api/v1/integrations",
            "http://alert-service:5002/api/v1/integrations",
            200,
            None,
        ),
        (
            "POST",
            "/api/v1/integrations",
            "http://alert-service:5002/api/v1/integrations",
            200,
            {"kind": "siem"},
        ),
        (
            "POST",
            "/api/v1/integrations/a-1/test",
            "http://alert-service:5002/api/v1/integrations/a-1/test",
            200,
            {},
        ),
        (
            "DELETE",
            "/api/v1/integrations/a-1",
            "http://alert-service:5002/api/v1/integrations/a-1",
            204,
            None,
        ),
    ],
)
@patch("requests.delete")
@patch("requests.put")
@patch("requests.get")
@patch("requests.post")
def test_remaining_proxy_routes(
    mock_post,
    mock_get,
    mock_put,
    mock_delete,
    method,
    path,
    expected_url,
    expected_status,
    body,
    asgi_client,
):
    def post_side_effect(url, **kwargs):
        if "/auth/verify" in url:
            return _response(200, {"user": {"username": "admin", "role": "admin"}})
        return _response(expected_status, {"ok": True})

    mock_post.side_effect = post_side_effect
    mock_get.return_value = _response(expected_status, {"ok": True})
    mock_put.return_value = _response(expected_status, {"ok": True})
    mock_delete.return_value = _response(expected_status, {}, content=b"")

    response = asgi_client.request(
        method,
        path,
        headers={"Authorization": "Bearer valid-token"},
        json=body,
    )

    assert response.status_code == expected_status
    called_mock = {
        "GET": mock_get,
        "POST": mock_post,
        "PUT": mock_put,
        "DELETE": mock_delete,
    }[method]
    if method == "POST":
        assert called_mock.call_args_list[-1].args[0] == expected_url
    else:
        assert called_mock.call_args.args[0] == expected_url


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/v1/admin/users"),
        ("PUT", "/api/v1/admin/users/1"),
        ("POST", "/api/v1/tenants"),
        ("PUT", "/api/v1/tenants/1"),
        ("DELETE", "/api/v1/tenants/1"),
    ],
)
@patch("requests.post")
def test_admin_and_tenant_mutations_require_admin(mock_post, method, path, asgi_client):
    mock_post.return_value = _response(
        200, {"user": {"username": "viewer", "role": "viewer"}}
    )

    response = asgi_client.request(
        method,
        path,
        headers={"Authorization": "Bearer valid-token"},
        json={"role": "admin"} if method in {"POST", "PUT"} else None,
    )

    assert response.status_code == 403
    assert response.json() == {"error": "Insufficient permissions"}


@patch.object(asgi_app.core, "query_audit_log")
@patch("requests.post")
def test_audit_events_reads_local_audit_log(mock_post, mock_query, asgi_client):
    mock_post.return_value = _response(
        200,
        {"user": {"username": "admin", "role": "admin", "tenant_id": 7}},
    )
    mock_query.return_value = [{"id": "evt-1"}]

    response = asgi_client.get(
        "/api/v1/audit/events?category=login&limit=5000&offset=2",
        headers={"Authorization": "Bearer valid-token"},
    )

    assert response.status_code == 200
    assert response.json() == {"events": [{"id": "evt-1"}], "count": 1}
    assert mock_query.call_args.kwargs["category"] == "login"
    assert mock_query.call_args.kwargs["limit"] == 1000
    assert mock_query.call_args.kwargs["offset"] == 2
    assert mock_query.call_args.kwargs["tenant_id"] == 7


@pytest.mark.parametrize(
    "role, status",
    [("admin", 200), ("auditor", 200), ("operator", 403), ("viewer", 403)],
)
@patch.object(asgi_app.core, "get_audit_stats", return_value={})
@patch.object(asgi_app.core, "query_audit_log", return_value=[])
@patch("requests.post")
def test_an_auditor_may_read_the_audit_log(
    mock_post, _query, _stats, asgi_client, role, status
):
    mock_post.return_value = _response(200, {"user": {"username": "u", "role": role}})
    headers = {"Authorization": "Bearer valid-token"}
    for path in ("events", "stats", "categories"):
        response = asgi_client.get(f"/api/v1/audit/{path}", headers=headers)
        assert response.status_code == status
    response = asgi_client.post("/api/v1/audit/verify", headers=headers, json={})
    assert response.status_code == status


@pytest.mark.parametrize("path", ["containment/address", "enforcement"])
@patch("requests.post")
def test_an_auditor_may_not_act(mock_post, asgi_client, path):
    mock_post.return_value = _response(
        200, {"user": {"username": "u", "role": "auditor"}}
    )
    response = asgi_client.post(
        f"/api/v1/{path}", headers={"Authorization": "Bearer valid-token"}, json={}
    )
    assert response.status_code == 403


@patch.object(asgi_app.core, "get_audit_stats", return_value={"total": 3})
@patch("requests.post")
def test_audit_stats_reads_local_stats(mock_post, mock_stats, asgi_client):
    mock_post.return_value = _response(
        200,
        {"user": {"username": "admin", "role": "admin", "tenant_id": 7}},
    )

    response = asgi_client.get(
        "/api/v1/audit/stats",
        headers={"Authorization": "Bearer valid-token"},
    )

    assert response.status_code == 200
    assert response.json() == {"total": 3}
    mock_stats.assert_called_once_with(tenant_id=7)


@patch.object(asgi_app.core, "verify_integrity")
@patch("requests.post")
def test_audit_verify_checks_record_integrity(mock_post, mock_verify, asgi_client):
    mock_post.side_effect = _auth_verify_ok
    mock_verify.return_value = True

    response = asgi_client.post(
        "/api/v1/audit/verify",
        headers={"Authorization": "Bearer valid-token"},
        json={"records": [{"id": "evt-1"}]},
    )

    assert response.status_code == 200
    assert response.json() == {"results": [{"id": "evt-1", "valid": True}], "total": 1}


@patch("requests.post")
def test_audit_categories_lists_categories(mock_post, asgi_client):
    mock_post.side_effect = _auth_verify_ok

    response = asgi_client.get(
        "/api/v1/audit/categories",
        headers={"Authorization": "Bearer valid-token"},
    )

    assert response.status_code == 200
    assert "categories" in response.json()


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("GET", "/api/v1/audit/events", None),
        ("GET", "/api/v1/audit/stats", None),
        ("POST", "/api/v1/audit/verify", {"records": []}),
        ("GET", "/api/v1/audit/categories", None),
    ],
)
@patch("requests.post")
def test_audit_endpoints_require_admin(mock_post, method, path, body, asgi_client):
    mock_post.return_value = _response(
        200, {"user": {"username": "viewer", "role": "viewer", "tenant_id": 7}}
    )

    with (
        patch.object(asgi_app.core, "query_audit_log", return_value=[]),
        patch.object(asgi_app.core, "get_audit_stats", return_value={}),
    ):
        response = asgi_client.request(
            method,
            path,
            headers={"Authorization": "Bearer valid-token"},
            json=body,
        )

    assert response.status_code == 403
    assert response.json() == {"error": "Insufficient permissions"}


@patch("requests.post")
def test_copilot_proxy_requires_auth_without_upstream_call(mock_post, asgi_client):
    response = asgi_client.post(
        "/api/v1/copilot/summarize",
        json={"entity_id": "incident-1"},
    )

    assert response.status_code == 401
    assert response.json() == {"error": "Authorization token required"}
    mock_post.assert_not_called()


@patch("requests.post")
def test_copilot_proxy_forwards_verified_identity_and_json(mock_post, asgi_client):
    def side_effect(url, **kwargs):
        if "/auth/verify" in url:
            return _response(
                200,
                {
                    "user": {
                        "id": 42,
                        "username": "analyst",
                        "role": "security_analyst",
                        "tenant_id": 7,
                    }
                },
            )
        return _response(200, {"summary": "grounded"})

    mock_post.side_effect = side_effect

    with patch.dict(os.environ, {"INTERNAL_SERVICE_TOKEN": "shared-token"}):
        response = asgi_client.post(
            "/api/v1/copilot/summarize",
            headers={"Authorization": "Bearer user-jwt"},
            json={"entity_id": "incident-1"},
        )

    assert response.status_code == 200
    assert response.json() == {"summary": "grounded"}
    upstream_call = mock_post.call_args_list[-1]
    assert upstream_call.args[0] == "http://llm-gateway:5012/copilot/summarize"
    assert upstream_call.kwargs["headers"] == {
        "X-Internal-Service-Token": "shared-token",
        "X-Actor": "user:42",
        "X-Role": "security_analyst",
        "X-Tenant-Id": "7",
    }
    assert upstream_call.kwargs["json"] == {"entity_id": "incident-1"}
    assert "Authorization" not in upstream_call.kwargs["headers"]


@patch("requests.post")
def test_copilot_proxy_maps_upstream_down_to_503(mock_post, asgi_client):
    def side_effect(url, **kwargs):
        if "/auth/verify" in url:
            return _response(
                200,
                {
                    "user": {
                        "id": 42,
                        "role": "operator",
                        "username": "analyst",
                        "tenant_id": 7,
                    }
                },
            )
        raise _requests_lib.exceptions.ConnectionError("down")

    mock_post.side_effect = side_effect

    with patch.dict(os.environ, {"INTERNAL_SERVICE_TOKEN": "shared-token"}):
        response = asgi_client.post(
            "/api/v1/copilot/ask",
            headers={"Authorization": "Bearer user-jwt"},
            json={"session_id": "session-1", "question": "What happened?"},
        )

    assert response.status_code == 503
    assert response.json() == {"error": "Copilot service unavailable"}


@patch("requests.post")
def test_copilot_proxy_maps_upstream_5xx_to_502(mock_post, asgi_client):
    def side_effect(url, **kwargs):
        if "/auth/verify" in url:
            return _response(
                200,
                {
                    "user": {
                        "id": 42,
                        "role": "operator",
                        "username": "analyst",
                        "tenant_id": 7,
                    }
                },
            )
        return _response(500, {"error": "model failure"})

    mock_post.side_effect = side_effect

    with patch.dict(os.environ, {"INTERNAL_SERVICE_TOKEN": "shared-token"}):
        response = asgi_client.post(
            "/api/v1/copilot/propose",
            headers={"Authorization": "Bearer user-jwt"},
            json={"entity_id": "incident-1", "action_type": "isolate"},
        )

    assert response.status_code == 502
    assert response.json() == {"error": "Copilot service error"}


@patch("requests.post")
def test_copilot_proxy_rejects_unknown_operation(mock_post, asgi_client):
    mock_post.return_value = _response(
        200,
        {"user": {"id": 42, "role": "operator", "username": "analyst", "tenant_id": 7}},
    )

    response = asgi_client.post(
        "/api/v1/copilot/admin",
        headers={"Authorization": "Bearer user-jwt"},
        json={},
    )

    assert response.status_code == 404
    assert len(mock_post.call_args_list) == 1


def _request(
    *,
    headers: dict[str, str] | None = None,
    query_string: str = "",
) -> Request:
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/test",
        "headers": Headers(headers or {}).raw,
        "query_string": query_string.encode(),
    }
    request = Request(scope)
    request._query_params = QueryParams(query_string)  # noqa: SLF001
    return request


def _response(status_code=200, json_data=None, content=b"ok"):
    response = MagicMock()
    response.status_code = status_code
    response.json.return_value = json_data or {}
    response.content = content
    return response


def _auth_verify_ok(*args, **kwargs):
    url = args[0] if args else kwargs.get("url", "")
    if "/auth/verify" in url:
        return _response(200, {"user": {"username": "testuser", "role": "admin"}})
    return _response(200, {})


class _StatefulRedis:
    def __init__(self):
        self.values: dict[str, int | str] = {}

    def incr(self, key):
        self.values[key] = int(self.values.get(key, 0)) + 1
        return self.values[key]

    def expire(self, _key, _ttl):
        return True

    def scan_iter(self, pattern, count=100):
        del count
        return iter(key for key in self.values if fnmatch.fnmatch(key, pattern))

    def get(self, key):
        return self.values.get(key)


def test_invented_tokens_are_counted_by_address(asgi_client, monkeypatch):
    """Each one is a new session key, so no session limit would ever apply."""
    import asgi_app

    counts = {"n": 0}

    def incr(_key):
        counts["n"] += 1
        return counts["n"]

    monkeypatch.setattr(asgi_app.core.redis_client, "incr", incr)
    monkeypatch.setattr(asgi_app.core.redis_client, "expire", lambda *a: True)
    request = type("R", (), {"client": type("C", (), {"host": "203.0.113.9"})()})()
    assert not any(asgi_app._too_many_bad_tokens(request) for _ in range(120))
    assert asgi_app._too_many_bad_tokens(request)


@patch("requests.post")
def test_logout_without_a_body_reaches_the_auth_service(mock_post, asgi_client):
    """The console sends none. Failing here left the token usable."""
    mock_post.return_value = _response(200, {"message": "Successfully logged out"})

    response = asgi_client.post(
        "/api/v1/auth/logout", headers={"Authorization": "Bearer valid-token"}
    )

    assert response.status_code == 200
    assert mock_post.call_args.args[0].endswith("/api/v1/auth/logout")
    assert mock_post.call_args.kwargs["timeout"]


@pytest.mark.parametrize("method", ["GET", "PUT", "DELETE"])
def test_auth_proxy_bounds_its_wait(method, asgi_client):
    with patch(f"requests.{method.lower()}") as upstream:
        upstream.return_value = _response(200, {})
        asgi_client.request(method, "/api/v1/auth/profile")
    assert upstream.call_args.kwargs["timeout"]


@patch("requests.delete")
def test_auth_proxy_passes_on_an_empty_reply(mock_delete, asgi_client):
    reply = _requests_lib.Response()
    reply.status_code = 204
    mock_delete.return_value = reply

    response = asgi_client.delete("/api/v1/auth/scim/v2/Users/3")

    assert response.status_code == 204
    assert response.content == b""


@pytest.mark.parametrize(
    "method, path",
    [
        ("POST", "/api/v1/integrations"),
        ("POST", "/api/v1/integrations/a-1/test"),
        ("DELETE", "/api/v1/integrations/a-1"),
    ],
)
@pytest.mark.parametrize("role", ["viewer", "security_analyst"])
@patch("requests.post")
def test_sending_alerts_elsewhere_needs_admin(
    mock_post, role, method, path, asgi_client
):
    mock_post.return_value = _response(200, {"user": {"id": 3, "role": role}})

    response = asgi_client.request(
        method, path, headers={"Authorization": "Bearer valid-token"}, json={}
    )

    assert response.status_code == 403
    assert mock_post.call_count == 1  # only the token check


@patch("requests.post")
def test_identity_headers_from_the_client_are_not_passed_on(mock_post, asgi_client):
    def upstream(url, **_kwargs):
        if url.endswith("/auth/verify"):
            user = {"id": 3, "role": "admin", "tenant_id": 7}
            return _response(200, {"user": user})
        return _response(200, {})

    mock_post.side_effect = upstream
    forged = {
        "Authorization": "Bearer valid-token",
        "X-Internal-Service-Token": "forged",
        "X-Tenant-Id": "99",
        "X-Actor": "user:1",
    }
    with patch.dict(os.environ, {"INTERNAL_SERVICE_TOKEN": "real"}):
        for path in ("/api/v1/assess", "/api/v1/copilot/ask", "/api/v1/auth/login"):
            asgi_client.post(path, headers=forged, json={})
            sent = mock_post.call_args.kwargs["headers"]
            assert not {"forged", "99", "user:1"} & set(sent.values())


@pytest.mark.parametrize(
    "method, path, allowed",
    [
        ("POST", "ask", {"operator", "security_analyst", "admin"}),
        ("POST", "propose", {"operator", "security_analyst", "admin"}),
        ("POST", "summarize", {"operator", "security_analyst", "admin"}),
        ("GET", "proposals", {"operator", "security_analyst", "admin"}),
        ("POST", "confirm", {"admin"}),
    ],
)
def test_copilot_routes_admit_only_these_roles(method, path, allowed, asgi_client):
    admitted = set()
    for role in ("viewer", "auditor", "operator", "security_analyst", "admin"):
        user = _response(200, {"user": {"id": 1, "role": role}})
        with (
            patch.dict(os.environ, {"INTERNAL_SERVICE_TOKEN": "token"}),
            patch("requests.post", return_value=user),
            patch("requests.get", return_value=_response(200, {})),
        ):
            status = asgi_client.request(
                method,
                f"/api/v1/copilot/{path}",
                headers={"Authorization": "Bearer valid-token"},
                json={},
            ).status_code
        assert status in (200, 403)
        if status == 200:
            admitted.add(role)
    assert admitted == allowed


def test_the_sso_cookie_and_no_other_passes_through(asgi_client):
    """It ties a login to the browser that began it, so both must see it."""
    mark = "sentinel_sso=abc-_1; HttpOnly; Path=/api/v1/auth/sso; SameSite=Lax"
    begun, plain = _response(200, {}), _response(200, {})
    begun.headers = {"Set-Cookie": mark}
    plain.headers = {"Set-Cookie": "session=upstream"}

    with patch("requests.get", side_effect=[begun, plain]) as upstream:
        reply = asgi_client.get("/api/v1/auth/sso/oidc/login")
        assert reply.headers["set-cookie"] == mark
        assert "Cookie" not in upstream.call_args.kwargs["headers"]
        assert "set-cookie" not in asgi_client.get("/api/v1/auth/profile").headers

    for sent, passed in (
        ("theme=dark; sentinel_sso=abc-_1", "sentinel_sso=abc-_1"),
        ("theme=dark", None),
        ('sentinel_sso="a b"', None),
    ):
        asgi_client.cookies.clear()
        with patch("requests.post", return_value=plain) as upstream:
            asgi_client.post(
                "/api/v1/auth/sso/oidc/callback", json={}, headers={"Cookie": sent}
            )
        assert upstream.call_args.kwargs["headers"].get("Cookie") == passed


def _sign_in_as(asgi_app, monkeypatch, *, shared, status):
    store = _StatefulRedis()
    store.decr = lambda key: store.values.update({key: store.values[key] - 1})
    monkeypatch.setattr(asgi_app.core, "redis_client", store)
    monkeypatch.setattr(asgi_app, "_client", lambda _request: ("203.0.113.9", shared))
    monkeypatch.setattr(asgi_app.requests, "post", lambda *a, **k: _response(status))
    return store


def test_a_sign_in_counts_as_failed_until_it_is_known(asgi_client, monkeypatch):
    """Otherwise many at once would all pass before the first one has failed."""
    import asgi_app

    store = _sign_in_as(asgi_app, monkeypatch, shared=False, status=401)
    seen = []

    def post(*_args, **_kwargs):
        seen.append([v for k, v in store.values.items() if "auth_failed" in k])
        return _response(401, {"error": "Invalid credentials"})

    monkeypatch.setattr(asgi_app.requests, "post", post)
    monkeypatch.setattr(asgi_app, "_FAILED_SIGN_INS_PER_MINUTE", 3)
    codes = [
        asgi_client.post("/api/v1/auth/login", json={}).status_code for _ in range(5)
    ]
    assert codes == [401, 401, 401, 429, 429]
    assert seen == [[1], [2], [3]]


def test_a_sign_in_that_worked_is_not_counted(asgi_client, monkeypatch):
    import asgi_app

    store = _sign_in_as(asgi_app, monkeypatch, shared=False, status=200)
    monkeypatch.setattr(asgi_app, "_FAILED_SIGN_INS_PER_MINUTE", 3)
    for _ in range(6):
        assert asgi_client.post("/api/v1/auth/login", json={}).status_code == 200
    assert [v for k, v in store.values.items() if "auth_failed" in k] == [0]


def test_live_views_are_limited_and_given_back(monkeypatch):
    import asyncio

    import asgi_app

    closed = []

    def frames(*_args):
        try:
            while True:
                yield "data: x\n\n"
        finally:
            closed.append(True)

    monkeypatch.setattr(asgi_app.core, "_sse_pubsub_stream", frames)
    monkeypatch.setattr(asgi_app, "_STREAMS_EACH", 2)
    asgi_app._stream_threads.cache_clear()

    async def scenario():
        leave = asyncio.Event()
        shown = []

        async def receive():
            await leave.wait()
            return {"type": "http.disconnect"}

        async def send(message):
            shown.append(message)
            await asyncio.sleep(0.01)

        def view(user):
            return asgi_app._live_view({"id": user}, "c", "h")

        views = [view(1), view(1)]
        assert view(1).status_code == 429
        views.append(view(2))
        scope = {"type": "http", "asgi": {"spec_version": "2.0"}}
        running = [asyncio.create_task(v(scope, receive, send)) for v in views]
        while len(shown) < 9:
            await asyncio.sleep(0.01)
        leave.set()
        await asyncio.wait_for(asyncio.gather(*running), 5)

    asyncio.run(scenario())
    time.sleep(0.1)
    assert not asgi_app._streams and len(closed) == 3


def test_too_many_requests_is_passed_on_as_that(asgi_client, monkeypatch):
    import asgi_app

    _sign_in_as(asgi_app, monkeypatch, shared=False, status=429)
    assert asgi_client.post("/api/v1/auth/login", json={}).status_code == 429
