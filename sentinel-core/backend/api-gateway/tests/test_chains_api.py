"""Chain endpoints: authentication, bounds, and outage versus absence."""

import uuid
from datetime import datetime, timezone
from decimal import Decimal
from unittest.mock import MagicMock, patch

import pytest
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

import asgi_app
import chain_store

CHAIN_ID = str(uuid.uuid4())
USER = {"id": 1, "role": "security_analyst"}
NOW = datetime(2026, 12, 24, tzinfo=timezone.utc)
SUMMARY = (
    CHAIN_ID, "web-01", "open", None, "emergent", "high", Decimal("0.8123"),
    "Discovery", ["discovery"], ["T1033"], 4, NOW, NOW, NOW, None,
)  # fmt: skip


@pytest.fixture
def client():
    # Rate limiting and request counters need Redis; neither is under test.
    asgi_app.limiter.enabled = False
    with (
        patch.object(asgi_app.core, "record_request"),
        patch.object(asgi_app, "require_current_user", lambda request: USER),
    ):
        yield TestClient(asgi_app.asgi)
    asgi_app.limiter.enabled = True


@pytest.mark.parametrize("path", ["/api/v1/chains", f"/api/v1/chains/{CHAIN_ID}"])
def test_authentication_is_required(client, path):
    denied = JSONResponse({"error": "Authorization token required"}, status_code=401)
    with (
        patch.object(asgi_app, "require_current_user", lambda request: denied),
        patch.object(chain_store, "_query") as query,
    ):
        assert client.get(path).status_code == 401
    query.assert_not_called()


@pytest.mark.parametrize("path", ["/api/v1/chains", f"/api/v1/chains/{CHAIN_ID}"])
@pytest.mark.parametrize("role", ["viewer", "auditor", None])
def test_command_lines_are_only_for_responders(client, path, role):
    with (
        patch.object(
            asgi_app, "require_current_user", lambda r: {"id": 2, "role": role}
        ),
        patch.object(chain_store, "_query") as query,
    ):
        assert client.get(path).status_code == 403
    query.assert_not_called()


@pytest.mark.parametrize("asked, used", [("9999", 200), ("-5", 1), ("x", 50)])
def test_limit_is_clamped(client, asked, used):
    with patch.object(chain_store, "_query", return_value=[SUMMARY]) as query:
        rv = client.get(f"/api/v1/chains?limit={asked}")
    assert query.call_args.args[1] == (used,)
    assert rv.json()["chains"][0]["score"] == 0.8123


def test_detail_includes_graph_and_alerts(client):
    alert = (7, "1-0", "high", "offensive tool 'nc'", None)
    with patch.object(
        chain_store,
        "_query",
        side_effect=[[(*SUMMARY, {"nodes": []}, ["1-0"])], [alert]],
    ):
        body = client.get(f"/api/v1/chains/{CHAIN_ID}").json()
    assert body["graph"] == {"nodes": []}
    assert body["alerts"][0]["id"] == 7


def test_unknown_and_malformed_ids_are_404(client):
    with patch.object(chain_store, "_query", return_value=[]) as query:
        assert client.get(f"/api/v1/chains/{CHAIN_ID}").status_code == 404
        query.reset_mock()
        assert client.get("/api/v1/chains/not-a-uuid").status_code == 404
        query.assert_not_called()


def test_database_outage_is_503_not_an_empty_list(client, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert client.get("/api/v1/chains").status_code == 503


def test_overview_reports_when_the_sensor_was_last_heard(client):
    groups = [{"name": "node-detector", "last-delivered-id": "1766570100000-3"}]
    stream = MagicMock()
    stream.xrevrange.return_value = [("1766570400000-0", {})]
    stream.xinfo_groups.return_value = groups
    with (
        patch.object(asgi_app.core, "redis_client", stream),
        patch.object(chain_store, "_query", side_effect=[[("high", 2)], [(NOW, 3)]]),
    ):
        body = client.get("/api/v1/node/overview").json()
    assert body["last_event_at"] == "2025-12-24T10:00:00+00:00"
    assert body["detector_seconds_behind"] == 300
    assert body["chains_by_severity"] == {"high": 2}
    assert body["alerts_by_hour"] == [{"hour": NOW.isoformat(), "alerts": 3}]


def test_overview_does_not_mistake_silence_for_an_outage(client):
    silent = type("R", (), {"xrevrange": lambda self, name, count: []})()
    with (
        patch.object(asgi_app.core, "redis_client", silent),
        patch.object(chain_store, "_query", return_value=[]),
    ):
        assert client.get("/api/v1/node/overview").json()["last_event_at"] is None
    with patch.object(asgi_app.core, "redis_client", object()):
        assert client.get("/api/v1/node/overview").status_code == 503
