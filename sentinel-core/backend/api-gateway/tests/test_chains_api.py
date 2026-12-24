"""Chain endpoints: authentication, bounds, and outage versus absence."""

import uuid
from datetime import datetime, timezone
from decimal import Decimal
from unittest.mock import patch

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
