"""Node alert and optional-service endpoints: who may ask, and honest failure."""

import json
import socket
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

import alert_store
import asgi_app
import optional_services
from chain_store import ChainStoreError

NOW = datetime(2026, 12, 25, tzinfo=timezone.utc)
USER = {"id": 4, "username": "ana", "role": "security_analyst", "tenant_id": 1}
ROW = (
    9, NOW, "high", "nc", "web-01", "offensive tool 'nc'", "5-0", None,
    "new", None, None, 1000, "/usr/bin/nc", ["nc"], "nc -h", "ab" * 16,
)  # fmt: skip


@pytest.fixture
def client():
    asgi_app.limiter.enabled = False
    with (
        patch.object(asgi_app.core, "record_request"),
        patch.object(asgi_app, "require_current_user", lambda request: USER),
    ):
        yield TestClient(asgi_app.asgi)
    asgi_app.limiter.enabled = True


@pytest.fixture
def writes():
    """Records the order of the audit entry and the write it covers."""
    calls = MagicMock()
    calls.current.return_value = "new"
    calls.save.return_value = True
    calls.count.return_value = 57
    calls.save_like.return_value = 57
    with (
        patch.object(alert_store, "current_status", calls.current),
        patch.object(alert_store, "set_status", calls.save),
        patch.object(alert_store, "count_like", calls.count),
        patch.object(alert_store, "set_status_like", calls.save_like),
        patch.object(asgi_app.core, "audit_log", calls.audit),
    ):
        yield calls


CALLS = [
    ("GET", "/api/v1/node/alerts"),
    ("POST", "/api/v1/node/alerts/9/acknowledge"),
    ("POST", "/api/v1/node/alerts/9/resolve"),
]


@pytest.mark.parametrize("method, path", CALLS)
@pytest.mark.parametrize("role", ["viewer", "auditor", None])
def test_only_responders_see_or_handle_alerts(client, writes, method, path, role):
    user = {"id": 2, "role": role}
    with (
        patch.object(asgi_app, "require_current_user", lambda r: user),
        patch.object(alert_store, "_query") as query,
    ):
        assert client.request(method, path).status_code == 403
    query.assert_not_called()
    writes.save.assert_not_called()


@pytest.mark.parametrize("method, path", [*CALLS, ("GET", "/api/v1/node/services")])
def test_authentication_is_required(client, method, path):
    denied = JSONResponse({"error": "Authorization token required"}, status_code=401)
    with patch.object(asgi_app, "require_current_user", lambda r: denied):
        assert client.request(method, path).status_code == 401


def test_page_links_each_alert_to_its_chain(client):
    results = [[ROW], [("c-1", "Discovery", ["4-0", "5-0"])], [("new", 7)]]
    with patch.object(alert_store, "_query", side_effect=results):
        body = client.get("/api/v1/node/alerts").json()
    (alert,) = body["alerts"]
    assert alert["chain"] == {"chain_id": "c-1", "title": "Discovery"}
    assert alert["created_at"] == NOW.isoformat()
    assert body["by_status"] == {"new": 7, "acknowledged": 0, "resolved": 0}
    assert body["total"] == 7


@pytest.mark.parametrize(
    "query, limit, offset", [("limit=999&offset=-3", 100, 0), ("limit=x", 50, 0)]
)
def test_paging_is_bounded(client, query, limit, offset):
    with patch.object(alert_store, "_query", return_value=[]) as run:
        client.get(f"/api/v1/node/alerts?{query}")
    params = run.call_args_list[0].args[1]
    assert (params["limit"], params["offset"]) == (limit, offset)


def test_repeats_can_be_listed_as_one(client):
    chains = [("c-1", "Discovery", ["2-0"])]  # not the newest one's
    group = ROW + (57, NOW, 3, ["5-0", "2-0"])
    results = [[group], chains, [("new", 60)], [(4,)]]
    with patch.object(alert_store, "_query", side_effect=results):
        body = client.get("/api/v1/node/alerts?grouped=true").json()
    (alert,) = body["alerts"]
    assert (alert["times"], alert["commands"], alert["command"]) == (57, 3, "nc -h")
    assert (body["total"], body["by_status"]["new"]) == (4, 60)
    assert alert["chain"]["chain_id"] == "c-1" and "events" not in alert


@pytest.mark.parametrize(
    "query", ["severity=urgent", "status=ignored", "kind=x", "kind=" + "A" * 32]
)
def test_unknown_filters_are_refused(client, query):
    with patch.object(alert_store, "_query") as run:
        assert client.get(f"/api/v1/node/alerts?{query}").status_code == 400
    run.assert_not_called()


def test_database_outage_is_not_an_empty_list(client, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    assert client.get("/api/v1/node/alerts").status_code == 503
    assert client.post("/api/v1/node/alerts/9/resolve").status_code == 503


def test_change_is_audited_before_it_is_made(client, writes):
    rv = client.post("/api/v1/node/alerts/9/acknowledge")
    assert rv.json() == {"id": 9, "status": "acknowledged"}
    assert [c[0] for c in writes.mock_calls] == ["current", "audit", "save"]
    writes.save.assert_called_once_with(9, "acknowledged", "ana")
    entry = writes.audit.call_args
    assert entry.args[1] == "node_alert_acknowledged"
    assert entry.kwargs["actor"] == "user:4" and entry.kwargs["tenant_id"] == 1


def test_a_group_is_handled_as_one_and_the_record_says_how_many(client, writes):
    assert client.post("/api/v1/node/alerts/9/resolve?like=new").status_code == 200
    assert [c[0] for c in writes.mock_calls] == [
        "current", "count", "audit", "save_like",
    ]  # fmt: skip
    writes.save_like.assert_called_once_with(9, "new", "resolved", "ana")
    assert writes.audit.call_args.kwargs["detail"]["at_most"] == 57


def test_a_group_that_someone_else_handled_is_left_alone(client, writes):
    """The page showed new ones. That the latest is acknowledged by now must not
    turn this into resolving whatever else is acknowledged."""
    writes.current.return_value = "acknowledged"
    client.post("/api/v1/node/alerts/9/resolve?like=new")
    writes.save_like.assert_called_once_with(9, "new", "resolved", "ana")
    writes.count.return_value = 0
    rv = client.post("/api/v1/node/alerts/9/resolve?like=new")
    assert rv.status_code == 409
    assert writes.save_like.call_count == writes.audit.call_count == 1


@pytest.mark.parametrize("like", ["true", "resolved", ""])
def test_a_group_has_to_be_named_by_a_status(client, writes, like):
    rv = client.post(f"/api/v1/node/alerts/9/resolve?like={like}")
    assert rv.status_code == 400
    writes.audit.assert_not_called()


@pytest.mark.parametrize("query", ["", "?like=new"])
def test_nothing_changes_without_an_audit_record(client, writes, query):
    writes.audit.side_effect = asgi_app.core.AuditLogError("down")
    assert client.post(f"/api/v1/node/alerts/9/resolve{query}").status_code == 503
    writes.save.assert_not_called()
    writes.save_like.assert_not_called()


@pytest.mark.parametrize("current, code", [(None, 404), ("resolved", 409)])
def test_missing_and_resolved_alerts_are_left_alone(client, writes, current, code):
    writes.current.return_value = current
    assert client.post("/api/v1/node/alerts/9/acknowledge").status_code == code
    writes.audit.assert_not_called()
    writes.save.assert_not_called()


def test_losing_a_race_to_resolve_is_reported(client, writes):
    writes.save.return_value = False
    assert client.post("/api/v1/node/alerts/9/acknowledge").status_code == 409


@pytest.mark.parametrize("path", ["9/ignore", "0/resolve", f"{2**63}/resolve"])
def test_unknown_verbs_and_ids_are_404(client, writes, path):
    assert client.post(f"/api/v1/node/alerts/{path}").status_code == 404
    writes.save.assert_not_called()


# --- optional services


def test_absent_is_told_apart_from_broken():
    def resolve(host, port):
        if host == "hids-agent":
            raise socket.gaierror("Name or service not known")

    def connect(address, timeout):
        if address[0] == "compliance-engine":
            raise ConnectionRefusedError
        return MagicMock()

    store = MagicMock(get=MagicMock(return_value=None))
    with (
        patch.object(optional_services.socket, "getaddrinfo", resolve),
        patch.object(optional_services.socket, "create_connection", connect),
    ):
        states = optional_services.states(store, asgi_app.core.CONFIG)
    assert states == {
        "data-collector": "running",
        "compliance-engine": "not_responding",
        "hardening-service": "running",
        "hids-agent": "not_installed",
    }
    assert json.loads(store.set.call_args.args[1]) == states


def test_any_signed_in_user_gets_the_cached_answer(client, monkeypatch):
    monkeypatch.setenv("SENTINEL_VERSION", "2.5.0")
    store = MagicMock(get=MagicMock(return_value='{"hids-agent": "running"}'))
    with (
        patch.object(
            asgi_app, "require_current_user", lambda r: {"id": 2, "role": "viewer"}
        ),
        patch.object(asgi_app.core, "redis_client", store),
        patch.object(optional_services, "_probe") as probe,
    ):
        body = client.get("/api/v1/node/services").json()
    assert body == {"services": {"hids-agent": "running"}, "version": "2.5.0"}
    probe.assert_not_called()


# --- statistics


def test_statistics_say_unknown_rather_than_zero(monkeypatch):
    monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "test")
    down = asgi_app.requests.exceptions.ConnectionError("down")
    with (
        patch.object(asgi_app.core, "redis_client", MagicMock(get=lambda key: None)),
        patch.object(asgi_app.core.requests, "get", side_effect=down),
        patch.object(alert_store, "totals", side_effect=ChainStoreError("down")),
    ):
        stats = asgi_app.core._fetch_downstream_stats()
    assert set(stats.values()) == {None}
