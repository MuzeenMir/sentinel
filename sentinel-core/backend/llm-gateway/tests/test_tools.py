"""Tests for the grounded tool registry.

Upstream services are faked; no real HTTP. The propose tool must make NO
network call (advisory-only invariant).
"""

import pytest

from tools import ToolRegistry, UnknownToolError


class FakeResp:
    def __init__(self, data, status=200):
        self._data = data
        self.status_code = status

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class FakeSession:
    def __init__(self, get_data=None, fail=False):
        self.calls = []
        self._get_data = get_data or {}
        self.fail = fail

    def get(self, url, headers=None, params=None, timeout=None):
        self.calls.append(("GET", url, headers or {}, params or {}))
        if self.fail:
            raise ConnectionError("upstream down")
        return FakeResp(self._get_data)

    def post(self, *a, **k):  # pragma: no cover - should never be called by reads
        self.calls.append(("POST", a, k))
        raise AssertionError("propose tool must not make HTTP calls")


def _registry(session, **cfg):
    config = {
        "ai_engine_url": "http://ai-engine:5003",
        "api_gateway_url": "http://api-gateway:8080",
        "policy_url": "http://policy-orchestrator:5004",
    }
    config.update(cfg)
    return ToolRegistry(
        config=config, session=session, service_token="tok-123", may_read_audit=True
    )


def test_definitions_expose_the_tools_with_schemas():
    reg = _registry(FakeSession())
    defs = reg.definitions()
    names = {d["name"] for d in defs}
    assert names == {
        "get_audit_events",
        "get_enforcement_state",
        "get_node_alerts",
        "propose_reversible_action",
    }
    for d in defs:
        assert d["input_schema"]["type"] == "object"
        assert d["description"]


def test_get_enforcement_state_calls_policy_orchestrator():
    session = FakeSession(get_data={"entity_id": "h1", "state": "blocked"})
    reg = _registry(session)

    out = reg.execute("get_enforcement_state", {"entity_id": "h1"})

    assert out["ok"] is True
    assert "policy-orchestrator:5004" in session.calls[0][1]
    assert out["result"]["state"] == "blocked"


def test_propose_action_makes_no_http_call_and_is_not_executed(monkeypatch):
    monkeypatch.setenv("COPILOT_PROPOSAL_SIGNING_KEY", "k")
    session = FakeSession()  # .post raises if called
    reg = _registry(session)

    out = reg.execute(
        "propose_reversible_action",
        {
            "entity_id": "h1",
            "action_type": "block",
            "ttl_seconds": 900,
            "rationale": "repeated failed logins",
        },
    )

    assert session.calls == []  # zero network calls
    assert out["ok"] is True
    assert out["result"]["executed"] is False
    assert out["result"]["reversible"] is True
    assert out["result"]["ttl_seconds"] == 900
    assert out["result"]["proposal_id"]


def test_http_failure_is_fail_soft():
    reg = _registry(FakeSession(fail=True))
    out = reg.execute("get_enforcement_state", {"entity_id": "h1"})
    assert out["ok"] is False
    assert out["record_ids"] == []
    assert "error" in out


def test_unknown_tool_raises():
    reg = _registry(FakeSession())
    with pytest.raises(UnknownToolError):
        reg.execute("delete_everything", {})


# --- anti-SSRF / path-injection: entity_id is attacker/LLM-controlled --------


def test_enforcement_state_rejects_path_injection_without_network():
    session = FakeSession(get_data={})
    reg = _registry(session)
    out = reg.execute("get_enforcement_state", {"entity_id": "h1/../../secret"})
    assert out["ok"] is False
    assert session.calls == []


def test_audit_events_rejects_injection_without_network():
    session = FakeSession(get_data={"events": []})
    reg = _registry(session)
    out = reg.execute("get_audit_events", {"entity_id": "h1 OR 1=1", "window": "24h"})
    assert out["ok"] is False
    assert session.calls == []


def test_valid_entity_id_with_safe_punctuation_allowed():
    session = FakeSession(get_data={"id": "s1", "score": 0.5})
    reg = _registry(session)
    out = reg.execute("get_enforcement_state", {"entity_id": "host-1.local_2"})
    assert out["ok"] is True
    assert session.calls and "host-1.local_2" in session.calls[0][1]


# --- get_node_alerts: the analyst reads the local detector's output -----------
# This tool reads the migration-owned node_alerts table directly (single-host,
# offline). The DB is injected, so tests need neither psycopg2 nor a live PG.

import uuid as _uuid  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from decimal import Decimal  # noqa: E402

_NODE_COLS = [
    ("id",),
    ("alert_id",),
    ("event_type",),
    ("severity",),
    ("score",),
    ("pid",),
    ("uid",),
    ("comm",),
    ("exe",),
    ("hostname",),
    ("source_event_id",),
    ("summary",),
    ("status",),
    ("created_at",),
]


class _FakeNodeCursor:
    def __init__(self, rows, sink):
        self._rows = rows
        self._sink = sink
        self.description = _NODE_COLS

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self._sink.append((sql, params))

    def fetchall(self):
        return self._rows


class _FakeNodeConn:
    def __init__(self, rows, sink):
        self._rows = rows
        self._sink = sink
        self.closed = False

    def cursor(self):
        return _FakeNodeCursor(self._rows, self._sink)

    def close(self):
        self.closed = True


def _node_db(rows, sink, raise_exc=None):
    def factory():
        if raise_exc is not None:
            raise raise_exc
        return _FakeNodeConn(rows, sink)

    return factory


def _node_registry(rows=None, sink=None, raise_exc=None):
    sink = sink if sink is not None else []
    return ToolRegistry(
        config={"policy_url": "x"},
        session=FakeSession(),
        service_token="t",
        db_connect=_node_db(rows or [], sink, raise_exc),
    )


def _row(id_, severity, score, comm):
    return (
        id_,
        _uuid.uuid4(),
        "execve",
        severity,
        Decimal(str(score)),
        4242,
        0,
        comm,
        f"/usr/bin/{comm}",
        "host-1",
        "1.0:1",
        f"offensive tool '{comm}'",
        "new",
        datetime(2026, 6, 27, 12, 0, tzinfo=timezone.utc),
    )


def test_get_node_alerts_returns_alerts_and_record_ids():
    rows = [_row(2, "critical", 0.95, "nc"), _row(1, "high", 0.7, "socat")]
    reg = _node_registry(rows=rows)
    out = reg.execute("get_node_alerts", {})
    assert out["ok"] is True
    alerts = out["result"]["alerts"]
    assert len(alerts) == 2
    assert out["record_ids"] == ["node_alert:2", "node_alert:1"]
    # non-JSON-native types are coerced for the model to read
    assert alerts[0]["severity"] == "critical"
    assert isinstance(alerts[0]["score"], float) and alerts[0]["score"] == 0.95
    assert isinstance(alerts[0]["created_at"], str)
    assert isinstance(alerts[0]["alert_id"], str)


def test_get_node_alerts_severity_filter_parameterized_and_limit_capped():
    sink = []
    reg = _node_registry(rows=[_row(1, "critical", 0.95, "nc")], sink=sink)
    out = reg.execute("get_node_alerts", {"severity": "critical", "limit": 9999})
    assert out["ok"] is True
    sql, params = sink[0]
    assert "severity = %s" in sql.lower()
    assert "critical" in params
    assert params[-1] == 100  # limit capped


def test_get_node_alerts_rejects_unknown_severity():
    reg = _node_registry(rows=[])
    out = reg.execute("get_node_alerts", {"severity": "pwned"})
    assert out["ok"] is False
    assert "severity" in out["error"]


def test_get_node_alerts_fail_soft_on_db_error():
    reg = _node_registry(raise_exc=RuntimeError("DATABASE_URL not set"))
    out = reg.execute("get_node_alerts", {})
    assert out["ok"] is False
    assert out["record_ids"] == []


# --- audit events ----------------------------------------------------------


def _audit_registry(rows=(), tenant_id=7, may_read_audit=True):
    sink = []
    registry = ToolRegistry(
        config={"policy_url": "x"},
        session=FakeSession(),
        service_token="t",
        db_connect=_node_db(list(rows), sink),
        tenant_id=tenant_id,
        may_read_audit=may_read_audit,
    )
    return registry, sink


def test_audit_events_come_from_the_audit_log_of_the_callers_tenant():
    when = datetime(2026, 12, 25, 3, 0)
    registry, sink = _audit_registry(
        [(41, when, "policy", "enforcement_applied", None, "alert-9")]
    )

    out = registry.execute("get_audit_events", {"entity_id": "alert-9", "window": "2d"})

    assert out["ok"] is True
    assert out["record_ids"] == ["audit:41"]
    assert out["result"]["events"][0]["timestamp"] == when.isoformat()
    (scope, scope_args), (query, query_args) = sink
    assert "app.tenant_id" in scope and scope_args == ("7",)
    assert "FROM audit_log" in query and "ip_address" not in query
    assert query_args[:4] == (7, "alert-9", "alert-9", 48)


def test_audit_events_need_a_tenant():
    registry, sink = _audit_registry(tenant_id=None)
    assert registry.execute("get_audit_events", {"entity_id": "h1"})["ok"] is False
    assert sink == []


@pytest.mark.parametrize("window", ["1 day", "24h; x", "-1h", "9999h", "h"])
def test_audit_events_refuse_an_unclear_window(window):
    registry, sink = _audit_registry()
    out = registry.execute("get_audit_events", {"entity_id": "h1", "window": window})
    assert out["ok"] is False
    assert sink == []


def test_audit_events_are_for_admins():
    registry, sink = _audit_registry(may_read_audit=False)
    out = registry.execute("get_audit_events", {"entity_id": "h1"})
    assert out["ok"] is False
    assert sink == []
