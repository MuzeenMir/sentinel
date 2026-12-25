"""The alert read model and operator decisions against a migrated Postgres.

Marked ``integration``; see test_chain_pipeline for how it skips. The store
connects as ``sentinel_app`` when AUDIT_TEST_DATABASE_URL names that role, so
missing grants fail here rather than on a node.
"""

import json
import os
import sys
import uuid

import pytest

_BACKEND = os.path.join(os.path.dirname(__file__), "..")
for _dir in ("api-gateway", ""):
    sys.path.insert(0, os.path.join(_BACKEND, _dir))

pytestmark = pytest.mark.integration

OWNER_URL = os.environ.get(
    "NODE_E2E_DATABASE_URL", "postgresql://sentinel:sentinel@localhost:5432/sentinel"
)
APP_URL = os.environ.get("AUDIT_TEST_DATABASE_URL", OWNER_URL)


@pytest.fixture
def node(monkeypatch):
    psycopg2 = pytest.importorskip("psycopg2")
    try:
        conn = psycopg2.connect(OWNER_URL)
    except Exception:
        if os.environ.get("NODE_E2E_REQUIRE"):
            pytest.fail("PostgreSQL unreachable but NODE_E2E_REQUIRE is set")
        pytest.skip("PostgreSQL not reachable")
        return
    conn.autocommit = True
    monkeypatch.setenv("DATABASE_URL", APP_URL)
    host = f"alert-test-{uuid.uuid4().hex[:8]}"
    with conn.cursor() as cur:
        yield cur, host
        cur.execute("DELETE FROM node_alerts WHERE hostname = %s", (host,))
        cur.execute("DELETE FROM node_chains WHERE hostname = %s", (host,))
    conn.close()


def _alert(cur, host, severity="high", event_id=None):
    cur.execute(
        "INSERT INTO node_alerts (event_type, severity, comm, hostname, "
        "source_event_id, summary) VALUES ('execve', %s, 'nc', %s, %s, 'test') "
        "RETURNING id",
        (severity, host, event_id or f"{uuid.uuid4().hex}-0"),
    )
    return cur.fetchone()[0]


def _chain(cur, host, event_ids, status, title):
    chain_id = str(uuid.uuid4())
    cur.execute(
        "INSERT INTO node_chains (chain_id, anchor_event_id, hostname, status, "
        "origin, severity, score, title, tactics, techniques, event_ids, "
        "step_count, graph, first_seen, last_seen, detected_at) VALUES "
        "(%s, %s, %s, %s, 'alert', 'high', 0.9, %s, '[]', '[]', %s, 1, '{}', "
        "now(), now(), now())",
        (chain_id, event_ids[0], host, status, title, json.dumps(event_ids)),
    )
    return chain_id


def _mine(page, host):
    return [a for a in page["alerts"] if a["hostname"] == host]


def test_filters_paging_and_counts_agree(node):
    import alert_store

    cur, host = node
    before = alert_store.list_alerts(severity="low")["by_status"]
    ids = [_alert(cur, host, "low") for _ in range(3)]
    assert alert_store.set_status(ids[0], "acknowledged", "ana")

    pages = [alert_store.list_alerts("low", None, 2, offset) for offset in (0, 2)]
    assert [a["id"] for p in pages for a in _mine(p, host)] == ids[::-1]
    after = pages[0]["by_status"]
    assert after["new"] == before["new"] + 2
    assert after["acknowledged"] == before["acknowledged"] + 1
    assert pages[0]["total"] == sum(after.values())

    (handled,) = _mine(alert_store.list_alerts("low", "acknowledged"), host)
    assert (handled["id"], handled["changed_by"]) == (ids[0], "ana")
    assert _mine(alert_store.list_alerts("critical"), host) == []


def test_alert_links_to_the_open_chain_not_the_one_it_absorbed(node):
    import alert_store

    cur, host = node
    event = f"{uuid.uuid4().hex}-0"
    _alert(cur, host, event_id=event)
    _alert(cur, host)
    chain_id = _chain(cur, host, [event, "other"], "open", "Whole")
    _chain(cur, host, [event], "merged", "Part")

    alone, linked = _mine(alert_store.list_alerts(), host)
    assert linked["chain"] == {"chain_id": chain_id, "title": "Whole"}
    assert alone["chain"] is None


def test_ungrounded_triage_is_not_shown(node):
    import alert_store

    cur, host = node
    for grounded, text in ((True, "cited"), (False, "guessed")):
        cur.execute(
            "INSERT INTO node_alert_triage (alert_id, grounded, triage_text) "
            "VALUES (%s, %s, %s)",
            (_alert(cur, host), grounded, text),
        )
    shown = [a["triage_text"] for a in _mine(alert_store.list_alerts(), host)]
    assert shown == [None, "cited"]


def test_resolved_is_final_and_evidence_is_untouched(node):
    import alert_store

    cur, host = node
    alert_id = _alert(cur, host)
    assert alert_store.current_status(alert_id) == "new"
    assert alert_store.set_status(alert_id, "resolved", "ana")
    assert not alert_store.set_status(alert_id, "acknowledged", "ben")
    assert alert_store.current_status(alert_id) == "resolved"
    assert alert_store.current_status(2**62) is None
    cur.execute("SELECT status FROM node_alerts WHERE id = %s", (alert_id,))
    assert cur.fetchone()[0] == "new"


def test_change_through_the_api_leaves_an_audit_record(node):
    pytest.importorskip("fastapi")
    from unittest.mock import patch

    import asgi_app
    from fastapi.testclient import TestClient

    cur, host = node
    alert_id = _alert(cur, host)
    cur.execute("SELECT id FROM tenants ORDER BY id LIMIT 1")
    user = {
        "id": 1,
        "username": "ana",
        "role": "operator",
        "tenant_id": cur.fetchone()[0],
    }
    asgi_app.limiter.enabled = False
    try:
        with (
            patch.object(asgi_app.core, "record_request"),
            patch.object(asgi_app, "require_current_user", lambda request: user),
        ):
            rv = TestClient(asgi_app.asgi).post(
                f"/api/v1/node/alerts/{alert_id}/resolve"
            )
    finally:
        asgi_app.limiter.enabled = True
    assert rv.status_code == 200, rv.text
    cur.execute(
        "SELECT action, details->'detail'->>'to' FROM audit_log WHERE resource_id = %s",
        (f"node_alert:{alert_id}",),
    )
    assert cur.fetchall() == [("node_alert_resolved", "resolved")]


def test_app_role_may_record_decisions_but_not_erase_them(node):
    cur, _ = node
    cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app'")
    if cur.fetchone() is None:
        pytest.skip("sentinel_app role not provisioned")
    for table, privilege, allowed in (
        ("node_alert_status", "INSERT", True),
        ("node_alert_status", "UPDATE", False),  # as a whole; see below
        ("node_alert_status", "DELETE", False),
        ("node_alert_status", "TRUNCATE", False),
        ("node_alerts", "UPDATE", False),
    ):
        cur.execute(
            "SELECT has_table_privilege('sentinel_app', %s, %s)", (table, privilege)
        )
        assert cur.fetchone()[0] is allowed, (table, privilege)
    for column, allowed in (("status", True), ("alert_id", False)):
        cur.execute(
            "SELECT has_column_privilege("
            "'sentinel_app', 'node_alert_status', %s, 'UPDATE')",
            (column,),
        )
        assert cur.fetchone()[0] is allowed, column


def test_a_decision_cannot_be_moved_to_another_alert(node):
    import alert_store
    import psycopg2

    cur, host = node
    first, second = _alert(cur, host), _alert(cur, host)
    assert alert_store.set_status(first, "resolved", "mir")
    if APP_URL == OWNER_URL:
        pytest.skip("needs AUDIT_TEST_DATABASE_URL for the app role")
    conn = psycopg2.connect(APP_URL)
    try:
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            conn.cursor().execute(
                "UPDATE node_alert_status SET alert_id = %s WHERE alert_id = %s",
                (second, first),
            )
    finally:
        conn.close()


def test_the_copilot_sees_what_was_decided(node):
    sys.path.insert(0, os.path.join(_BACKEND, "llm-gateway"))
    import alert_store
    import tools

    cur, host = node
    waiting, done = _alert(cur, host, "low"), _alert(cur, host, "low")
    assert alert_store.set_status(done, "resolved", "mir")
    out = tools.ToolRegistry(session=object()).execute(
        "get_node_alerts", {"severity": "low", "limit": 100}
    )
    assert out["ok"], out
    status = {a["id"]: a["status"] for a in out["result"]["alerts"]}
    assert (status[waiting], status[done]) == ("new", "resolved")
