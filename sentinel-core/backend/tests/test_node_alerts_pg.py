"""The alert read model and operator decisions against a migrated Postgres.

Marked ``integration``; see test_chain_pipeline for how it skips. The store
connects as ``sentinel_app`` when AUDIT_TEST_DATABASE_URL names that role, so
missing grants fail here rather than on a node.
"""

import json
import os
import sys
import time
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


def _alert(
    cur, host, severity="high", event_id=None, summary="test", command=None, args=None
):
    cur.execute(
        "INSERT INTO node_alerts (event_type, severity, comm, hostname, "
        "source_event_id, summary, command, detail) "
        "VALUES ('execve', %s, 'nc', %s, %s, %s, %s, %s) RETURNING id",
        (
            severity,
            host,
            event_id or f"{uuid.uuid4().hex}-0",
            summary,
            command,
            json.dumps({"args": args or [command]}),
        ),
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
            "INSERT INTO node_alert_triage (alert_id, grounded, triage_text, kind) "
            "SELECT id, %s, %s, kind FROM node_alerts WHERE id = %s",
            (grounded, text, _alert(cur, host, summary=text)),
        )
    _alert(cur, host, summary="cited")  # the same kind, so the same explanation
    shown = [a["triage_text"] for a in _mine(alert_store.list_alerts(), host)]
    assert shown == ["cited", None, "cited"]


def test_repeats_are_shown_and_handled_as_one(node):
    import alert_store

    cur, host = node

    def groups(status=None):
        page = alert_store.list_alerts(status=status, limit=100, grouped=True)
        return [(a["id"], a["times"], a["commands"]) for a in _mine(page, host)]

    before = alert_store.list_alerts(grouped=True)["total"]
    first, second = (_alert(cur, host, command=c) for c in ("nc a", "nc b"))
    other = _alert(cur, host, summary="something else")
    third = _alert(cur, host, command="nc a")
    _alert(cur, f"{host}-2")  # another host is another kind
    cur.execute("DELETE FROM node_alerts WHERE hostname = %s", (f"{host}-2",))
    assert groups() == [(third, 3, 2), (other, 1, 1)]
    assert alert_store.list_alerts(grouped=True)["total"] == before + 2
    kind = _mine(alert_store.list_alerts(), host)[0]["kind"]
    each = alert_store.list_alerts(kind=kind)["alerts"]
    assert [a["id"] for a in each] == [third, second, first]

    # One raised after the page was loaded is not swept up with the rest.
    later = _alert(cur, host, command="nc evil")
    assert alert_store.count_like(third, "new") == 3
    assert alert_store.set_status_like(third, "new", "acknowledged", "ana") == 3
    assert groups("new") == [(later, 1, 1), (other, 1, 1)]
    assert groups("acknowledged") == [(third, 3, 2)]
    assert alert_store.set_status(second, "resolved", "ana")
    assert alert_store.set_status_like(third, "acknowledged", "resolved", "ben") == 2
    cur.execute(
        "SELECT changed_by FROM node_alert_status WHERE alert_id = %s", (second,)
    )
    assert cur.fetchone()[0] == "ana"


def test_commands_that_only_look_the_same_are_counted_apart(node):
    import alert_store

    cur, host = node
    event = f"{uuid.uuid4().hex}-0"
    for tail in ("harmless", "harmful"):
        padded = ["bash", "-c", "x" * 700 + tail]
        _alert(cur, host, event_id=event, command="bash -c xxx…", args=padded)
        event = None
    (group,) = _mine(alert_store.list_alerts(grouped=True), host)
    assert (group["times"], group["commands"]) == (2, 2)


def test_a_group_shows_the_chain_of_any_member(node):
    import alert_store

    cur, host = node
    event = f"{uuid.uuid4().hex}-0"
    _alert(cur, host, event_id=event)
    _alert(cur, host)
    chain_id = _chain(cur, host, [event], "open", "Whole")
    (group,) = _mine(alert_store.list_alerts(grouped=True), host)
    assert group["chain"]["chain_id"] == chain_id


def test_similar_names_are_not_taken_for_the_same_kind(node):
    cur, host = node
    kinds = set()
    for comm, exe in (("a", "bc"), ("ab", "c"), ("abc", None), (None, "abc")):
        cur.execute(
            "INSERT INTO node_alerts (event_type, comm, exe, hostname, summary) "
            "VALUES ('execve', %s, %s, %s, 's') RETURNING kind",
            (comm, exe, host),
        )
        kinds.add(cur.fetchone()[0])
    assert len(kinds) == 4


@pytest.fixture
def llm_gateway(monkeypatch):
    monkeypatch.syspath_prepend(os.path.join(_BACKEND, "llm-gateway"))


def _propose(cur, alert_id, grounded=None, text=None):
    now = int(time.time())
    proposal = {
        "proposal_id": f"p{alert_id}",
        "issued_at": now,
        "ttl_seconds": 900,
        "approve_by": now + 900,
    }
    cur.execute(
        "INSERT INTO node_alert_triage (alert_id, kind, status, attempts, grounded, "
        "triage_text, citations, proposal) "
        "SELECT id, kind, %s, 0, %s, %s, '[]', %s FROM node_alerts WHERE id = %s",
        (
            "triaged" if grounded else "pending",
            grounded,
            text,
            json.dumps(proposal),
            alert_id,
        ),
    )


def test_repeats_do_not_push_other_approvals_out(node, llm_gateway):
    from triage_store import list_pending_proposals

    cur, host = node
    lone = _alert(cur, host, severity="high", summary="the one that matters")
    _propose(cur, lone)
    flood = [_alert(cur, host, severity="critical") for _ in range(8)]
    for alert_id in flood:
        _propose(cur, alert_id, grounded=alert_id == flood[2], text="what it means")
    queue = list_pending_proposals(cur.connection, limit=200)
    mine = [i for i in queue if i["hostname"] == host]
    assert [i["alert_id"] for i in mine] == [flood[-1], lone, *flood[-2::-1]]
    for item in mine:
        if item["alert_id"] != lone:
            assert item["triage_text"] == "what it means"
            assert (item["times"], item["explained_for"]) == (8, flood[2])


def test_a_kind_is_explained_once(node, llm_gateway):
    from triage_worker import TriageWorker

    cur, host = node
    worker = TriageWorker(context_factory=lambda: None, batch_size=1000)

    def waiting():
        rows = worker.fetch_untriaged(cur.connection)
        return [r["id"] for r in rows if r["hostname"] == host]

    first, second = _alert(cur, host), _alert(cur, host)
    other = _alert(cur, host, summary="something else")
    assert waiting() == [other, second, first]
    _propose(cur, second, grounded=True, text="what it means")
    assert waiting() == [other]


def test_a_kind_the_model_fails_at_does_not_keep_the_others_waiting(node, llm_gateway):
    from triage_worker import TriageWorker

    cur, host = node
    worker = TriageWorker(context_factory=lambda: None, max_attempts=3)
    worker.batch_size = 1000
    lone = _alert(cur, host, severity="high", summary="waits its turn")
    tried = []
    for _ in range(6):  # each time a new one, more severe, of the same kind
        _alert(cur, host, severity="critical", summary="cannot be explained")
        rows = worker.fetch_untriaged(cur.connection)
        first = next((r for r in rows if r["hostname"] == host), None)
        tried.append(first["id"])
        outcome = {
            "status": "failed", "grounded": False, "text": None, "citations": [],
            "provenance": {}, "proposal": None, "error": "no citation",
        }  # fmt: skip
        if first["id"] != lone:
            worker.record(cur.connection, first, outcome)
    assert tried[1] == lone and set(tried[1:]) == {lone}
    cur.execute("DELETE FROM node_alerts WHERE id = %s", (lone,))
    rest = 0
    while mine := [
        r for r in worker.fetch_untriaged(cur.connection) if r["hostname"] == host
    ]:
        worker.record(cur.connection, mine[0], outcome)
        rest += 1
    assert rest == 2  # three attempts at the kind, however many alerts there are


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


def test_only_what_is_old_is_deleted_and_the_audit_log_stays(node, monkeypatch):
    import psycopg2

    monkeypatch.syspath_prepend(os.path.join(_BACKEND, "ai-engine"))
    from retention import Retention

    cur, host = node
    old, recent = _alert(cur, host), _alert(cur, host)
    _propose(cur, old)
    cur.execute(
        "INSERT INTO node_alert_status (alert_id, status, changed_by) "
        "VALUES (%s, 'resolved', 'ana')",
        (old,),
    )
    chain = _chain(cur, host, ["1-0"], "open", "Old")
    _chain(cur, host, ["2-0"], "open", "Recent")
    # Far older than anything another test may have left here.
    cur.execute(
        "UPDATE node_alerts SET created_at = now() - interval '9000 days' "
        "WHERE id = %s",
        (old,),
    )
    cur.execute(
        "UPDATE node_chains SET last_seen = now() - interval '9000 days' "
        "WHERE chain_id = %s",
        (chain,),
    )
    cur.execute("SELECT count(*) FROM audit_log")
    audited = cur.fetchone()
    conn = psycopg2.connect(OWNER_URL)
    assert Retention(8000).step(conn) == 2
    conn.close()
    cur.execute("SELECT id FROM node_alerts WHERE hostname = %s", (host,))
    assert cur.fetchall() == [(recent,)]
    cur.execute("SELECT title FROM node_chains WHERE hostname = %s", (host,))
    assert cur.fetchall() == [("Recent",)]
    for table in ("node_alert_triage", "node_alert_status"):
        cur.execute(f"SELECT count(*) FROM {table} WHERE alert_id = %s", (old,))
        assert cur.fetchone() == (0,)
    cur.execute("SELECT count(*) FROM audit_log")
    assert cur.fetchone() == audited
