"""The undo records, against a real PostgreSQL with the migrations applied.

Skipped unless both URLs are set: the reaper works as the owner, and the policy
orchestrator as ``sentinel_app``, which row-level security applies to.
"""

import os
from datetime import datetime, timedelta, timezone

import pytest

from _lib import responder_wire
from containment import Containment, state_of
from enforcement_actions import EnforcementActionStore
from enforcement_reaper import EnforcementReaper
from vendors.vendor_factory import VendorFactory

psycopg2 = pytest.importorskip("psycopg2")

OWNER_URL = os.environ.get("TEST_OWNER_DATABASE_URL")
APP_URL = os.environ.get("TEST_APP_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not (OWNER_URL and APP_URL), reason="no migrated test database configured"
)

RULES = [{"action": "DENY", "source_ip": "203.0.113.5"}]


@pytest.fixture
def sql():
    conn = psycopg2.connect(OWNER_URL)
    conn.autocommit = True
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO tenants (id, name) VALUES (1, 't') ON CONFLICT DO NOTHING"
        )
        yield lambda statement, *params: cur.execute(statement, params) or cur
        cur.execute("DELETE FROM enforcement_actions")
    conn.close()


@pytest.fixture
def owner():
    return EnforcementActionStore(lambda: psycopg2.connect(OWNER_URL))


@pytest.fixture
def app():
    return EnforcementActionStore(lambda: psycopg2.connect(APP_URL))


def _in(seconds):
    return datetime.now(timezone.utc) + timedelta(seconds=seconds)


def _active(store, seconds=600):
    return store.create_active_record(
        policy_id="p", vendor_name="host", rules=RULES, apply_result={},
        expires_at=_in(seconds), tenant_id=1,
    )["action_id"]  # fmt: skip


def test_an_undo_can_fail_any_number_of_times(sql, app, owner):
    action = _active(app, -1)
    for failures in (0, 5, 6, 26, 31, 5000):
        sql("UPDATE enforcement_actions SET retry_count = %s", failures)
        owner.mark_revert_failed(action, reason="x")
        wait = sql(
            "SELECT extract(epoch FROM next_retry_at - updated_at)::int, retry_count "
            "FROM enforcement_actions"
        ).fetchone()
        assert wait == (min(3600, 60 * 2 ** min(failures, 10)), failures + 1)


def _pending(store):
    return store.create_pending_record(
        policy_id="p", vendor_name="host", rules=RULES, tenant_id=1
    )


def _activate(store, action):
    return store.activate(
        action, rules=RULES, apply_result={}, expires_at=_in(600), tenant_id=1
    )


def _state(sql):
    return sql("SELECT rollback_state FROM enforcement_actions").fetchall()


def test_a_record_becomes_active_once_the_host_has_changed(sql, app, owner):
    action = _pending(app)
    assert owner.claim_expired_actions() == []  # still being applied
    assert _activate(app, action)
    assert app.is_in_force(action) is False  # hidden without a tenant
    assert owner.is_in_force(action)
    assert owner.claim_expired_actions() == []


def test_an_action_nobody_finished_is_claimed_for_undoing(sql, app, owner):
    action = _pending(app)
    sql("UPDATE enforcement_actions SET created_at = NOW() - INTERVAL '6 minutes', "
        "updated_at = NOW() - INTERVAL '6 minutes'")  # fmt: skip
    claimed = owner.claim_expired_actions()
    assert [(c["action_id"], c["rules"]) for c in claimed] == [(action, RULES)]
    # Whoever was applying it has woken up too late to declare it active.
    assert not _activate(app, action)
    owner.mark_reverted(action, reason="x")
    assert not _activate(app, action)
    assert _state(sql) == [("reverted",)]


def test_a_record_of_something_that_never_happened_is_removed(sql, app):
    app.discard(_pending(app), tenant_id=1)
    assert _state(sql) == []


def test_an_undo_that_failed_is_due_whatever_its_expiry_was(sql, app, owner):
    action = _active(app)
    app.mark_revert_failed(action, reason="x", tenant_id=1)
    sql("UPDATE enforcement_actions SET next_retry_at = NOW()")
    assert [c["action_id"] for c in owner.claim_expired_actions()] == [action]


@pytest.mark.parametrize("ending", ["expiry", "release", "kept and released"])
def test_a_partial_freeze_ends_like_any_other(sql, app, owner, ending):
    """Partial is how it is shown. A state of its own could be forgotten by one
    of these queries, and the processes would stay frozen for good."""
    frozen = {"freeze_id": "f", "processes": [[42, 7]], "boot_id": "b",
              "not_stopped": [43], "incomplete": "growing"}  # fmt: skip
    rules = [{"kind": "process", "pid": 42, "seen_at": 1.0, "name": "x"}]
    calls = []

    def respond(operation, **arguments):
        calls.append((operation, arguments))
        return frozen if operation == "freeze" else {}

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(responder_wire, "call", respond)
        containment = Containment(app, VendorFactory(), lambda *a, **k: None)
        action = containment.apply(
            rules=rules, vendor_name="host", reference="r", ttl_seconds=60,
            approver="mir", tenant_id=1, detail={},
        )  # fmt: skip
        assert action["rollback_state"] == "partial"
        assert _state(sql) == [("active",)]
        (row,) = app.list_actions(tenant_id=1)
        assert state_of(row) == "partial"

        if ending == "expiry":
            sql("UPDATE enforcement_actions SET expires_at = NOW() - INTERVAL '1 s'")
            reaper = EnforcementReaper(
                store=owner, vendor_factory=VendorFactory(), audit_log=lambda *a, **k: 0
            )
            assert reaper.run_once()["reverted"] == 1
        else:
            if ending == "kept and released":
                assert app.confirm_permanent(action["action_id"], tenant_id=1)
                assert state_of(app.list_actions(tenant_id=1)[0]) == "partial"
            containment.release(action["action_id"], approver="mir", tenant_id=1)
    undo = {"processes": [[42, 7]], "boot_id": "b", "freeze_id": "f"}
    assert calls[1:] == [("thaw", undo)]
    assert _state(sql) == [("reverted",)]
