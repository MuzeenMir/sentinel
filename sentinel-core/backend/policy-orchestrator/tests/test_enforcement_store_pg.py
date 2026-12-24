"""The undo records, against a real PostgreSQL with the migrations applied.

Skipped unless both URLs are set: the reaper works as the owner, and the policy
orchestrator as ``sentinel_app``, which row-level security applies to.
"""

import os
from datetime import datetime, timedelta, timezone

import pytest

from enforcement_actions import EnforcementActionStore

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
