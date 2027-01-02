import json

import fakeredis
import pytest
import redis
from expected import Expected
from node_consumer import NodeConsumer, _command
from node_scoring import RuleScorer

from _lib.audit_text import pack


@pytest.fixture(autouse=True)
def nothing_expected(monkeypatch):
    """The fakes below have no such table; test_expected_pg.py has the real one."""
    monkeypatch.setattr(Expected, "refresh", lambda _self, _conn: None)


class FakeCursor:
    def __init__(self, sink):
        self.sink = sink

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self.sink.append((sql, params))

    def fetchone(self):
        return None


class FakeConn:
    def __init__(self):
        self.calls = []
        self.commits = 0

    def cursor(self):
        return FakeCursor(self.calls)

    def commit(self):
        self.commits += 1

    def rollback(self):
        pass


def _consumer():
    r = fakeredis.FakeStrictRedis(decode_responses=True)
    c = NodeConsumer(
        r, RuleScorer(), stream="node:events", group="node-detector", consumer="ai-1"
    )
    c.ensure_group()
    return r, c


_THREAT_PAYLOAD = {
    "event_type": "execve",
    "comm": "nc",
    "exe": "/usr/bin/nc",
    "args": ["nc", "-e", "/bin/sh"],
    "pid": 7,
    "uid": 0,
    "hostname": "h",
    "timestamp": "2026-06-27T00:00:00+00:00",
    "raw": "x",
}


def test_threat_event_inserts_alert_and_acks():
    r, c = _consumer()
    r.xadd("node:events", {"event": json.dumps(_THREAT_PAYLOAD)})
    conn = FakeConn()
    written = c.process_once(conn, block_ms=1, count=10)
    assert written == 1
    assert conn.commits == 1
    sql, params = conn.calls[0]
    assert "insert into node_alerts" in sql.lower()
    # comm is 6th param (index 5); status is 12th param (index 11)
    assert len(params) == 13
    assert params[5] == "nc"
    assert params[12] == "nc -e /bin/sh"
    # acked -> no pending
    pending = r.xpending("node:events", "node-detector")
    assert pending["pending"] == 0


@pytest.mark.parametrize(
    "args, shown",
    [
        (["chmod", "u+s", "/opt/a b"], "chmod u+s '/opt/a b'"),
        (["mysql", "--password=hunter2"], "mysql '--password=[redacted]'"),
        (["nc", "a\n\u202eb"], "nc 'a\ufffd\ufffdb'"),
        (["ls", "a\u3164b\u2800"], "ls 'a\ufffdb\ufffd'"),
        (["ls", "e" + "\u0301" * 5], "ls 'e\u0301\u0301\ufffd\ufffd\ufffd'"),
        ([], None),
        (None, None),
        ("nc -e", None),
    ],
)
def test_the_command_is_made_readable_and_safe_to_show(args, shown):
    assert _command({"args": args}) == shown


def test_a_huge_command_is_cut():
    assert len(_command({"args": ["nc", *["x" * 100_000] * 50]})) == 1001


def test_benign_event_writes_no_alert_but_acks():
    r, c = _consumer()
    r.xadd(
        "node:events",
        {
            "event": json.dumps(
                {
                    "event_type": "execve",
                    "comm": "ls",
                    "exe": "/usr/bin/ls",
                    "args": ["ls"],
                    "pid": 9,
                    "uid": 0,
                    "hostname": "h",
                    "timestamp": "2026-06-27T00:00:00+00:00",
                    "raw": "x",
                }
            )
        },
    )
    conn = FakeConn()
    written = c.process_once(conn, block_ms=1, count=10)
    assert written == 0
    assert conn.calls == []
    pending = r.xpending("node:events", "node-detector")
    assert pending["pending"] == 0


def test_poison_pill_acked_and_skipped():
    """Malformed/missing event field must be acked and skipped; loop must not crash."""
    r, c = _consumer()
    # malformed JSON
    r.xadd("node:events", {"event": "{not json"})
    # missing event field entirely
    r.xadd("node:events", {"other": "x"})
    # valid benign event (must still be processed normally)
    r.xadd(
        "node:events",
        {
            "event": json.dumps(
                {
                    "event_type": "execve",
                    "comm": "ls",
                    "exe": "/usr/bin/ls",
                    "args": ["ls"],
                    "pid": 1,
                    "uid": 0,
                    "hostname": "h",
                    "timestamp": "2026-06-27T00:00:00+00:00",
                    "raw": "x",
                }
            )
        },
    )
    conn = FakeConn()
    written = c.process_once(conn, block_ms=1, count=10)
    assert written == 0  # benign → no alert
    # all 3 messages acked despite the two bad ones
    pending = r.xpending("node:events", "node-detector")
    assert pending["pending"] == 0


def test_db_failure_leaves_message_pending_and_raises():
    """DB failure on INSERT must propagate (not swallowed) and NOT ack the message."""
    r, c = _consumer()
    r.xadd(
        "node:events",
        {
            "event": json.dumps(
                {
                    "event_type": "execve",
                    "comm": "nc",
                    "exe": "/usr/bin/nc",
                    "args": ["nc", "-e", "/bin/sh"],
                    "pid": 7,
                    "uid": 0,
                    "hostname": "h",
                    "timestamp": "2026-06-27T00:00:00+00:00",
                    "raw": "x",
                }
            )
        },
    )
    conn = FakeConn()

    def boom():
        raise Exception("PG down")

    conn.commit = boom
    import pytest

    with pytest.raises(Exception, match="PG down"):
        c.process_once(conn, block_ms=1)
    pending = r.xpending("node:events", "node-detector")
    assert pending["pending"] == 1  # threat message must NOT be acked


def test_bytes_field_decode_writes_alert():
    """Bytes-mode redis (no decode_responses) must decode the event field correctly."""
    r = fakeredis.FakeStrictRedis()  # bytes responses, NOT decode_responses=True
    c = NodeConsumer(
        r, RuleScorer(), stream="node:events", group="node-detector", consumer="ai-1"
    )
    c.ensure_group()
    r.xadd("node:events", {"event": json.dumps(_THREAT_PAYLOAD)})
    conn = FakeConn()
    written = c.process_once(conn, block_ms=1, count=10)
    assert written == 1
    pending = r.xpending("node:events", "node-detector")
    assert pending["pending"] == 0


def _strand_message(r, payload):
    """Simulate a consumer that read a message and crashed before acking:
    the message sits in the group's PEL under the dead consumer's name."""
    r.xadd("node:events", {"event": json.dumps(payload)})
    r.xreadgroup("node-detector", "crashed-1", {"node:events": ">"}, count=10, block=1)


def test_reclaim_recovers_events_stranded_by_a_crashed_consumer():
    r, c = _consumer()
    _strand_message(r, _THREAT_PAYLOAD)

    # A fresh read sees nothing new — without reclaim the event is lost.
    conn = FakeConn()
    assert c.process_once(conn, block_ms=1, count=10) == 0
    assert conn.commits == 0

    written = c.reclaim_once(conn, min_idle_ms=0, count=10)

    assert written == 1
    assert conn.commits == 1  # the stranded threat became a stored alert
    assert r.xpending("node:events", "node-detector")["pending"] == 0


def test_reclaim_acks_a_stranded_malformed_message():
    r, c = _consumer()
    r.xadd("node:events", {"event": "not-json"})
    r.xreadgroup("node-detector", "crashed-1", {"node:events": ">"}, count=10, block=1)

    conn = FakeConn()
    written = c.reclaim_once(conn, min_idle_ms=0, count=10)

    assert written == 0
    # Malformed junk must be acked away, not re-claimed forever.
    assert r.xpending("node:events", "node-detector")["pending"] == 0


def test_reclaim_is_a_noop_with_nothing_pending():
    r, c = _consumer()
    conn = FakeConn()
    assert c.reclaim_once(conn, min_idle_ms=0, count=10) == 0
    assert conn.commits == 0


class TimingOutRedis:
    """redis-py 8.x surfaces a blocked read on an idle stream as TimeoutError
    instead of an empty reply — the daemon loop must poll again, not crash."""

    def xautoclaim(self, *a, **k):
        raise redis.exceptions.TimeoutError("Timeout reading from socket")

    def xreadgroup(self, *a, **k):
        raise redis.exceptions.TimeoutError("Timeout reading from socket")


def test_poll_cycle_survives_idle_blocking_read_timeout():
    c = NodeConsumer(
        TimingOutRedis(),
        RuleScorer(),
        stream="node:events",
        group="node-detector",
        consumer="ai-1",
    )
    assert c.poll_cycle(FakeConn()) == 0


def test_poll_cycle_processes_new_events():
    r, c = _consumer()
    r.xadd("node:events", {"event": json.dumps(_THREAT_PAYLOAD)})
    conn = FakeConn()
    assert c.poll_cycle(conn, block_ms=1) == 1
    assert r.xpending("node:events", "node-detector")["pending"] == 0


class Rejected(Exception):
    """What psycopg2 raises when PostgreSQL refuses a value."""

    pgcode = "22001"


class StrictCursor(FakeCursor):
    """Refuses what the node_alerts columns refuse, and remembers the rest."""

    def __init__(self, conn):
        super().__init__(conn.calls)
        self.conn = conn

    def execute(self, sql, params=None):
        if self.conn.failed:
            raise RuntimeError("current transaction is aborted")
        if "INSERT" not in sql:
            self.found = params[0] in self.conn.stored
            return
        width = 13
        for start in range(0, len(params), width):
            self._row(params[start : start + width])
        self.conn.stored += [p for p in params[8::width]]

    def _row(self, params):
        event_type, _sev, _score, pid, uid, comm, exe, host, _source, *_ = params
        limits = ((event_type, 50), (comm, 64), (exe, 512), (host, 255))
        too_long = any(len(text) > limit for text, limit in limits if text)
        too_big = any(n is not None and n >= 2**31 for n in (pid, uid))
        nul = any(
            isinstance(p, str) and ("\x00" in p or "\\u0000" in p) for p in params
        )
        if too_long or too_big or nul or "refuse-me" in params[10]:
            self.conn.failed = True
            raise Rejected("refused")

    def fetchone(self):
        return (1,) if self.found else None


class StrictConn(FakeConn):
    def __init__(self):
        super().__init__()
        self.stored = []
        self.failed = False

    def cursor(self):
        return StrictCursor(self)

    def rollback(self):
        self.failed = False


def test_values_the_columns_cannot_hold_still_become_alerts():
    r, c = _consumer()
    odd = [
        {"exe": "/tmp/" + "x" * 600},
        {"comm": "nc", "hostname": "h" * 300},
        {"args": ["nc", "a\x00b"], "raw": "\x00"},
        {"uid": 4294967294, "pid": 2**40},
        {"event_type": None, "uid": None},
    ]
    for extra in odd:
        r.xadd("node:events", {"event": json.dumps({**_THREAT_PAYLOAD, **extra})})
    conn = StrictConn()
    assert c.process_once(conn, block_ms=1) == len(odd)
    assert r.xpending("node:events", "node-detector")["pending"] == 0


def test_an_event_the_database_refuses_does_not_block_the_next():
    r, c = _consumer()
    r.xadd(
        "node:events", {"event": json.dumps({**_THREAT_PAYLOAD, "raw": "refuse-me"})}
    )
    good = r.xadd("node:events", {"event": json.dumps(_THREAT_PAYLOAD)})
    conn = StrictConn()
    assert c.process_once(conn, block_ms=1) == 1
    assert conn.stored == [good]
    assert r.xpending("node:events", "node-detector")["pending"] == 0


def test_redelivery_after_a_crash_does_not_repeat_the_alert():
    """The process died after storing the alert and before acknowledging it."""
    r, c = _consumer()
    _strand_message(r, _THREAT_PAYLOAD)
    conn = StrictConn()
    conn.stored.append(r.xrange("node:events")[0][0])

    assert c.reclaim_once(conn, min_idle_ms=0) == 0
    assert len(conn.stored) == 1
    assert r.xpending("node:events", "node-detector")["pending"] == 0


def test_a_batch_is_stored_and_acknowledged_as_one():
    r, c = _consumer()
    for _ in range(7):
        r.xadd("node:events", {"event": json.dumps(_THREAT_PAYLOAD)})
    conn = StrictConn()
    assert c.process_once(conn, block_ms=1) == 7
    assert (conn.commits, len(set(conn.stored))) == (1, 7)
    assert r.xpending("node:events", "node-detector")["pending"] == 0


def test_a_batch_ends_at_a_number_of_events_or_of_bytes():
    r, c = _consumer()
    for _ in range(700):
        r.xadd("node:events", {"event": json.dumps({"comm": "ls"})})
    taken = []
    handle = c._handle_entries
    c._handle_entries = lambda conn, entries: taken.append(len(entries)) or handle(
        conn, entries
    )
    c.process_once(StrictConn(), block_ms=1)
    c.process_once(StrictConn(), block_ms=1)
    assert taken == [500, 200]
    huge = json.dumps({"comm": "ls", "args": ["x" * 2**20]})
    for _ in range(60):
        r.xadd("node:events", {"event": huge})
    c.process_once(StrictConn(), block_ms=1)
    assert taken[-1] == 20  # and no more than that is ever held at once


# --- the audit records of an alert ---------------------------------------------------


def _detail(fields):
    """What is stored with the alert that ``fields`` raise."""
    client, consumer = _consumer()
    conn = FakeConn()
    client.xadd("node:events", fields)
    assert consumer.process_once(conn, block_ms=1) == 1
    (values,) = [v for sql, v in conn.calls if "INSERT INTO node_alerts" in sql]
    return next(json.loads(v) for v in values if str(v).startswith("{"))


def test_an_alert_keeps_its_audit_records():
    event = json.dumps(_THREAT_PAYLOAD)
    detail = _detail({"event": event, "raw": pack("type=SYSCALL \x00 x")})
    assert detail["raw"] == "type=SYSCALL  x"  # what the database can store


def test_records_within_the_event_are_kept_too():
    """An upgraded detector finds events of the collector before it."""
    detail = _detail({"event": json.dumps({**_THREAT_PAYLOAD, "raw": "type=X"})})
    assert detail["raw"] == "type=X"


def test_damaged_records_do_not_cost_the_alert():
    event = {k: v for k, v in _THREAT_PAYLOAD.items() if k != "raw"}
    detail = _detail({"event": json.dumps(event), "raw": "a1:zzzzz"})
    assert detail["comm"] == "nc" and "raw" not in detail
