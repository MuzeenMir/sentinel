"""When old alerts are deleted, and that an error never stops the detector."""

import pytest

from retention import SHORTEST, Retention, days_from


class Conn:
    closed = 0

    def __init__(self, *counts, error=None):
        self.counts, self.error, self.deletes = list(counts), error, 0
        self.rowcount = -1

    def cursor(self):
        return self

    __enter__ = cursor

    def __exit__(self, *_):
        pass

    def execute(self, sql, params=None):
        if sql.startswith("DELETE"):
            if self.error:
                raise self.error
            self.deletes += 1
            self.rowcount = self.counts.pop(0) if self.counts else 0

    def commit(self):
        pass

    rollback = commit


@pytest.mark.parametrize(
    "value, days",
    [
        ("", 0), ("0", 0), (" 90 ", 90), ("30", 30), ("1", SHORTEST),
        ("-5", 0), ("ninety", 0), ("9999999", 0), ("1.5", 0), ("\u0665\u0660", 0),
    ],
)  # fmt: skip
def test_an_unclear_setting_deletes_nothing(value, days):
    assert days_from(value) == days


def test_nothing_is_deleted_unless_asked():
    conn = Conn()
    assert Retention(0).step(conn) == 0 and conn.deletes == 0


def test_a_backlog_goes_in_batches_and_then_once_an_hour():
    now = [0.0]
    retention = Retention(30, clock=lambda: now[0])
    conn = Conn(500, 0, 20, 1)
    assert [retention.step(conn) for _ in range(3)] == [500, 21, 0]
    now[0] = 3599
    assert retention.step(conn) == 0 and conn.deletes == 4
    now[0] = 3600
    retention.step(conn)
    assert conn.deletes == 6


def test_an_error_waits_but_a_lost_connection_is_raised():
    retention = Retention(30, clock=lambda: 0.0)
    assert retention.step(Conn(error=RuntimeError("lock timeout"))) == 0
    lost = Conn(error=RuntimeError("gone"))
    lost.closed = 2
    with pytest.raises(RuntimeError):
        Retention(30).step(lost)
