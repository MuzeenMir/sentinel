import json
import time
from unittest.mock import MagicMock

import fakeredis
import pytest
import redis
from node_collector import NodeCollector, _group_by_serial

LOG = """\
type=SYSCALL msg=audit(1700000000.1:10): syscall=59 pid=11 uid=0 comm="bash" exe="/usr/bin/bash"
type=EXECVE msg=audit(1700000000.1:10): argc=1 a0="bash"
type=SYSCALL msg=audit(1700000000.2:11): syscall=59 pid=22 uid=1000 comm="nc" exe="/usr/bin/nc"
type=EXECVE msg=audit(1700000000.2:11): argc=3 a0="nc" a1="-e" a2="/bin/sh"
""".splitlines()


def test_group_by_serial_splits_events():
    groups = _group_by_serial(LOG)
    assert len(groups) == 2
    assert all(len(g) == 2 for g in groups)


def test_feed_lines_emits_each_event_to_stream():
    r = fakeredis.FakeStrictRedis(decode_responses=True)
    c = NodeCollector(r, stream="node:events")
    n = c.feed_lines(LOG)
    assert n == 2
    entries = r.xrange("node:events")
    assert len(entries) == 2
    first = json.loads(entries[0][1]["event"])
    assert first["comm"] == "bash"
    second = json.loads(entries[1][1]["event"])
    assert second["comm"] == "nc"
    assert second["args"] == ["nc", "-e", "/bin/sh"]


def _tail(path, collector, from_start=False):
    import threading

    thread = threading.Thread(
        target=collector.tail,
        args=(str(path),),
        kwargs={"poll": 0.05, "from_start": from_start},
        daemon=True,
    )
    thread.start()
    time.sleep(0.2)
    return thread


def _events(client):
    return [json.loads(f["event"]) for _, f in client.xrange("node:events")]


def test_event_split_across_reads_keeps_its_arguments(tmp_path):
    """Emitting on the first half scores "nc" with no arguments, which hides
    every argument-based detection."""
    client = fakeredis.FakeStrictRedis(decode_responses=True)
    path = tmp_path / "audit.log"
    path.write_text("")
    _tail(path, NodeCollector(client))
    with path.open("a") as fh:
        fh.write(LOG[2] + "\n" + LOG[3][:40])
        fh.flush()
        time.sleep(0.03)
        fh.write(LOG[3][40:] + "\n")
        fh.flush()
        time.sleep(0.4)
    (event,) = _events(client)
    assert event["args"] == ["nc", "-e", "/bin/sh"]


def test_events_written_around_a_rotation_are_not_lost(tmp_path):
    client = fakeredis.FakeStrictRedis(decode_responses=True)
    collector = NodeCollector(client)
    path = tmp_path / "audit.log"
    path.write_text("")
    thread = _tail(path, collector)
    path.rename(tmp_path / "audit.log.1")
    with (tmp_path / "audit.log.1").open("a") as fh:
        fh.write("\n".join(LOG[:2]) + "\n")
    path.write_text("\n".join(LOG[2:]) + "\n")
    thread.join(timeout=5)
    _tail(path, collector, from_start=True)
    time.sleep(0.3)
    assert [e["comm"] for e in _events(client)] == ["bash", "nc"]


class _Stream:
    """Just enough of Redis to observe trimming decisions."""

    def __init__(self, length, groups):
        self.length, self.groups, self.trimmed_to = length, groups, None

    def xlen(self, _name):
        return self.length

    def xinfo_groups(self, _name):
        return self.groups

    def xtrim(self, _name, maxlen, approximate):
        self.trimmed_to = maxlen


def _trimmed(length, groups):
    stream = _Stream(length, groups)
    NodeCollector(stream, maxlen=100, hard_maxlen=300).trim()
    return stream.trimmed_to


def test_read_events_are_trimmed():
    assert _trimmed(200, [{"lag": 5, "pending": 5}]) == 100
    assert _trimmed(80, [{"lag": 0, "pending": 0}]) is None


def test_flooding_cannot_evict_unread_events():
    assert _trimmed(250, [{"lag": 180, "pending": 0}]) is None
    assert _trimmed(250, [{"lag": 0, "pending": 0}, {"lag": 150, "pending": 0}]) is None
    assert _trimmed(250, [{"lag": None, "pending": 0}]) is None  # unknown
    assert _trimmed(250, []) is None  # detector has never started


def test_hard_limit_drops_loudly(caplog):
    assert _trimmed(400, [{"lag": 400, "pending": 0}]) == 300
    assert "EVENTS DROPPED" in caplog.text


class Restarting:
    """Redis that is away for the first few calls."""

    def __init__(self, client, failures, error):
        self.client = client
        self.failures = failures
        self.error = error

    def xadd(self, *args):
        if self.failures:
            self.failures -= 1
            raise self.error
        return self.client.xadd(*args)


@pytest.mark.parametrize(
    "error",
    [
        redis.exceptions.ConnectionError("refused"),
        redis.exceptions.TimeoutError("slow"),
        redis.exceptions.OutOfMemoryError("OOM command not allowed"),
    ],
)
def test_events_wait_for_redis_to_come_back(monkeypatch, error):
    monkeypatch.setattr("node_collector.time.sleep", lambda _s: None)
    r = fakeredis.FakeStrictRedis(decode_responses=True)
    collector = NodeCollector(Restarting(r, 3, error), stream="node:events")
    assert collector.feed_lines(LOG) == 2
    assert [e["comm"] for e in _events(r)] == ["bash", "nc"]


def test_failing_to_trim_does_not_stop_collection(monkeypatch):
    r = fakeredis.FakeStrictRedis(decode_responses=True)
    collector = NodeCollector(r, stream="node:events")
    collector._since_trim = 10**6
    monkeypatch.setattr(
        r, "xlen", MagicMock(side_effect=redis.exceptions.ConnectionError("gone"))
    )
    assert collector.feed_lines(LOG) == 2
    assert len(_events(r)) == 2


def test_an_unreadable_record_does_not_hide_the_next(tmp_path):
    """Bytes that are not text, and a time no calendar holds."""
    log = tmp_path / "audit.log"
    bad = LOG[0].replace("1700000000.1:10", "99999999999999999.1:9")
    text = "\n".join([bad, *LOG]).encode() + b"\n"
    log.write_bytes(b"type=USER_CMD msg=audit(1700000000.0:8): cmd=\xff\xfe\n" + text)
    r = fakeredis.FakeStrictRedis(decode_responses=True)
    _tail(log, NodeCollector(r, stream="node:events"), from_start=True)
    deadline = time.time() + 5
    while len(_events(r)) < 2 and time.time() < deadline:
        time.sleep(0.05)
    assert [e["comm"] for e in _events(r)] == ["bash", "nc"]
