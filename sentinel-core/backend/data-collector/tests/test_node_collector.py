import json
import os
import threading
import time

import fakeredis
import pytest
import redis

import node_collector
from node_collector import NodeCollector, _group_by_serial, _split_last_event
from _lib.audit_text import pack, unpack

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


def _tail(path, collector):
    thread = threading.Thread(
        target=collector.tail,
        args=(str(path),),
        kwargs={"poll": 0.05},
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
    _tail(path, collector)
    time.sleep(0.3)
    assert [e["comm"] for e in _events(client)] == ["bash", "nc"]


class Bus:
    """A collector with 1000-event trims made small, and one reader."""

    def __init__(
        self, client, monkeypatch, maxlen=40, hard_maxlen=100, max_bytes=10**9
    ):
        monkeypatch.setattr("node_collector._TRIM_EVERY", 10)
        self.redis = client
        self.collector = NodeCollector(
            client, maxlen=maxlen, hard_maxlen=hard_maxlen, max_bytes=max_bytes
        )
        self.sent = 0
        monkeypatch.setattr(
            self.collector, "_bytes", lambda: 100 * client.xlen("node:events")
        )

    def reader(self):
        self.redis.xgroup_create("node:events", "d", id="0", mkstream=True)
        return self

    def send(self, count):
        for _ in range(count):
            self.collector.emit({"n": self.sent})
            self.sent += 1

    def read(self, count, finish=True):
        found = self.redis.xreadgroup("d", "c", {"node:events": ">"}, count=count)
        ids = [event_id for event_id, _ in (found[0][1] if found else [])]
        if finish and ids:
            self.redis.xack("node:events", "d", *ids)

    @property
    def kept(self):
        return [
            json.loads(f["event"])["n"] for _, f in self.redis.xrange("node:events")
        ]

    @property
    def lost(self):
        return self.redis.hget("node:events:lost", "why")


def test_what_has_been_judged_is_trimmed_to_the_history_wanted(client, monkeypatch):
    bus = Bus(client, monkeypatch).reader()
    for _ in range(30):
        bus.send(10)
        bus.read(10)
    assert 40 <= len(bus.kept) <= 60 and bus.kept[-1] == 299
    assert bus.lost is None


def test_flooding_cannot_push_out_what_was_not_read(client, monkeypatch):
    bus = Bus(client, monkeypatch).reader()
    bus.send(20)
    bus.read(5)
    bus.send(75)
    assert bus.kept[0] <= 5 and bus.lost is None


def test_what_a_crashed_detector_took_is_kept_until_it_is_finished(client, monkeypatch):
    """It is older than everything handled since, so a count would not do."""
    for max_bytes in (10**9, 5000):
        client.flushall()
        bus = Bus(client, monkeypatch, max_bytes=max_bytes).reader()
        bus.send(3)
        bus.read(3)
        bus.send(5)
        bus.read(5, finish=False)
        for _ in range(4 if max_bytes == 5000 else 8):
            bus.send(10)
            bus.read(10)
        assert 3 in bus.kept and 7 in bus.kept
        assert bus.lost is None


def test_a_busy_log_does_not_keep_a_start_waiting(tmp_path, client, monkeypatch):
    monkeypatch.setattr("node_collector._WAIT_SECONDS", 0.3)
    log = tmp_path / "audit.log"
    log.write_text("")
    collector = NodeCollector(client, stream="node:events")
    collector._started = True
    client.set(
        "node:collector:position", json.dumps({"file": "", "offset": 0, "at": 0})
    )
    threading.Thread(target=collector.tail, args=(str(log), 0.01), daemon=True).start()
    head = 'type=SYSCALL msg=audit(1.0:{0}): syscall=59 success=yes pid=1 comm="nc" key="sentinel_exec"\n'
    told = 'type=EXECVE msg=audit(1.0:{0}): argc=1 a0="nc"\n'
    _append(log, head.format(1))
    for n in range(2, 80):
        _append(log, (head + told).format(n))
        time.sleep(0.01)
    sent = [e["args"] for e in _events(client)]
    assert [] in sent and len(sent) > sent.index([]) + 5


def test_a_detector_that_finishes_while_trimming_looks_is_no_problem(
    client, monkeypatch
):
    """Redis counted something as pending, and a moment later there is nothing."""
    bus = Bus(client, monkeypatch).reader()
    bus.send(5)
    bus.read(5, finish=False)
    newest = client.xrevrange("node:events", count=1)[0][0]
    look = client.xpending

    def finished_just_before(stream, group):
        ids = [event_id for event_id, _ in client.xrange(stream)]
        client.xack(stream, group, *ids)
        return look(stream, group)

    monkeypatch.setattr(client, "xpending", finished_just_before)
    assert bus.collector._needed() == newest
    bus.collector.trim()
    assert bus.lost is None


def test_restarts_do_not_stop_the_trimming(client, monkeypatch):
    bus = Bus(client, monkeypatch).reader()
    for _ in range(30):
        bus.send(10)
        bus.read(10)
        collector = NodeCollector(client, maxlen=40, hard_maxlen=100)
        monkeypatch.setattr(collector, "_bytes", lambda: 0)
        bus.collector = collector
    assert len(bus.kept) <= 60 and bus.lost is None


def test_what_everyone_has_finished_with_is_no_loss(client, monkeypatch, caplog):
    bus = Bus(client, monkeypatch).reader()
    for n in range(140):
        client.xadd("node:events", {"event": json.dumps({"n": n})})
    bus.read(140)
    bus.send(10)
    assert bus.lost is None and "DROPPED" not in caplog.text
    assert len(bus.kept) <= 100


def test_nothing_is_trimmed_before_there_is_a_reader(client, monkeypatch):
    bus = Bus(client, monkeypatch)
    bus.send(100)
    assert len(bus.kept) == 100


def test_hard_limits_drop_loudly_and_say_so(client, monkeypatch, caplog):
    for limits in ({"hard_maxlen": 50}, {"max_bytes": 5000}):
        client.flushall()
        caplog.clear()
        bus = Bus(client, monkeypatch, **limits).reader()
        bus.send(200)
        assert len(bus.kept) <= 60 and bus.kept[-1] == 199
        assert "EVENTS DROPPED" in caplog.text
        assert bus.lost == "the detector did not keep up"


def test_failing_to_trim_does_not_stop_collection(client, monkeypatch):
    bus = Bus(client, monkeypatch).reader()

    def fail():
        raise redis.exceptions.ResponseError("no")

    monkeypatch.setattr(bus.collector, "_needed", fail)
    bus.send(30)
    assert len(bus.kept) == 30


def test_an_answer_that_was_lost_repeats_nothing(client, monkeypatch):
    monkeypatch.setattr("node_collector.time.sleep", lambda _s: None)
    collector = NodeCollector(client, stream="node:events")
    pipeline, answers = client.pipeline, [False]

    def losing_the_first_answer(**kwargs):
        pipe = pipeline(**kwargs)
        execute = pipe.execute

        def once():
            result = execute()
            if not answers.pop() if answers else False:
                raise redis.exceptions.ConnectionError("lost")
            return result

        pipe.execute = once
        return pipe

    monkeypatch.setattr(client, "pipeline", losing_the_first_answer)
    collector.emit({"n": 1})
    collector.emit({"n": 2})
    assert client.xlen("node:events") == 2


def test_a_start_waits_for_its_arguments(client):
    """The records of events at the same time are interleaved."""
    head = 'type=SYSCALL msg=audit(1.0:{}): syscall=59 success=yes pid={} comm="nc" key="sentinel_exec"'
    told = 'type=EXECVE msg=audit(1.0:{}): argc=2 a0="nc" a1="-e"'
    lines = [head.format(100, 1), head.format(101, 2), told.format(101)]
    ready, held = _split_last_event(lines)
    assert ready == [] and held == lines
    ready, held = _split_last_event([*lines, told.format(100), told.format(102)])
    assert len(ready) == 4 and held == [told.format(102)]
    # Its arguments never come: it goes on without them, and says so.
    ready, _ = _split_last_event([*lines[:1], told.format(102)], waited={"100"})
    collector = NodeCollector(client, stream="node:events")
    assert collector.feed_lines(ready) == 1
    assert _events(client)[0]["args_partial"] is True


class Restarting:
    """Redis that is away for the first few calls."""

    def __init__(self, client, failures, error):
        self.client = client
        self.failures = failures
        self.error = error

    def __getattr__(self, name):
        return getattr(self.client, name)

    def pipeline(self, **kwargs):
        if self.failures:
            self.failures -= 1
            raise self.error
        return self.client.pipeline(**kwargs)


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


def test_an_unreadable_record_does_not_hide_the_next(tmp_path):
    """Bytes that are not text, and a time no calendar holds."""
    log = tmp_path / "audit.log"
    bad = LOG[0].replace("1700000000.1:10", "99999999999999999.1:9")
    text = "\n".join([bad, *LOG]).encode() + b"\n"
    log.write_bytes(b"")
    r = fakeredis.FakeStrictRedis(decode_responses=True)
    _tail(log, NodeCollector(r, stream="node:events"))
    log.write_bytes(b"type=USER_CMD msg=audit(1700000000.0:8): cmd=\xff\xfe\n" + text)
    deadline = time.time() + 5
    while len(_events(r)) < 2 and time.time() < deadline:
        time.sleep(0.05)
    assert [e["comm"] for e in _events(r)] == ["bash", "nc"]


def _record(serial, comm):
    stamp = f"msg=audit(17000000{serial:02d}.0:{serial}):"
    return (
        f'type=SYSCALL {stamp} syscall=59 success=yes pid={serial} uid=0 comm="{comm}" '
        f'exe="/bin/{comm}"\ntype=EXECVE {stamp} argc=1 a0="{comm}"\n'
    )


def _run(path, client):
    """One life of the collector: read what there is, then be killed."""
    collector = NodeCollector(client)

    class Killed(Exception):
        pass

    idle = iter([None, None])
    this_thread = threading.get_ident()
    real_sleep = time.sleep

    def sleep(seconds):
        # Collectors that earlier tests left running use the same module.
        if threading.get_ident() != this_thread:
            real_sleep(seconds)
        elif next(idle, Killed) is Killed:
            raise Killed

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(node_collector.time, "sleep", sleep)
        with pytest.raises(Killed):
            while True:
                collector.tail(str(path))
    return [e["comm"] for e in _events(client)]


@pytest.fixture
def client():
    return fakeredis.FakeStrictRedis(decode_responses=True)


def _append(path, *records):
    with path.open("a") as fh:
        fh.write("".join(records))


def test_the_first_run_ignores_history_and_later_runs_miss_nothing(tmp_path, client):
    log = tmp_path / "audit.log"
    _append(log, _record(1, "old"))
    assert _run(log, client) == []
    _append(log, _record(2, "two"))
    assert _run(log, client) == ["two"]
    assert _run(log, client) == ["two"]


def test_what_was_rotated_away_meanwhile_is_read(tmp_path, client):
    log = tmp_path / "audit.log"
    _append(log, _record(1, "old"))
    _run(log, client)
    _append(log, _record(2, "two"))
    log.rename(tmp_path / "audit.log.2")
    _append(tmp_path / "audit.log.1", _record(3, "three"))
    _append(log, _record(4, "four"))
    assert _run(log, client) == ["two", "three", "four"]


def test_a_position_that_no_longer_exists_is_reported(tmp_path, client, caplog):
    log = tmp_path / "audit.log"
    _append(log, _record(1, "old"))
    _run(log, client)
    _append(tmp_path / "audit.log.2", _record(0, "ancient"))
    os.utime(tmp_path / "audit.log.2", (1, 1))
    log.rename(tmp_path / "audit.log.1")
    (tmp_path / "audit.log.1").write_text(_record(5, "five"))
    _append(log, _record(6, "six"))
    assert _run(log, client) == ["five", "six"]
    assert "EVENTS MISSED" in caplog.text
    assert "overwritten" in client.hget("node:events:lost", "why")


def test_an_event_cut_off_by_the_restart_is_read_whole(tmp_path, client):
    log = tmp_path / "audit.log"
    _append(log, _record(1, "old"))
    _run(log, client)
    first, second = _record(2, "two").splitlines(keepends=True)
    _append(log, first, second[:20])

    class Dies(NodeCollector):
        def feed_lines(self, lines):
            raise SystemExit

    with pytest.raises(SystemExit):
        Dies(client).tail(str(log), poll=0)
    _append(log, second[20:])
    assert _run(log, client) == ["two"]


def test_a_log_that_was_empty_at_first_is_read_from_its_start(tmp_path, client):
    log = tmp_path / "audit.log"
    log.touch()
    assert _run(log, client) == []
    _append(log, _record(1, "one"))
    assert _run(log, client) == ["one"]
    _append(log, _record(2, "two"))
    assert _run(log, client) == ["one", "two"]


def test_what_the_sensor_itself_lost_is_noted(client):
    from exec_tap import render_loss

    collector = NodeCollector(client, stream="node:events")
    assert collector.feed_lines([render_loss(12, 7, 1.0).rstrip()]) == 0
    assert client.hget("node:events:lost", "why") == "the sensor could not keep up"


# --- the audit records beside an event --------------------------------------------

RECORDS = """\
type=SYSCALL msg=audit(1798860286.133:1899536): arch=c000003e syscall=59 success=yes exit=0 a0=5d16a131b448 a1=5d16a131b408 a2=5d16a131b430 a3=1 items=2 ppid=3561228 pid=3561231 auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=1257 comm="date" exe="/usr/bin/date" subj=unconfined key="sentinel_exec"\x1dARCH=x86_64 SYSCALL=execve AUID="ubuntu" UID="root"
type=EXECVE msg=audit(1798860286.133:1899536): argc=2 a0="date" a1="+%s"
type=CWD msg=audit(1798860286.133:1899536): cwd="/"
type=PROCTITLE msg=audit(1798860286.133:1899536): proctitle=64617465002B2573"""


def test_records_stand_apart_and_small_and_come_back_whole():
    client = fakeredis.FakeStrictRedis(decode_responses=True)
    NodeCollector(client).feed_lines(RECORDS.split("\n"))
    ((_, fields),) = client.xrange("node:events")
    assert "raw" not in json.loads(fields["event"])
    assert unpack(fields["raw"]) == RECORDS
    assert len(fields["raw"]) < len(RECORDS) / 2.5


@pytest.mark.parametrize("text", ["", "x", "caf\u00e9 \udcff \x00", "a" * 16384])
def test_whatever_was_logged_can_be_packed(text):
    assert unpack(pack(text)) == text


@pytest.mark.parametrize("text", ["", "a1:", "a1:\u00e9", "a1:zzzzz", "b9:abc", "{}"])
def test_what_was_not_packed_is_refused(text):
    with pytest.raises(ValueError):
        unpack(text)
