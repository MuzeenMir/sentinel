"""The chain worker: replay, persistence, and running as its container does."""

import json
import os
import subprocess
import sys

import fakeredis
import pytest
import yaml

_AIDIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_COMPOSE = os.path.abspath(os.path.join(_AIDIR, "..", "..", "docker-compose.yml"))
sys.path.insert(0, _AIDIR)
sys.path.insert(0, os.path.dirname(__file__))

from chain_helpers import Host, quiet_intrusion
from chain_worker import ChainWorker
from node_consumer import storable
from chains import ChainEngine


class Cursor:
    def __init__(self, log):
        self.log = log

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params):
        self.log.append((sql.split()[0], params))

    def fetchone(self):
        return None


class Conn:
    def __init__(self):
        self.log, self.commits = [], 0

    def cursor(self):
        return Cursor(self.log)

    def commit(self):
        self.commits += 1

    @property
    def inserts(self):
        return [p for verb, p in self.log if verb == "INSERT"]


@pytest.fixture
def stream():
    client = fakeredis.FakeStrictRedis(decode_responses=True)
    host = Host()
    quiet_intrusion(host)
    for _, event in host.events:
        client.xadd("node:events", {"event": json.dumps(event)})
    return client


def test_worker_replays_the_stream_and_writes_once(stream):
    conn = Conn()
    worker = ChainWorker(stream, ChainEngine())
    assert worker.catch_up() == 9
    assert worker.persist(conn) == 1
    assert worker.persist(conn) == 0  # nothing changed, nothing written
    assert len(conn.inserts) == 1 and conn.commits == 1


def test_restart_rewrites_the_same_row(stream):
    ids = []
    for _ in range(2):
        conn, worker = Conn(), ChainWorker(stream, ChainEngine())
        worker.catch_up()
        worker.persist(conn)
        ids.append(conn.inserts[0][0])
    assert ids[0] == ids[1]


def test_malformed_events_are_skipped(stream):
    for fields in (
        {"event": "{"},
        {"other": "x"},
        {"event": "[]"},
        {"event": '{"pid": "x"}'},
    ):
        stream.xadd("node:events", fields)
    worker = ChainWorker(stream, ChainEngine())
    assert worker.catch_up() == 13
    assert len(worker.engine.chains()) == 1


def test_a_busy_host_does_not_keep_the_worker_busy(stream, monkeypatch):
    """Every event is read at once, but evaluating rests nine times its length."""
    now, evaluated, worker = [100.0], [], ChainWorker(stream, ChainEngine())
    monkeypatch.setattr("chain_worker.time.monotonic", lambda: now[0])

    def persist(_conn):
        evaluated.append(now[0])
        now[0] += 0.5

    monkeypatch.setattr(worker, "persist", persist)
    for _ in range(100):
        stream.xadd("node:events", {"event": "{}"})
        worker.step(None, block_ms=1)
        now[0] += 0.1
    assert worker.position == stream.xinfo_stream("node:events")["last-generated-id"]
    assert len(evaluated) == 3
    assert all(b - a >= 5.0 for a, b in zip(evaluated, evaluated[1:]))


def test_the_last_events_are_evaluated_without_another_one_arriving(
    stream, monkeypatch
):
    worker, conn = ChainWorker(stream, ChainEngine()), Conn()
    worker._not_before = float("inf")
    worker.step(conn, block_ms=1)
    assert conn.inserts == []
    worker._not_before = 0.0
    worker.step(conn, block_ms=1)
    assert len(conn.inserts) == 1


def test_a_failed_write_is_not_forgotten(stream):
    class Broken(Conn):
        def commit(self):
            raise RuntimeError("database gone")

    worker = ChainWorker(stream, ChainEngine())
    worker.catch_up()
    with pytest.raises(RuntimeError):
        worker.persist(Broken())
    assert worker.persist(Conn()) == 1


def test_values_postgres_rejects_are_removed():
    crafted = {"args": ["a\x00b", "\ud800", "literal \\u0000"]}
    safe = storable(crafted)
    assert safe["args"][0] == "ab"
    assert safe["args"][2] == "literal \\u0000"
    json.dumps(safe, ensure_ascii=False).encode("utf-8")


def test_worker_imports_standalone_like_the_container():
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    proc = subprocess.run(
        [sys.executable, "-c", "import chain_worker"],
        cwd=_AIDIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr


def test_worker_is_composed_as_owner_and_independent_of_the_detector():
    with open(_COMPOSE) as fh:
        svc = yaml.safe_load(fh)["services"]["chain-worker"]
    env = dict(e.split("=", 1) for e in svc["environment"])
    # node_chains is SELECT-only for sentinel_app (20261224_001).
    assert env["DATABASE_URL"].startswith("postgresql://sentinel:")
    assert "node-consumer" not in svc["depends_on"]
    assert "ports" not in svc and "privileged" not in svc
