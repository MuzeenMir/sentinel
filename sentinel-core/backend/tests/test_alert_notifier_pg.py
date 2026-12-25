"""The notifier against a migrated Postgres, reading as ``sentinel_app``.

Marked ``integration``; see test_node_alerts_pg for how it finds the database.
Everything is sent to a stand-in server on this machine.
"""

import json
import os
import sys
import threading
import uuid
from concurrent.futures import wait
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

import fakeredis
import pytest

# Any 32 bytes; stored integrations are encrypted with it.
os.environ.setdefault(
    "SENTINEL_SECRET_KEK", "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s="
)

_BACKEND = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, _BACKEND)
sys.path.append(os.path.join(_BACKEND, "alert-service"))

import test_node_alerts_pg as alerts_pg  # noqa: E402

node = alerts_pg.node

pytestmark = pytest.mark.integration


@pytest.fixture
def receiver():
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers["Content-Length"])
            received.append(json.loads(self.rfile.read(size))["event"])
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/", received
    server.shutdown()
    server.server_close()


def _raise(cur, host, severity, event_id=None):
    cur.execute(
        "INSERT INTO node_alerts (event_type, severity, comm, exe, hostname, "
        "source_event_id, summary, detail) VALUES "
        "('execve', %s, 'nc', '/tmp/nc', %s, %s, 'offensive tool', %s) RETURNING id",
        (
            severity,
            host,
            event_id or f"{uuid.uuid4().hex}-0",
            json.dumps({"args": ["nc", "--password=hunter2"]}),
        ),
    )
    return cur.fetchone()[0]


def test_new_alerts_reach_the_receiver_without_their_arguments(
    node,
    receiver,
    tmp_path,
    monkeypatch,
):
    from alert_notifier import AlertNotifier
    from integrations import network, store

    monkeypatch.setattr(network, "allowed", lambda _host, _port: True)
    cur, host = node
    url, received = receiver
    history = _raise(cur, host, "critical")
    redis = fakeredis.FakeRedis()
    config = {"id": str(uuid.uuid4()), "type": "webhook", "name": "n", "url": url}
    store.add(redis, config, history)
    worker = AlertNotifier(redis, heartbeat_path=str(tmp_path / "beat"))

    def cycle():
        worker.cycle()
        wait(worker.running.values(), timeout=30)
        assert worker.failures == {}
        return [e for e in received if e["hostname"] == host]

    event = f"{uuid.uuid4().hex}-0"
    alerts_pg._chain(cur, host, [event], "open", "Execution then Exfiltration")
    first = _raise(cur, host, "high", event)
    _raise(cur, host, "medium")
    (sent,) = cycle()
    cur.execute("SELECT alert_id FROM node_alerts WHERE id = %s", (first,))
    assert (sent["id"], sent["alert_id"]) == (first, str(cur.fetchone()[0]))
    assert (sent["program"], sent["path"]) == ("nc", "/tmp/nc")
    assert sent["chain"] == "Execution then Exfiltration"
    assert "hunter2" not in json.dumps(received)

    received.clear()
    flood = [_raise(cur, host, "high") for _ in range(14)]
    worst = _raise(cur, host, "critical")
    *singles, digest = cycle()
    assert [e["id"] for e in singles] == flood[:10]
    assert digest["by_severity"] == {"critical": 1, "high": 4}
    assert [e["id"] for e in digest["examples"]] == [worst, *flood[10:]]
    assert store.snapshot(redis).cursors[config["id"]] == worst


def test_a_chain_without_an_alert_reaches_the_receiver(
    node, receiver, tmp_path, monkeypatch
):
    from alert_notifier import AlertNotifier
    from integrations import network, store

    monkeypatch.setattr(network, "allowed", lambda _host, _port: True)
    cur, host = node
    url, received = receiver
    redis = fakeredis.FakeRedis()
    newest = _raise(cur, host, "high")
    config = {"id": str(uuid.uuid4()), "type": "webhook", "name": "n", "url": url}
    store.add(redis, config, newest)
    worker = AlertNotifier(redis, heartbeat_path=str(tmp_path / "beat"))

    def cycle():
        received.clear()
        worker.cycle()
        wait(worker.running.values(), timeout=30)
        assert worker.failures == {}
        return [e for e in received if e["hostname"] == host]

    def age():
        cur.execute(
            "UPDATE node_chains SET created_at = now() - interval '1 minute', "
            "last_seen = now() WHERE hostname = %s",
            (host,),
        )

    assert cycle() == []
    quiet, loud = f"{uuid.uuid4().hex}-0", f"{uuid.uuid4().hex}-0"
    alerts_pg._chain(cur, host, [quiet], "open", "Discovery then Persistence")
    alerts_pg._chain(cur, host, [loud], "open", "Has its own alert")
    _raise(cur, host, "critical", loud)
    assert [e["type"] for e in cycle()] == ["node_alert"]  # chains wait a moment
    age()
    (sent,) = cycle()
    assert sent["type"] == "attack_chain"
    assert sent["description"] == "Discovery then Persistence"
    assert cycle() == []


def test_adding_one_through_the_api_leaves_an_audit_record(node):
    import auth_middleware
    import tenant_middleware
    from test_integrations_api import SECRET, SLACK, alert_app

    cur, host = node
    newest = _raise(cur, host, "high")
    cur.execute("SELECT id FROM tenants ORDER BY id LIMIT 1")
    tenant = cur.fetchone()[0]
    redis = fakeredis.FakeRedis()
    with (
        patch.object(
            auth_middleware,
            "_verify_token",
            return_value={"id": 1, "role": "admin", "tenant_id": tenant},
        ),
        patch.object(tenant_middleware, "_DEFAULT_TENANT_ID", tenant),
        patch.object(alert_app, "redis_client", redis),
    ):
        call = alert_app.app.test_client().open
        headers = {"Authorization": "Bearer t"}
        path = "/api/v1/integrations"
        made = call(path, method="POST", json=SLACK, headers=headers)
        assert made.status_code == 201, made.text
        _raise(cur, host, "high")
        _raise(cur, host, "low")
        (shown,) = call(path, headers=headers).json["integrations"]
    assert shown["pending"] == 1
    key = made.json["integration"]["id"]
    assert int(redis.hget("sentinel:integrations:cursor", key)) == newest
    cur.execute(
        "SELECT action, category, details->'detail' FROM audit_log WHERE resource_id = %s",
        (f"integration:{key}",),
    )
    ((action, category, details),) = cur.fetchall()
    assert (action, category) == ("integration_created", "config_change")
    assert details["destination"] == "hooks.example.com"
    assert SECRET not in str(details)


def test_the_notifier_runs_as_the_role_that_can_only_read():
    if alerts_pg.APP_URL == alerts_pg.OWNER_URL:
        pytest.skip("needs AUDIT_TEST_DATABASE_URL for the app role")
    psycopg2 = pytest.importorskip("psycopg2")
    conn = psycopg2.connect(alerts_pg.APP_URL)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT current_user")
            assert cur.fetchone()[0] == "sentinel_app"
            with pytest.raises(psycopg2.errors.InsufficientPrivilege):
                cur.execute("DELETE FROM node_alerts")
    finally:
        conn.close()
