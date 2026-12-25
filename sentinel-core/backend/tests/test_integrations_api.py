"""Who may see and change where alerts are sent, and what is recorded."""

import importlib.util
import json
import os
import sys
from unittest.mock import MagicMock, patch

import fakeredis
import pytest

# Any 32 bytes; stored integrations are encrypted with it.
os.environ.setdefault(
    "SENTINEL_SECRET_KEK", "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s="
)

_BACKEND = os.path.join(os.path.dirname(__file__), "..")
_SERVICE = os.path.join(_BACKEND, "alert-service")
sys.path.insert(0, _BACKEND)
sys.path.append(_SERVICE)

import auth_middleware  # noqa: E402
import tenant_middleware  # noqa: E402
from integrations import network, store  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "alert_service_app", os.path.join(_SERVICE, "app.py")
)
alert_app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(alert_app)

SECRET = "T000/SECRET"
SLACK = {
    "type": "slack",
    "name": "chat",
    "url": f"https://hooks.example.com/services/{SECRET}",
}
PATH = "/api/v1/integrations"


class Api:
    def __init__(self, monkeypatch):
        self.redis = fakeredis.FakeRedis()
        self.user = {"id": 1, "role": "admin", "tenant_id": 1}
        self.audited = []
        self.audit_works = True
        self.sent = []
        monkeypatch.setattr(auth_middleware, "_verify_token", lambda _token: self.user)
        monkeypatch.setattr(tenant_middleware, "_DEFAULT_TENANT_ID", 1)
        monkeypatch.setattr(alert_app, "redis_client", self.redis)
        monkeypatch.setattr(alert_app, "connect", MagicMock())
        monkeypatch.setattr(alert_app.node_alerts, "newest_id", lambda _conn: 40)
        monkeypatch.setattr(alert_app.node_alerts, "count", lambda _c, after, _l: after)
        monkeypatch.setattr(alert_app, "audit_log", self._audit)
        monkeypatch.setattr(network, "allowed", lambda _host, _port: True)
        self.client = alert_app.app.test_client()

    def _audit(self, **record):
        if not self.audit_works:
            raise RuntimeError("no database")
        stored = store.snapshot(self.redis).configs
        self.audited.append({**record, "stored_then": len(stored)})

    def __call__(self, method, path=PATH, **kwargs):
        headers = {"Authorization": "Bearer t"}
        return self.client.open(path, method=method, headers=headers, **kwargs)

    def add(self, **fields):
        made = self("POST", json={**SLACK, **fields})
        assert made.status_code == 201, made.json
        return made.json["integration"]["id"]


@pytest.fixture
def api(monkeypatch):
    return Api(monkeypatch)


def test_a_new_one_starts_at_the_newest_alert_and_is_listed_without_secrets(api):
    key = api.add(min_severity="medium")
    assert store.snapshot(api.redis).cursors == {key: 40}
    listed = api("GET")
    assert SECRET not in listed.text
    (shown,) = listed.json["integrations"]
    assert shown == {
        "id": key,
        "name": "chat",
        "type": "slack",
        "min_severity": "medium",
        "destination": "hooks.example.com",
        "last_success": None,
        "last_error": None,
        "last_error_at": None,
        "refused": 0,
        "last_refused": None,
        "reduced": 0,
        "last_reduced": None,
        "pending": 40,
    }


def test_the_list_still_works_without_the_database(api, monkeypatch):
    api.add()
    monkeypatch.setattr(alert_app, "connect", MagicMock(side_effect=OSError))
    assert api("GET").json["integrations"][0]["pending"] is None


def test_one_stored_before_there_were_ids_can_be_listed_and_removed(api):
    old = {"type": "webhook", "name": "old", "url": "https://example.com/x"}
    api.redis.rpush(store.CONFIG_KEY, json.dumps(old))
    (shown,) = api("GET").json["integrations"]
    assert shown["min_severity"] == "high"
    assert api("GET").json["integrations"][0]["id"] == shown["id"]
    assert api("DELETE", f"{PATH}/{shown['id']}").status_code == 204
    assert api("GET").json["integrations"] == []


def test_removing_also_removes_cursor_and_status(api):
    key, other = api.add(), api.add(name="other")
    store.set_status(api.redis, key, {"last_error": "x"})
    assert api("DELETE", f"{PATH}/{key}").status_code == 204
    left = store.snapshot(api.redis)
    assert [c["id"] for c in left.configs] == [other]
    assert set(left.cursors) == {other} and left.statuses == {}
    assert api("DELETE", f"{PATH}/{key}").status_code == 404


def test_a_test_reaches_only_the_one_it_was_asked_for(api):
    api.add()
    key = api.add(name="other", url="https://other.example.com/")
    with patch("integrations.dispatcher.requests.post") as post:
        post.return_value = MagicMock(status_code=200)
        assert api("POST", f"{PATH}/{key}/test").json["success"] is True
        post.return_value = MagicMock(status_code=403)
        failed = api("POST", f"{PATH}/{key}/test").json
    assert [c.args[0] for c in post.call_args_list] == [
        "https://other.example.com/"
    ] * 2
    assert failed["success"] is False and "403" in failed["message"]


def test_changes_are_recorded_first_and_without_secrets(api):
    key = api.add()
    with patch("integrations.dispatcher.requests.post"):
        api("POST", f"{PATH}/{key}/test")
    api("DELETE", f"{PATH}/{key}")
    assert [(r["action"], r["stored_then"]) for r in api.audited] == [
        ("integration_created", 0),
        ("integration_tested", 1),
        ("integration_deleted", 1),
    ]
    assert all(r["resource"] == f"integration:{key}" for r in api.audited)
    assert SECRET not in str(api.audited)


def test_nothing_happens_that_cannot_be_recorded(api):
    key = api.add()
    api.audit_works = False
    with patch("integrations.dispatcher.requests.post") as post:
        assert api("POST", f"{PATH}/{key}/test").status_code == 503
    post.assert_not_called()
    assert api("DELETE", f"{PATH}/{key}").status_code == 503
    assert api("POST", json=SLACK).status_code == 503
    assert [c["id"] for c in store.snapshot(api.redis).configs] == [key]


def _attempts(key):
    return [
        ("POST", PATH, {"json": SLACK}),
        ("DELETE", f"{PATH}/{key}", {}),
        ("POST", f"{PATH}/{key}/test", {}),
    ]


@pytest.mark.parametrize("role", ["viewer", "auditor", "operator", "security_analyst"])
def test_only_an_admin_may_change_them(api, role):
    key = api.add()
    api.user = {"id": 2, "role": role, "tenant_id": 1}
    for method, path, body in _attempts(key):
        assert api(method, path, **body).status_code == 403
    assert api("GET").status_code == 200
    assert len(store.snapshot(api.redis).configs) == 1


def test_another_tenants_admin_may_not_even_see_them(api):
    key = api.add()
    api.user = {"id": 9, "role": "admin", "tenant_id": 2}
    for method, path, body in [("GET", PATH, {}), *_attempts(key)]:
        refused = api(method, path, **body)
        assert refused.status_code == 403 and "hooks" not in refused.text
    assert len(store.snapshot(api.redis).configs) == 1 and len(api.audited) == 1


def test_wrong_settings_are_explained_and_not_stored(api):
    refused = api("POST", json={**SLACK, "url": "http://insecure.example.com"})
    assert refused.status_code == 400 and "https://" in refused.json["error"]
    assert api("POST", data="nonsense").status_code == 400
    assert store.snapshot(api.redis).configs == [] and api.audited == []


def test_there_is_a_limit(api, monkeypatch):
    api.add()
    monkeypatch.setattr(store, "MAX_INTEGRATIONS", 1)
    assert api("POST", json=SLACK).status_code == 409


def test_posted_alerts_use_the_current_settings(api):
    key = api.add()
    record = {"type": "t", "severity": "high", "description": "d"}
    engine = alert_app.AlertEngine()
    with patch("integrations.dispatcher.requests.post") as post:
        post.return_value = MagicMock(status_code=200)
        engine._send_to_integrations(record)
        assert post.call_count == 1
        store.remove(api.redis, key)
        engine._send_to_integrations(record)
        assert post.call_count == 1


@pytest.mark.parametrize("tenant, sent", [(1, 1), (2, 0), (None, 1)])
def test_posted_alerts_of_another_tenant_stay_here(api, monkeypatch, tenant, sent):
    api.add()
    api.user = {"id": 5, "role": "admin", "tenant_id": tenant}
    submitted = []
    monkeypatch.setattr(
        alert_app.notification_executor, "submit", lambda *args: submitted.append(args)
    )
    alert = dict.fromkeys(["assigned_to", "due_date", "correlation_id"], "x")
    alert.update(type="t", severity="low", description="d")
    assert api("POST", "/api/v1/alerts", json=alert).status_code == 201
    names = [task.__name__ for task, *_ in submitted]
    assert names.count("_send_to_integrations") == sent


def test_an_integration_is_refused_when_its_secrets_could_not_be_stored(
    api, monkeypatch
):
    monkeypatch.delenv("SENTINEL_SECRET_KEK")
    refused = api("POST", json=SLACK)
    assert refused.status_code == 503
    assert "SENTINEL_SECRET_KEK" in refused.json["error"]
    assert api.audited == []


def test_entries_that_cannot_be_read_are_counted(api, monkeypatch):
    api.add()
    monkeypatch.setenv(
        "SENTINEL_SECRET_KEK", "b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb28="
    )
    listed = api("GET").json
    assert (listed["integrations"], listed["unreadable"]) == ([], 1)
