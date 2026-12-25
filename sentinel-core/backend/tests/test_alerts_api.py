"""Posting alerts, against a Redis that is as strict about values as the real one."""

import importlib.util
import os
import sys

import fakeredis
import pytest

_BACKEND = os.path.join(os.path.dirname(__file__), "..")
_SERVICE = os.path.join(_BACKEND, "alert-service")
sys.path.insert(0, _BACKEND)
sys.path.append(_SERVICE)

import auth_middleware  # noqa: E402
import tenant_middleware  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "alert_service_app_strict", os.path.join(_SERVICE, "app.py")
)
alert_app = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(alert_app)

PATH = "/api/v1/alerts"
ALERT = {"type": "login", "description": "Unusual sign-in"}


@pytest.fixture
def call(monkeypatch):
    user = {"id": 1, "role": "admin", "tenant_id": 1}
    monkeypatch.setattr(auth_middleware, "_verify_token", lambda _token: user)
    monkeypatch.setattr(tenant_middleware, "_DEFAULT_TENANT_ID", 1)
    monkeypatch.setattr(
        alert_app, "redis_client", fakeredis.FakeRedis(decode_responses=True)
    )
    client = alert_app.app.test_client()

    def send(method, path=PATH, **kwargs):
        headers = {"Authorization": "Bearer t"}
        return client.open(path, method=method, headers=headers, **kwargs)

    return send


def test_only_type_and_description_are_needed(call):
    made = call("POST", json=ALERT)
    assert made.status_code == 201, made.json
    stored = call("GET", f"{PATH}/{made.json['alert_id']}").json
    assert stored["description"] == "Unusual sign-in"
    assert stored["severity"] == "medium"
    assert stored["assigned_to"] is None and stored["due_date"] is None


def test_equal_alerts_in_the_same_second_are_all_kept(call):
    ids = {call("POST", json=ALERT).json["alert_id"] for _ in range(50)}
    assert len(ids) == 50


@pytest.mark.parametrize("severity", ["urgent", "HIGH", None, ["high"], {"a": 1}])
def test_an_unknown_severity_is_refused(call, severity):
    refused = call("POST", json={**ALERT, "severity": severity})
    assert refused.status_code == 400
