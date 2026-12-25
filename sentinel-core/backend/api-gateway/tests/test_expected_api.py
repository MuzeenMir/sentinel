"""Who may say that activity is normal, and what they may say."""

import os
import sys
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import alert_store  # noqa: E402
import asgi_app  # noqa: E402
import expected_store  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

PATH = "/api/v1/node/expected"
GOOD = {"path": "/tmp/build", "uid": 1000, "reason": "nightly build", "days": 30}


@pytest.fixture
def call(monkeypatch):
    """Requests as ``call.role``, with the store and the audit log recorded."""
    calls = []
    monkeypatch.setattr(expected_store, "count_active", lambda: 0)
    monkeypatch.setattr(
        expected_store, "add", lambda **entry: calls.append(("add", entry)) or 7
    )
    monkeypatch.setattr(
        expected_store, "end", lambda i, who: calls.append(("end", i, who)) or i == 7
    )
    monkeypatch.setattr(expected_store, "is_active", lambda i: i == 7)
    monkeypatch.setattr(expected_store, "list_entries", lambda: [{"id": 7}])
    monkeypatch.setattr(
        asgi_app.core,
        "audit_log",
        lambda _category, action, **fields: calls.append((action, fields["detail"])),
    )

    def request(method="POST", path=PATH, json=None):
        user = {"id": 1, "username": "ana", "role": request.role, "tenant_id": 1}
        with patch.object(asgi_app, "require_current_user", return_value=user):
            return TestClient(asgi_app.asgi).request(method, path, json=json)

    request.role, request.calls = "admin", calls
    return request


def test_an_admin_adds_one_and_it_is_audited_first(call):
    reply = call(json=GOOD)
    assert (reply.status_code, reply.json()) == (201, {"id": 7})
    entry = {**GOOD, "path": "/tmp/build/"}
    assert call.calls == [
        ("expected_activity_added", entry),
        ("add", {**entry, "created_by": "ana"}),
    ]


@pytest.mark.parametrize("error", [asgi_app.core.AuditLogError, OSError])
def test_nothing_is_silenced_when_it_cannot_be_audited(call, monkeypatch, error):
    def fail(*_args, **_fields):
        raise error("away")

    monkeypatch.setattr(asgi_app.core, "audit_log", fail)
    assert call(json=GOOD).status_code == 503
    assert call(path=f"{PATH}/7/end").status_code == 503
    assert call.calls == []


@pytest.mark.parametrize("role", ["operator", "security_analyst", "auditor", "viewer"])
def test_only_an_admin_may_change_them(call, role):
    call.role = role
    assert call(json=GOOD).status_code == 403
    assert call(path=f"{PATH}/7/end").status_code == 403
    assert call.calls == []
    may_read = role in ("operator", "security_analyst")
    assert call("GET").status_code == (200 if may_read else 403)


def test_ending_one(call):
    assert call(path=f"{PATH}/7/end").status_code == 200
    assert call.calls == [("expected_activity_ended", {"id": 7}), ("end", 7, "ana")]
    call.calls.clear()
    assert call(path=f"{PATH}/8/end").status_code == 404
    assert call(path=f"{PATH}/0/end").status_code == 404
    assert call.calls == []  # nor audited as if it had been


def test_there_is_a_limit(call, monkeypatch):
    monkeypatch.setattr(expected_store, "count_active", lambda: 100)
    assert call(json=GOOD).status_code == 409


@pytest.mark.parametrize(
    "given, stored",
    [
        ("/tmp/build", "/tmp/build/"),
        ("/tmp//build//", "/tmp/build/"),
        ("/tmp/pip-*", "/tmp/pip-"),
        ("/tmp/ci/*", "/tmp/ci/"),
        ("/tmp/ci/job-*", "/tmp/ci/job-"),
        ("/dev/shm/x", "/dev/shm/x/"),
    ],
)
def test_paths_are_stored_as_a_prefix(given, stored):
    assert expected_store.validate({**GOOD, "path": given})["path"] == stored


@pytest.mark.parametrize(
    "change",
    [
        {"path": path}
        for path in (
            "/tmp",
            "/tmp/",
            "/tmp/*",
            "/tmp/ab*",
            "/tmp//*",
            "/",
            "/home/me/",
            "/usr/bin/",
            "tmp/build",
            "/tmp/../etc/",
            "/tmp/./build",
            "/tmp/*/build",
            "/tmp/a\nb",
            "/tmp/" + "x" * 600,
            "/tmp/" + "x" * 507,
            None,
            7,
        )
    ]
    + [{"uid": uid} for uid in (-1, 2**32, "1000", True, None)]
    + [{"days": days} for days in (0, 366, 1.5, None)]
    + [{"reason": reason} for reason in ("", "  ", "x" * 501, "a\nb", "\x00", None)],
)
def test_what_is_refused(call, change):
    reply = call(json={**GOOD, **change})
    assert reply.status_code == 400 and reply.json()["error"]
    assert call.calls == []


def test_half_a_character_is_refused():
    with pytest.raises(ValueError):
        expected_store.validate({**GOOD, "reason": "\ud800"})


def test_a_body_that_is_not_json_is_refused(call):
    assert call(json=[1]).status_code == 400
    assert call().status_code == 400


def summary(path):
    return f"exec from world-writable path '{path}'"


@pytest.mark.parametrize(
    "text, paths, offered",
    [
        (summary("/tmp/build/run"), ["/tmp/Build/run"], "/tmp/Build/"),
        (summary("/tmp/b/x.sh"), ["/bin/sh", "/bin/sh", "/tmp/b/x.sh"], "/tmp/b/"),
        (summary("/tmp/run"), ["/tmp/run"], ""),  # to be filled in
        (summary("/tmp/a/../b/run"), ["/tmp/a/../b/run"], None),
        (summary("/tmp/a\nb/run"), ["/tmp/a\nb/run"], None),
        (summary("/tmp/b/run"), [None, "/usr/bin/x"], None),
        (summary("/tmp/b/nc") + "; interactive shell", ["/tmp/b/nc"], None),
        ("offensive tool 'nc'; " + summary("/tmp/b/nc"), ["/tmp/b/nc"], None),
        (None, ["/tmp/b/run"], None),
    ],
)
def test_only_a_lone_finding_can_be_called_expected(text, paths, offered):
    found = alert_store._could_be_expected(text, 1000, paths)
    assert found == (None if offered is None else {"path": offered, "uid": 1000})
    assert alert_store._could_be_expected(text, None, paths) is None
