"""Containment routes: who may act, and what is forwarded."""

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import asgi_app


@pytest.fixture
def call():
    def run(role, method, path):
        reply = SimpleNamespace(status_code=200, content=b"{}", json=dict)
        with (
            patch.object(asgi_app.core, "record_request"),
            patch.object(
                asgi_app, "require_current_user", lambda r: {"id": 1, "role": role}
            ),
            patch.object(asgi_app.requests, "get", return_value=reply) as get,
            patch.object(asgi_app.requests, "post", return_value=reply) as post,
        ):
            rv = getattr(TestClient(asgi_app.asgi), method)(path)
        sent = [c.args[0] for c in (*get.call_args_list, *post.call_args_list)]
        return rv.status_code, sent

    asgi_app.limiter.enabled = False
    yield run
    asgi_app.limiter.enabled = True


@pytest.mark.parametrize(
    "path, upstream",
    [
        ("/api/v1/enforcement", "/enforcement"),
        ("/api/v1/containment/process", "/api/v1/containment/process"),
        ("/api/v1/containment/preview", "/api/v1/containment/preview"),
        ("/api/v1/containment/enf_1/release", "/api/v1/containment/enf_1/release"),
        ("/api/v1/containment/enf_1/keep", "/api/v1/enforcement-actions/enf_1/confirm"),
    ],
)
def test_actions_are_forwarded_for_admins_only(call, path, upstream):
    status, sent = call("admin", "post", path)
    assert status == 200 and sent[0].endswith(upstream)
    assert call("security_analyst", "post", path) == (403, [])


def test_unknown_verbs_are_not_forwarded(call):
    assert call("admin", "post", "/api/v1/containment/enf_1/delete") == (404, [])


def test_action_id_cannot_change_the_upstream_path(call):
    status, sent = call(
        "admin", "post", "/api/v1/containment/..%2F..%2Fpolicies/release"
    )
    assert status in (400, 404) and sent == []
