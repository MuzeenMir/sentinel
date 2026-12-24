"""Integration tests for the copilot HTTP endpoints.

The copilot stack is overridden with a fake client + registry so no network or
inference happens; Redis is the in-memory fake from conftest.
"""

import pytest
from types import SimpleNamespace


from anthropic_client import LLMResponse
from copilot import Copilot
from persistence import SessionStore


def _resp(text="", tool_calls=None, stop_reason="end_turn"):
    return LLMResponse(
        text=text,
        stop_reason=stop_reason,
        tool_calls=tool_calls or [],
        usage={"input_tokens": 1, "output_tokens": 1, "cache_read_input_tokens": 0},
    )


class FakeClient:
    def __init__(self, responses):
        self._r = list(responses)

    def complete(self, **kw):
        return self._r.pop(0)


class FakeRegistry:
    def __init__(self, results):
        self.results = results

    def definitions(self):
        return [
            {"name": n, "description": "d", "input_schema": {"type": "object"}}
            for n in self.results
        ]

    def execute(self, name, tool_input):
        return self.results[name]


def _install(app_module, monkeypatch, client, registry):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(app_module, "audit_sink", lambda **k: None)
    monkeypatch.setattr(app_module, "make_registry", lambda *_, **__: registry)
    monkeypatch.setattr(
        app_module,
        "make_copilot_context",
        lambda actor, tenant_id=None: SimpleNamespace(
            copilot=Copilot(client=client, registry=registry),
            registry=registry,
            auditor=None,
        ),
    )


def test_summarize_returns_grounded_summary(app_module, monkeypatch):
    registry = FakeRegistry(
        {
            "get_audit_events": {
                "tool": "get_audit_events",
                "ok": True,
                "result": {"events": [{"id": "e1"}]},
                "record_ids": ["audit:e1"],
            },
            "get_enforcement_state": {
                "tool": "get_enforcement_state",
                "ok": True,
                "result": {"state": "none"},
                "record_ids": ["enforce:h1"],
            },
            "get_node_alerts": {
                "tool": "get_node_alerts",
                "ok": True,
                "result": {"alerts": []},
                "record_ids": [],
            },
        }
    )
    client = FakeClient(
        [_resp(text="Elevated risk [audit:e1], no enforcement [enforce:h1].")]
    )
    _install(app_module, monkeypatch, client, registry)

    rv = app_module.app.test_client().post(
        "/copilot/summarize", json={"entity_id": "h1"}
    )

    assert rv.status_code == 200
    body = rv.get_json()
    assert body["grounded"] is True
    assert body["entity_id"] == "h1"
    assert "audit:e1" in body["citations"]
    assert body["session_id"]
    # C2: cited ids carry a verifiable source-hash fingerprint.
    assert body["citation_provenance"]["audit:e1"]


def test_summarize_prefetches_the_node_detector_feed(app_module, monkeypatch):
    """node_alerts is the node product's primary signal. Small local models
    don't reliably decide to fetch it on their own (observed with a 3B Qwen:
    it *recommended* calling get_node_alerts instead of calling it), so the
    summary must be deterministically seeded with the detector feed.
    """
    calls = []

    class RecordingRegistry(FakeRegistry):
        def execute(self, name, tool_input):
            calls.append(name)
            return {
                "tool": name,
                "ok": True,
                "result": {},
                "record_ids": [f"{name}:r1"],
            }

    registry = RecordingRegistry({})
    client = FakeClient([_resp(text="quiet host [get_node_alerts:r1]")])
    _install(app_module, monkeypatch, client, registry)

    rv = app_module.app.test_client().post(
        "/copilot/summarize", json={"entity_id": "h1"}
    )

    assert rv.status_code == 200
    assert "get_node_alerts" in calls


def test_summarize_requires_entity_id(app_module, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    rv = app_module.app.test_client().post("/copilot/summarize", json={})
    assert rv.status_code == 400


def test_summarize_503_when_inference_disabled(app_module, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    rv = app_module.app.test_client().post(
        "/copilot/summarize", json={"entity_id": "h1"}
    )
    assert rv.status_code == 503


def test_summarize_rate_limited(app_module, monkeypatch):
    registry = FakeRegistry(
        {
            "get_audit_events": {"ok": True, "result": {}, "record_ids": []},
            "get_enforcement_state": {"ok": True, "result": {}, "record_ids": []},
            "get_node_alerts": {"ok": True, "result": {}, "record_ids": []},
        }
    )
    # fresh client per call; rate limit is what we assert
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("COPILOT_RATE_LIMIT", "1")
    monkeypatch.setattr(app_module, "audit_sink", lambda **k: None)
    monkeypatch.setattr(app_module, "make_registry", lambda *_, **__: registry)
    monkeypatch.setattr(
        app_module,
        "make_copilot_context",
        lambda actor, tenant_id=None: SimpleNamespace(
            copilot=Copilot(client=FakeClient([_resp(text="ok")]), registry=registry),
            registry=registry,
            auditor=None,
        ),
    )
    c = app_module.app.test_client()
    first = c.post("/copilot/summarize", json={"entity_id": "h1", "actor": "a@x"})
    second = c.post("/copilot/summarize", json={"entity_id": "h1", "actor": "a@x"})
    assert first.status_code == 200
    assert second.status_code == 429


def test_ask_uses_session_and_tools(app_module, monkeypatch, fake_redis):
    registry = FakeRegistry(
        {
            "get_audit_events": {
                "tool": "get_audit_events",
                "ok": True,
                "result": {"events": [{"id": "e9"}]},
                "record_ids": ["audit:e9"],
            },
        }
    )
    client = FakeClient(
        [
            _resp(
                stop_reason="tool_use",
                tool_calls=[
                    {
                        "id": "tc",
                        "name": "get_audit_events",
                        "input": {"entity_id": "h1"},
                    }
                ],
            ),
            _resp(text="Recent failed logins [audit:e9]."),
        ]
    )
    _install(app_module, monkeypatch, client, registry)
    sid = SessionStore(fake_redis).create_session("h1")

    rv = app_module.app.test_client().post(
        "/copilot/ask", json={"session_id": sid, "question": "what happened?"}
    )

    assert rv.status_code == 200
    body = rv.get_json()
    assert body["grounded"] is True
    assert "audit:e9" in body["citations"]


def test_ask_is_tenant_isolated(app_module, monkeypatch, fake_redis):
    # C3: a session created under tenant-a cannot be reached by tenant-b through
    # the gateway, even with the real session id.
    registry = FakeRegistry({})
    client = FakeClient([_resp(text="answer")])
    monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "svc-tok")
    _install(app_module, monkeypatch, client, registry)
    sid = SessionStore(fake_redis, tenant_id="tenant-a").create_session("h1")

    def hdr(tenant):
        return {"X-Internal-Service-Token": "svc-tok", "X-Tenant-Id": tenant}

    c = app_module.app.test_client()
    other = c.post(
        "/copilot/ask",
        json={"session_id": sid, "question": "what happened?"},
        headers=hdr("tenant-b"),
    )
    assert other.status_code == 404  # foreign tenant — session not visible

    owner = c.post(
        "/copilot/ask",
        json={"session_id": sid, "question": "what happened?"},
        headers=hdr("tenant-a"),
    )
    assert owner.status_code == 200  # owning tenant resolves its own session


def test_ask_unknown_session_404(app_module, monkeypatch):
    registry = FakeRegistry({})
    client = FakeClient([_resp(text="x")])
    _install(app_module, monkeypatch, client, registry)
    rv = app_module.app.test_client().post(
        "/copilot/ask", json={"session_id": "copilot:session:nope", "question": "hi"}
    )
    assert rv.status_code == 404


def test_propose_returns_unexecuted_reversible_draft(app_module, monkeypatch):
    monkeypatch.setenv("COPILOT_PROPOSAL_SIGNING_KEY", "k")
    monkeypatch.setattr(app_module, "audit_sink", lambda **k: None)
    rv = app_module.app.test_client().post(
        "/copilot/propose",
        json={"entity_id": "h1", "action_type": "block", "rationale": "brute force"},
    )
    assert rv.status_code == 200
    proposal = rv.get_json()["proposal"]
    assert proposal["executed"] is False
    assert proposal["reversible"] is True
    assert proposal["ttl_seconds"] == 900


def test_propose_requires_fields(app_module, monkeypatch):
    rv = app_module.app.test_client().post("/copilot/propose", json={"entity_id": "h1"})
    assert rv.status_code == 400


def test_propose_rejects_entity_id_path_injection(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "audit_sink", lambda **k: None)
    rv = app_module.app.test_client().post(
        "/copilot/propose",
        json={"entity_id": "../../x", "action_type": "block", "rationale": "r"},
    )
    assert rv.status_code == 400


def test_confirm_is_verify_only_and_does_not_consume_the_nonce(app_module, monkeypatch):
    monkeypatch.setenv("COPILOT_PROPOSAL_SIGNING_KEY", "k")
    monkeypatch.setattr(app_module, "audit_sink", lambda **k: None)
    c = app_module.app.test_client()
    pr = c.post(
        "/copilot/propose",
        json={"entity_id": "h1", "action_type": "block", "rationale": "r"},
    )
    proposal = pr.get_json()["proposal"]
    assert proposal["signature"] and proposal["nonce"]

    ok = c.post("/copilot/confirm", json={"proposal": proposal})
    assert ok.status_code == 200
    assert ok.get_json()["confirmed"] is True

    # confirm is advisory validation only and must NOT consume the single-use
    # nonce -- the enforcement boundary (policy-orchestrator POST /enforcement)
    # owns single-use. Consuming here too would double-spend it and make every
    # real confirm->enforce call fail as a replay. So a repeat still validates.
    again = c.post("/copilot/confirm", json={"proposal": proposal})
    assert again.status_code == 200
    assert again.get_json()["confirmed"] is True


def test_confirm_rejects_tampered_proposal(app_module, monkeypatch):
    monkeypatch.setenv("COPILOT_PROPOSAL_SIGNING_KEY", "k")
    monkeypatch.setattr(app_module, "audit_sink", lambda **k: None)
    c = app_module.app.test_client()
    pr = c.post(
        "/copilot/propose",
        json={"entity_id": "h1", "action_type": "block", "rationale": "r"},
    )
    proposal = pr.get_json()["proposal"]
    proposal["action_type"] = "quarantine"  # escalate after signing

    bad = c.post("/copilot/confirm", json={"proposal": proposal})
    assert bad.status_code == 400  # signature mismatch, never executes


def test_rate_limit_key_ignores_spoofed_actor(app_module, monkeypatch):
    # Rotating the client-supplied 'actor' must NOT mint a fresh rate-limit
    # bucket, otherwise the limit is trivially bypassed.
    registry = FakeRegistry(
        {
            "get_audit_events": {"ok": True, "result": {}, "record_ids": []},
            "get_enforcement_state": {"ok": True, "result": {}, "record_ids": []},
            "get_node_alerts": {"ok": True, "result": {}, "record_ids": []},
        }
    )
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("COPILOT_RATE_LIMIT", "1")
    monkeypatch.delenv("INTERNAL_SERVICE_TOKEN", raising=False)
    monkeypatch.setattr(app_module, "audit_sink", lambda **k: None)
    monkeypatch.setattr(app_module, "make_registry", lambda *_, **__: registry)
    monkeypatch.setattr(
        app_module,
        "make_copilot_context",
        lambda actor, tenant_id=None: SimpleNamespace(
            copilot=Copilot(
                client=FakeClient([_resp(text="ok"), _resp(text="ok")]),
                registry=registry,
            ),
            registry=registry,
            auditor=None,
        ),
    )
    c = app_module.app.test_client()
    first = c.post("/copilot/summarize", json={"entity_id": "h1", "actor": "a@x"})
    second = c.post(
        "/copilot/summarize", json={"entity_id": "h1", "actor": "rotated@y"}
    )
    assert first.status_code == 200
    assert second.status_code == 429  # different body actor, same real key


def test_xactor_honored_only_when_service_token_valid(app_module, monkeypatch):
    # With a valid internal service token the gateway-forwarded X-Actor keys the
    # limiter, so two DIFFERENT authenticated actors get independent buckets.
    registry = FakeRegistry(
        {
            "get_audit_events": {"ok": True, "result": {}, "record_ids": []},
            "get_enforcement_state": {"ok": True, "result": {}, "record_ids": []},
            "get_node_alerts": {"ok": True, "result": {}, "record_ids": []},
        }
    )
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("COPILOT_RATE_LIMIT", "1")
    monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "svc-tok")
    monkeypatch.setattr(app_module, "audit_sink", lambda **k: None)
    monkeypatch.setattr(app_module, "make_registry", lambda *_, **__: registry)
    monkeypatch.setattr(
        app_module,
        "make_copilot_context",
        lambda actor, tenant_id=None: SimpleNamespace(
            copilot=Copilot(
                client=FakeClient([_resp(text="ok"), _resp(text="ok")]),
                registry=registry,
            ),
            registry=registry,
            auditor=None,
        ),
    )
    c = app_module.app.test_client()
    hdr_a = {"X-Internal-Service-Token": "svc-tok", "X-Actor": "alice"}
    hdr_b = {"X-Internal-Service-Token": "svc-tok", "X-Actor": "bob"}
    first = c.post("/copilot/summarize", json={"entity_id": "h1"}, headers=hdr_a)
    second = c.post("/copilot/summarize", json={"entity_id": "h1"}, headers=hdr_b)
    assert first.status_code == 200
    assert second.status_code == 200  # distinct authenticated actors = distinct buckets


# --- approval queue (GET /copilot/proposals) ---------------------------------


class _FakeCursor:
    def __init__(self, rows):
        self._rows = rows

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self._sql = sql

    def fetchall(self):
        return self._rows


class _FakeConn:
    def __init__(self, rows):
        self._rows = rows
        self.closed = False

    def cursor(self):
        return _FakeCursor(self._rows)

    def close(self):
        self.closed = True


def _pending_row(alert_id=7):
    import json as _json
    from datetime import datetime, timezone

    return (
        alert_id,
        "critical",
        "nc",
        "/usr/bin/nc",
        "host-9",
        "offensive tool 'nc'",
        f"Reverse shell tooling [node_alert:{alert_id}].",
        _json.dumps([f"node_alert:{alert_id}"]),
        _json.dumps(
            {
                "proposal_id": "proposal:xyz",
                "action_type": "quarantine",
                "reversible": True,
                "executed": False,
                "signature": "sig",
            }
        ),
        datetime(2026, 7, 8, 4, 0, tzinfo=timezone.utc),
    )


def test_list_proposals_returns_pending_queue(app_module, monkeypatch):
    conn = _FakeConn([_pending_row(7)])
    monkeypatch.setattr(app_module, "_triage_db", lambda: conn)

    rv = app_module.app.test_client().get("/copilot/proposals")

    assert rv.status_code == 200
    body = rv.get_json()
    assert len(body["proposals"]) == 1
    item = body["proposals"][0]
    assert item["alert_id"] == 7
    assert item["severity"] == "critical"
    assert item["proposal"]["proposal_id"] == "proposal:xyz"
    assert item["proposal"]["executed"] is False
    assert item["citations"] == ["node_alert:7"]
    # the connection is always released
    assert conn.closed is True


def test_list_proposals_is_resilient_to_db_error(app_module, monkeypatch):
    def _boom():
        raise RuntimeError("pg down")

    monkeypatch.setattr(app_module, "_triage_db", _boom)

    rv = app_module.app.test_client().get("/copilot/proposals")

    assert rv.status_code == 503
    assert "proposals" in rv.get_json()
    assert rv.get_json()["proposals"] == []


@pytest.mark.parametrize(
    "token,role,allowed",
    [("tok", "admin", True), ("tok", "operator", False), ("wrong", "admin", False)],
)
def test_only_a_gateway_vouched_admin_may_read_audit(
    app_module, monkeypatch, token, role, allowed
):
    monkeypatch.setenv("INTERNAL_SERVICE_TOKEN", "tok")
    monkeypatch.setattr(app_module, "make_inference_client", lambda: FakeClient([]))
    headers = {"X-Internal-Service-Token": token, "X-Role": role}
    with app_module.app.test_request_context(headers=headers):
        registry = app_module.make_copilot_context("user:1", 1).registry
    names = {tool["name"] for tool in registry.definitions()}
    assert ("get_audit_events" in names) is allowed
