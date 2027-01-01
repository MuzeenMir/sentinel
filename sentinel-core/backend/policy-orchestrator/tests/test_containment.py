"""Approved containment: what is allowed, in what order, and what is undone."""

import subprocess
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

import app as app_module
import auth_middleware
from _lib import responder_wire
from _lib.proposal_sig import ProposalSigner
from containment import (
    Containment,
    ContainmentError,
    EvidenceStore,
    clamp_ttl,
    describe,
    state_of,
)
from policies.rule_generator import RuleGenerator
from validation.policy_validator import PolicyValidator
from vendors import aws_security_group, iptables
from vendors.host_responder import HostResponderAdapter
from vendors.iptables import IptablesAdapter
from vendors.nftables import NftablesAdapter
from vendors.vendor_factory import VendorFactory

NODE = {"id": "p1", "pid": 42, "name": "python", "ghost": False,
        "start": "2026-12-24T10:00:00+00:00"}  # fmt: skip
FROZEN = {"boot_id": "b1", "processes": [[42, 7], [43, 9]]}


class Store:
    """Undo records. ``fail`` names one operation that raises."""

    def __init__(self, fail=None, row=None, steps=None):
        self.fail, self.row = fail, row
        self.steps = [] if steps is None else steps
        self.pending, self.created, self.marks = [], [], []

    def _step(self, name):
        self.steps.append(name)
        if self.fail == name:
            raise RuntimeError("database gone")

    def create_pending_record(self, **kwargs):
        self._step("pending")
        self.pending.append(kwargs)
        return "enf_1"

    def activate(self, action_id, **kwargs):
        self._step("activate")
        self.created.append({**self.pending[-1], **kwargs})
        return True

    def discard(self, action_id, *, tenant_id):
        self._step("discard")

    def claim_for_release(self, action_id, *, tenant_id):
        return self.row

    def mark_reverted(self, action_id, *, reason, tenant_id=None):
        self.marks.append(("reverted", reason, tenant_id))

    def mark_revert_failed(self, action_id, *, reason, tenant_id=None):
        self.marks.append(("failed", reason, tenant_id))


@pytest.fixture
def responder(monkeypatch):
    """Records calls to the node responder; set ``fail`` to refuse one."""
    state = SimpleNamespace(calls=[], fail=None, error=responder_wire.NotDone)

    def call(operation, timeout=15.0, **arguments):
        state.calls.append((operation, arguments))
        if operation == state.fail:
            raise state.error("refused by test")
        return FROZEN if operation == "freeze" else {}

    monkeypatch.setattr(responder_wire, "call", call)
    return state


@pytest.fixture
def audits():
    return []


def _containment(store, audits):
    return Containment(
        store, VendorFactory(), lambda _c, event, **kw: audits.append((event, kw))
    )


def _apply(store, audits, rules=None):
    return _containment(store, audits).apply(
        rules=rules or [{"kind": "process", "pid": 42, "seen_at": 1.0, "name": "x"}],
        vendor_name="host",
        reference="r",
        ttl_seconds=600,
        approver="mir",
        tenant_id=1,
        detail={},
    )


@pytest.mark.parametrize(
    "error, status",
    [(responder_wire.Declined, 422), (responder_wire.NotDone, 502)],
)
def test_a_target_that_is_refused_differs_from_a_host_out_of_reach(
    responder, audits, error, status
):
    responder.fail, responder.error = "freeze", error
    with pytest.raises(ContainmentError) as refused:
        _apply(Store(), audits)
    assert (str(refused.value), refused.value.status) == ("refused by test", status)


def test_undo_information_is_stored_with_the_action(responder, audits):
    store = Store()
    _apply(store, audits)
    assert store.created[0]["rules"][0]["frozen"] == FROZEN
    assert [a[0] for a in audits] == ["enforcement_authorized", "enforcement_applied"]


def test_authorisation_is_recorded_before_anything_happens(responder):
    def audit(*_args, **_kw):
        raise RuntimeError("audit log down")

    with pytest.raises(RuntimeError):
        Containment(Store(), VendorFactory(), audit).apply(
            rules=[{"kind": "process", "pid": 1, "seen_at": 1.0}],
            vendor_name="host", reference="r", ttl_seconds=60, approver="mir",
            tenant_id=1, detail={},
        )  # fmt: skip
    assert responder.calls == []


def test_how_to_undo_it_is_stored_before_the_host_changes(responder, monkeypatch):
    steps = []
    store = Store(steps=steps)
    call = responder_wire.call
    monkeypatch.setattr(
        responder_wire, "call", lambda op, **kw: steps.append(op) or call(op, **kw)
    )
    Containment(
        store, VendorFactory(), lambda _c, event, **kw: steps.append(event)
    ).apply(
        rules=[{"kind": "process", "pid": 42, "seen_at": 1.0}], vendor_name="host",
        reference="r", ttl_seconds=60, approver="mir", tenant_id=1, detail={},
    )  # fmt: skip
    assert steps == ["enforcement_authorized", "pending", "freeze", "activate",
                     "enforcement_applied"]  # fmt: skip
    # What the record holds is enough to undo the freeze that was asked for.
    recorded = store.pending[0]["rules"][0]["freeze_id"]
    assert recorded and responder.calls[0][1]["freeze_id"] == recorded


def test_nothing_happens_when_the_undo_cannot_be_recorded(responder, audits):
    with pytest.raises(ContainmentError) as error:
        _apply(Store(fail="pending"), audits)
    assert error.value.status == 500 and responder.calls == []


@pytest.mark.parametrize("lost", ["raises", "claimed by the reaper"])
def test_action_is_taken_back_when_it_cannot_be_activated(responder, audits, lost):
    store = Store(fail="activate" if lost == "raises" else None)
    if lost != "raises":
        store.activate = lambda action_id, **kw: False
    with pytest.raises(ContainmentError):
        _apply(store, audits)
    assert [c[0] for c in responder.calls] == ["freeze", "thaw"]
    assert responder.calls[1][1] == FROZEN
    assert store.steps[-1] == "discard"


def test_refusal_by_the_host_leaves_no_record(responder, audits):
    responder.fail = "freeze"
    store = Store()
    with pytest.raises(ContainmentError, match="refused by test"):
        _apply(store, audits)
    assert store.steps == ["pending", "discard"]
    assert [c[0] for c in responder.calls] == ["freeze"]


def test_an_action_whose_answer_was_lost_is_undone(responder, audits):
    responder.fail, responder.error = "freeze", responder_wire.ResponderError
    store = Store()
    with pytest.raises(ContainmentError):
        _apply(store, audits)
    freeze, thaw = responder.calls
    assert thaw == ("thaw", {"freeze_id": freeze[1]["freeze_id"]})
    assert store.steps == ["pending", "discard"]


@pytest.mark.parametrize(
    "stated, removed", [({}, 1), ({"uncertain": True}, 1), ({"uncertain": False}, 0)]
)
def test_only_an_adapter_that_says_so_has_changed_nothing(audits, stated, removed):
    undone = []
    vendor = SimpleNamespace(
        apply_rules=lambda rules: {"success": False, "message": "x", **stated},
        remove_rules=lambda rules: undone.append(rules) or {"success": True},
    )
    store = Store()
    factory = SimpleNamespace(get_vendor=lambda name: vendor)
    with pytest.raises(ContainmentError):
        Containment(store, factory, lambda *a, **k: None).apply(
            rules=[{"action": "DENY"}], vendor_name="v", reference="r",
            ttl_seconds=60, approver="mir", tenant_id=1, detail={},
        )  # fmt: skip
    assert len(undone) == removed and store.steps[-1] == "discard"


def _fail(*_args, **_kwargs):
    raise subprocess.CalledProcessError(1, "x", stderr="no")


def _missing(*_args, **_kwargs):
    raise FileNotFoundError


def test_adapters_say_whether_a_failure_changed_anything(monkeypatch):
    """Only what is certain is claimed: a transaction that was rejected, or a
    first step that was."""
    monkeypatch.setattr(iptables.subprocess, "run", _fail)
    assert NftablesAdapter._execute_script("x")["uncertain"] is False
    assert IptablesAdapter._execute(["iptables -A a"] * 2)["uncertain"] is False
    monkeypatch.setattr(iptables.subprocess, "run", _missing)
    assert NftablesAdapter._execute_script("x")["uncertain"] is False
    assert IptablesAdapter._execute(["iptables -A a"])["uncertain"] is False

    replies = [None, _fail]
    monkeypatch.setattr(
        iptables.subprocess, "run", lambda *a, **k: (replies.pop(0) or bool)()
    )
    assert IptablesAdapter._execute(["iptables -A a"] * 2)["uncertain"] is True


def test_the_aws_adapter_is_certain_only_of_a_rejection(monkeypatch):
    class Rejected(Exception):
        response = {"Error": {"Code": "UnauthorizedOperation"}}

    monkeypatch.setattr(aws_security_group, "ClientError", Rejected)
    monkeypatch.setenv("AWS_SECURITY_GROUP_ID", "sg-1")
    adapter = aws_security_group.AWSSecurityGroupAdapter()

    def outcome(*replies):
        waiting = list(replies)

        def step(**_kwargs):
            reply = waiting.pop(0)
            if reply:
                raise reply

        client = SimpleNamespace(authorize_security_group_ingress=step)
        monkeypatch.setattr(adapter, "_get_client", lambda: client)
        rules = [{"ip_permission": {}, "action": "ALLOW"} for _ in replies]
        return adapter._apply_permissions(rules)["uncertain"]

    assert outcome(Rejected(), Rejected()) is False
    assert outcome(None, Rejected()) is True
    assert outcome(TimeoutError()) is True


def test_the_reaper_is_left_to_undo_what_could_not_be_taken_back(monkeypatch, audits):
    def call(operation, **_arguments):
        raise responder_wire.ResponderError("the responder died")

    monkeypatch.setattr(responder_wire, "call", call)
    store = Store()
    with pytest.raises(ContainmentError):
        _apply(store, audits)
    assert store.marks == [("failed", "the responder died", 1)]
    assert "discard" not in store.steps


@pytest.mark.parametrize("fail", ["enforcement_applied", "enforcement_reverted"])
def test_a_lost_audit_entry_does_not_hide_what_was_done(responder, fail):
    def audit(_category, event, **_kw):
        if event == fail:
            raise RuntimeError("audit log down")

    row = {"vendor_name": "host", "rules": [{"kind": "process", "frozen": FROZEN}]}
    store = Store(row=row)
    containment = Containment(store, VendorFactory(), audit)
    applied = containment.apply(
        rules=[{"kind": "process", "pid": 42, "seen_at": 1.0}], vendor_name="host",
        reference="r", ttl_seconds=60, approver="mir", tenant_id=1, detail={},
    )  # fmt: skip
    assert applied["rollback_state"] == "active"
    released = containment.release("enf_1", approver="mir", tenant_id=1)
    assert released["rollback_state"] == "reverted"


def test_dry_run_is_never_reported_as_enforced(audits):
    """The iptables adapter answers success without doing anything by default."""
    store = Store()
    with pytest.raises(ContainmentError, match="dry-run") as error:
        _containment(store, audits).apply(
            rules=[{"action": "DENY", "source_ip": "203.0.113.5"}],
            vendor_name="iptables", reference="r", ttl_seconds=60, approver="mir",
            tenant_id=1, detail={},
        )  # fmt: skip
    assert error.value.status == 409 and store.steps == ["pending", "discard"]


def test_several_rules_apply_together_or_not_at_all(responder):
    responder.fail = "limit"
    result = HostResponderAdapter().apply_rules(
        [
            {"action": "DENY", "source_ip": "203.0.113.5", "source_cidr": "/32"},
            {"action": "RATE_LIMIT", "source_ip": "203.0.113.6"},
        ]
    )
    assert result["success"] is False
    assert [c[0] for c in responder.calls] == ["block", "limit", "unblock"]


@pytest.mark.parametrize(
    "source, address",
    [
        ({"ip": "203.0.113.5"}, "203.0.113.5/32"),
        ({"ip": "2001:db8::1"}, "2001:db8::1/128"),
        ({"ip": "::ffff:203.0.113.5"}, "::ffff:203.0.113.5/128"),
        ("2001:db8::1", "2001:db8::1/128"),
        # What was asked for is passed on, for the responder to refuse.
        ({"ip": "2001:db8::1", "cidr": "/32"}, "2001:db8::1/32"),
        ({"ip": "2001:db8::/32"}, "2001:db8::/32"),
    ],
)
def test_one_address_means_one_address_in_either_family(responder, source, address):
    rules = RuleGenerator().generate({"name": "x", "action": "DENY", "source": source})
    HostResponderAdapter().apply_rules(rules)
    assert responder.calls == [("block", {"address": address})]


@pytest.mark.parametrize("address", ["fe80::1%eth0", "2001:db8::1%a b", "fe80::%x/64"])
def test_an_address_with_a_scope_is_not_a_valid_rule(address):
    """The text after % is arbitrary, and adapters put addresses in commands."""
    for where in ("source", "destination"):
        with pytest.raises(ValueError):
            RuleGenerator().generate(
                {"name": "x", "action": "DENY", where: {"ip": address}}
            )
    for field in ("source_ip", "dest_ip"):
        rule = {"id": "r", "action": "DENY", "protocol": "TCP", field: address}
        issues = PolicyValidator().validate([rule])["issues"]
        assert any("Invalid" in issue["message"] for issue in issues)


def test_release_undoes_now(responder, audits):
    store = Store(
        row={"vendor_name": "host", "rules": [{"kind": "process", "frozen": FROZEN}]}
    )
    _containment(store, audits).release("enf_1", approver="mir", tenant_id=1)
    assert responder.calls == [("thaw", FROZEN)]
    assert store.marks == [("reverted", "released by mir", 1)]
    assert audits[0][0] == "enforcement_release_authorized"


def test_nothing_is_released_unless_it_can_be_recorded(responder):
    def audit(*_args, **_kw):
        raise RuntimeError("audit log down")

    row = {"vendor_name": "host", "rules": [{"kind": "process", "frozen": FROZEN}]}
    with pytest.raises(RuntimeError):
        Containment(Store(row=row), VendorFactory(), audit).release(
            "enf_1", approver="mir", tenant_id=1
        )
    assert responder.calls == []


def test_failed_release_is_left_for_the_reaper(responder, audits):
    responder.fail = "thaw"
    store = Store(
        row={"vendor_name": "host", "rules": [{"kind": "process", "frozen": FROZEN}]}
    )
    with pytest.raises(ContainmentError, match="retried"):
        _containment(store, audits).release("enf_1", approver="mir", tenant_id=1)
    assert store.marks[0][0] == "failed"


def test_only_address_blocks_are_restored(responder):
    HostResponderAdapter().restore(
        [
            {"kind": "process", "pid": 42, "seen_at": 1.0, "frozen": FROZEN},
            {"action": "DENY", "source_ip": "203.0.113.5", "source_cidr": "/32"},
        ]
    )
    assert responder.calls == [("block", {"address": "203.0.113.5/32"})]


@pytest.mark.parametrize("missed", [{"not_stopped": [43]}, {"incomplete": "growing"}])
def test_a_partial_freeze_is_shown_as_one_only_while_in_force(missed):
    rules = [{"kind": "process", "name": "sh", "frozen": {**FROZEN, **missed}}]
    shown = {
        state: state_of({"rollback_state": state, "rules": rules})
        for state in ("pending", "active", "confirmed", "reverted", "revert_failed")
    }
    assert shown == {
        "pending": "pending", "active": "partial", "confirmed": "partial",
        "reverted": "reverted", "revert_failed": "revert_failed",
    }  # fmt: skip
    assert state_of({"rollback_state": "active", "rules": []}) == "active"


# --- evidence ----------------------------------------------------------------------


def _evidence(row):
    store = EvidenceStore(connect=None)
    store._one = lambda sql, params: row
    return store


def test_a_process_is_named_by_evidence_not_by_pid():
    rule = _evidence({"hostname": "h", "graph": {"nodes": [NODE]}}).chain_process(
        "c", "p1"
    )
    assert rule["pid"] == 42
    assert (
        rule["seen_at"] == datetime(2026, 12, 24, 10, tzinfo=timezone.utc).timestamp()
    )


@pytest.mark.parametrize(
    "row, node, status",
    [
        (None, "p1", 404),
        ({"hostname": "h", "graph": {"nodes": [NODE]}}, "p9", 404),
        ({"hostname": "h", "graph": {"nodes": [{**NODE, "ghost": True}]}}, "p1", 422),
    ],
)
def test_unknown_or_unobserved_processes_are_refused(row, node, status):
    with pytest.raises(ContainmentError) as error:
        _evidence(row).chain_process("c", node)
    assert error.value.status == status


@pytest.mark.parametrize("reference", ["", None, "web-01", "alert-", "alert-1;drop"])
def test_a_freeze_proposal_must_name_an_alert(reference):
    with pytest.raises(ContainmentError):
        _evidence(
            {"id": 1, "pid": 1, "comm": "x", "hostname": "h", "seen": "x"}
        ).alert_process(reference)


def test_ttl_is_bounded():
    assert [clamp_ttl(v, 900) for v in (None, 1, "600", 10**9)] == [900, 60, 600, 86400]
    with pytest.raises(ContainmentError):
        clamp_ttl("soon", 900)


def test_describe_covers_every_kind():
    assert (
        describe([{"kind": "process", "name": "sh", "frozen": FROZEN}])["process_count"]
        == 2
    )
    assert describe([{"action": "DENY", "source_ip": "1.2.3.4"}])["kind"] == "address"
    assert describe([])["target"] is None


# --- routes ------------------------------------------------------------------------


@pytest.fixture
def as_role(monkeypatch):
    def use(role):
        monkeypatch.setattr(
            auth_middleware,
            "_verify_token",
            lambda token: {"username": "mir", "role": role, "tenant_id": 1},
        )
        return app_module.app.test_client()

    return use


AUTH = {"Authorization": "Bearer t"}


def test_freeze_route_end_to_end(as_role, responder, audits, monkeypatch):
    store = Store()
    monkeypatch.setattr(app_module, "enforcement_store", store)
    monkeypatch.setattr(app_module, "audit_log", lambda *a, **k: audits.append(a[1]))
    monkeypatch.setattr(
        app_module, "evidence_store",
        _evidence({"hostname": "h", "graph": {"nodes": [NODE]}}),
    )  # fmt: skip
    rv = as_role("admin").post(
        "/api/v1/containment/process",
        json={"chain_id": "c", "node_id": "p1", "pid": 1, "ttl_seconds": 120},
        headers=AUTH,
    )
    assert rv.status_code == 201
    assert responder.calls[0][1]["pid"] == 42  # the pid in the body is ignored
    assert store.created[0]["vendor_name"] == "host"


@pytest.mark.parametrize("role", ["security_analyst", "operator", "viewer"])
@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/containment/process",
        "/api/v1/containment/address",
        "/api/v1/containment/preview",
        "/api/v1/containment/enf_1/release",
        "/api/v1/enforcement-actions/enf_1/confirm",
    ],
)
def test_only_an_admin_can_act(as_role, responder, role, path):
    assert as_role(role).post(path, json={}, headers=AUTH).status_code == 403
    assert responder.calls == []


@pytest.fixture
def admin(as_role, responder, monkeypatch):
    """An admin's client, with every database call and audit recorded in order."""
    steps = []
    store = Store(steps=steps)
    store.confirm_permanent = lambda *a, **k: steps.append("confirm") or {"id": 1}
    monkeypatch.setitem(app_module.app.config, "ENFORCEMENT_DEFAULT_VENDOR", "host")
    monkeypatch.setattr(app_module, "enforcement_store", store)
    monkeypatch.setattr(
        app_module, "audit_log", lambda _c, event, **kw: steps.append((event, kw))
    )
    client = as_role("admin")

    def post(path, **body):
        return client.post(path, json=body, headers=AUTH)

    return SimpleNamespace(post=post, store=store, steps=steps, client=client)


@pytest.mark.parametrize(
    "address,blocked",
    [
        ("203.0.113.9", "203.0.113.9/32"),
        (" 203.0.113.0/24 ", "203.0.113.0/24"),
        ("2001:db8::9", "2001:db8::9/128"),
    ],
)
def test_an_admin_can_block_an_address(admin, responder, address, blocked):
    rv = admin.post(
        "/api/v1/containment/address",
        address=address,
        reason="scanning us",
        ttl_seconds=600,
    )
    assert rv.status_code == 201, rv.get_json()
    assert responder.calls == [("block", {"address": blocked})]
    event, fields = admin.steps[0]
    assert event == "enforcement_authorized"
    assert fields["detail"]["reason"] == "scanning us"
    assert fields["detail"]["approver"] == "mir"
    shown = describe(admin.store.created[0]["rules"])
    assert shown["kind"] == "address"
    assert shown["target"] == blocked.removesuffix("/32").removesuffix("/128")


@pytest.mark.parametrize(
    "body",
    [
        {"address": "example.com", "reason": "why not"},
        {"address": "203.0.113.9/24", "reason": "which one is meant?"},
        {"address": "fe80::1%eth0", "reason": "scoped"},
        {"reason": "nothing named"},
        {"address": "203.0.113.9"},
        {"address": "203.0.113.9", "reason": " x "},
        {"address": "203.0.113.9", "reason": ["list"]},
    ],
)
def test_an_unclear_block_is_refused(admin, responder, body):
    assert admin.post("/api/v1/containment/address", **body).status_code == 400
    assert responder.calls == [] and admin.steps == []


def test_what_the_host_refuses_is_reported(admin, responder):
    responder.fail = "block"
    rv = admin.post(
        "/api/v1/containment/address", address="203.0.113.9", reason="testing"
    )
    assert rv.status_code >= 400
    assert "refused by test" in rv.get_json()["error"]


def test_keeping_an_action_is_authorised_on_record_first(admin):
    rv = admin.post("/api/v1/enforcement-actions/enf_1/confirm")
    assert rv.status_code == 200
    names = [s if isinstance(s, str) else s[0] for s in admin.steps]
    assert names == [
        "enforcement_confirm_authorized",
        "confirm",
        "enforcement_confirmed",
    ]


def test_a_lost_audit_entry_does_not_hide_that_an_action_was_kept(admin, monkeypatch):
    def audit(_category, event, **_kwargs):
        if event == "enforcement_confirmed":
            raise RuntimeError("audit log gone")

    monkeypatch.setattr(app_module, "audit_log", audit)
    assert admin.post("/api/v1/enforcement-actions/enf_1/confirm").status_code == 200


# --- what an action would affect ---------------------------------------------------

PREVIEW = "/api/v1/containment/preview"
KEY = b"k" * 40
PROCESS = {"kind": "process", "pid": 42, "seen_at": 5.0, "name": "python"}


@pytest.fixture
def evidence(monkeypatch):
    found = SimpleNamespace(
        chain_process=lambda chain, node: {**PROCESS, "asked": (chain, node)},
        alert_process=lambda reference: PROCESS,
    )
    monkeypatch.setattr(app_module, "evidence_store", found)
    monkeypatch.setenv("COPILOT_PROPOSAL_SIGNING_KEY", KEY.decode())
    return found


def _proposal():
    draft = {
        "proposal_id": "proposal:p1",
        "action_type": "freeze",
        "entity_id": "alert-7",
        "ttl_seconds": 900,
        "reversible": True,
        "executed": False,
    }
    return ProposalSigner(KEY).issue(draft)


@pytest.mark.parametrize(
    "body, asked",
    [
        (
            {"chain_id": "c1", "node_id": "p1"},
            ("reach_process", {"pid": 42, "seen_at": 5.0}),
        ),
        ({"address": "203.0.113.9"}, ("reach_address", {"address": "203.0.113.9/32"})),
    ],
)
def test_looking_first_changes_and_records_nothing(
    admin, responder, evidence, body, asked
):
    rv = admin.post(PREVIEW, **body)
    assert rv.status_code == 200, rv.get_json()
    assert rv.get_json()["refused"] is None
    assert responder.calls == [asked]
    assert admin.steps == []


def test_looking_at_a_proposal_does_not_use_it_up(admin, responder, evidence):
    proposal = _proposal()
    for _ in range(2):
        assert admin.post(PREVIEW, proposal=proposal).status_code == 200
    assert {operation for operation, _ in responder.calls} == {"reach_process"}
    assert admin.steps == []


def test_a_forged_proposal_reveals_nothing(admin, responder, evidence):
    forged = {**_proposal(), "entity_id": "alert-8"}
    assert admin.post(PREVIEW, proposal=forged).status_code == 403
    assert responder.calls == []


def test_a_refusal_is_told_beforehand(admin, responder, evidence):
    responder.fail, responder.error = "reach_address", responder_wire.Declined
    rv = admin.post(PREVIEW, address="203.0.113.9")
    assert (rv.status_code, rv.get_json()) == (200, {"refused": "refused by test"})


def test_a_host_that_does_not_answer_is_not_taken_for_no_effect(
    admin, responder, evidence
):
    responder.fail = "reach_address"
    rv = admin.post(PREVIEW, address="203.0.113.9")
    assert rv.status_code == 502 and "refused" not in rv.get_json()


@pytest.mark.parametrize("body", [{}, {"address": "example.com"}, {"proposal": "x"}])
def test_looking_at_nothing_in_particular_is_refused(admin, responder, evidence, body):
    assert admin.post(PREVIEW, **body).status_code == 400
    assert responder.calls == []
