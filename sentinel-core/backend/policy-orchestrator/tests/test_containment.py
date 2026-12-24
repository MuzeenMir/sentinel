"""Approved containment: what is allowed, in what order, and what is undone."""

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

import app as app_module
import auth_middleware
from _lib import responder_wire
from containment import (
    Containment,
    ContainmentError,
    EvidenceStore,
    clamp_ttl,
    describe,
)
from vendors.host_responder import HostResponderAdapter
from vendors.vendor_factory import VendorFactory

NODE = {"id": "p1", "pid": 42, "name": "python", "ghost": False,
        "start": "2026-12-24T10:00:00+00:00"}  # fmt: skip
FROZEN = {"boot_id": "b1", "processes": [[42, 7], [43, 9]]}


class Store:
    def __init__(self, fail=False, row=None):
        self.fail, self.row = fail, row
        self.created, self.marks = [], []

    def create_active_record(self, **kwargs):
        if self.fail:
            raise RuntimeError("database gone")
        self.created.append(kwargs)
        return {"action_id": "enf_1"}

    def claim_for_release(self, action_id, *, tenant_id):
        return self.row

    def mark_reverted(self, action_id, *, reason, tenant_id=None):
        self.marks.append(("reverted", reason, tenant_id))

    def mark_revert_failed(self, action_id, *, reason, tenant_id=None):
        self.marks.append(("failed", reason, tenant_id))


@pytest.fixture
def responder(monkeypatch):
    """Records calls to the node responder; set ``fail`` to refuse one."""
    state = SimpleNamespace(calls=[], fail=None)

    def call(operation, timeout=15.0, **arguments):
        state.calls.append((operation, arguments))
        if operation == state.fail:
            raise responder_wire.ResponderError("refused by test")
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


def test_action_is_taken_back_when_it_cannot_be_recorded(responder, audits):
    with pytest.raises(ContainmentError):
        _apply(Store(fail=True), audits)
    assert [c[0] for c in responder.calls] == ["freeze", "thaw"]
    assert responder.calls[1][1] == FROZEN


def test_refusal_by_the_host_is_reported_not_recorded(responder, audits):
    responder.fail = "freeze"
    store = Store()
    with pytest.raises(ContainmentError, match="refused by test"):
        _apply(store, audits)
    assert store.created == []


def test_dry_run_is_never_reported_as_enforced(audits):
    """The iptables adapter answers success without doing anything by default."""
    store = Store()
    with pytest.raises(ContainmentError, match="dry-run") as error:
        _containment(store, audits).apply(
            rules=[{"action": "DENY", "source_ip": "203.0.113.5"}],
            vendor_name="iptables", reference="r", ttl_seconds=60, approver="mir",
            tenant_id=1, detail={},
        )  # fmt: skip
    assert error.value.status == 409 and store.created == []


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


@pytest.mark.parametrize("address", ["::ffff:203.0.113.5", "2001:db8::1"])
def test_one_ipv6_address_stays_one_address(responder, address):
    """The rule generator adds /32 to any single address it is given."""
    rule = {"action": "DENY", "source_ip": address, "source_cidr": "/32"}
    HostResponderAdapter().apply_rules([rule])
    assert responder.calls == [("block", {"address": address})]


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
    "path", ["/api/v1/containment/process", "/api/v1/containment/enf_1/release"]
)
def test_only_an_admin_can_act(as_role, responder, role, path):
    assert as_role(role).post(path, json={}, headers=AUTH).status_code == 403
    assert responder.calls == []
