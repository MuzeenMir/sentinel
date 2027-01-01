"""The adapter and the node responder must agree on every operation.

Both are the real thing here, talking over a real socket and freezing a real
process. Only the last step into the kernel's firewall is replaced.
"""

import os
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), "..", "..", "node-responder")
)

import firewall
import processes
import responder
from _lib import responder_wire
from containment import Containment, ContainmentError, describe, state_of
from vendors.host_responder import HostResponderAdapter
from vendors.vendor_factory import VendorFactory


@pytest.fixture
def node(tmp_path, monkeypatch):
    scripts = []

    def nft(script, *arguments):
        if script:
            scripts.append(script.strip())
        return subprocess.CompletedProcess(arguments, 0, "", "")

    monkeypatch.setattr(firewall, "host_addresses", dict)
    monkeypatch.setenv(responder_wire.KEY_ENV, "k" * 40)
    monkeypatch.setenv(responder_wire.SOCKET_ENV, str(tmp_path / "r.sock"))
    control = processes.ProcessControl(journal=str(tmp_path / "frozen.json"))
    service = responder.Responder(control, firewall.Firewall(nft))
    server = responder.make_server(str(tmp_path / "r.sock"), b"k" * 40, service)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield SimpleNamespace(scripts=scripts, control=control, service=service)
    server.shutdown()
    server.server_close()


@pytest.fixture
def victim():
    proc = subprocess.Popen(["sleep", "60"])
    yield proc
    proc.kill()
    proc.wait()


class Store:
    """The undo record as the database would return it."""

    rules = None

    def create_pending_record(self, *, rules, **_fields):
        self.rules = rules
        return "enf_1"

    def activate(self, action_id, *, rules, apply_result, **_fields):
        self.rules, self.apply_result = rules, apply_result
        return True

    def discard(self, action_id, *, tenant_id):
        self.rules = None

    def mark_revert_failed(self, action_id, *, reason, tenant_id=None):
        pass


def _freeze(store, pid):
    return Containment(store, VendorFactory(), lambda *a, **k: None).apply(
        rules=[{"kind": "process", "pid": pid, "seen_at": time.time(), "name": "x"}],
        vendor_name="host", reference="r", ttl_seconds=60, approver="mir",
        tenant_id=1, detail={},
    )  # fmt: skip


def _state(node, pid):
    time.sleep(0.05)
    return node.control.table.get(pid).state


def test_a_freeze_and_its_undo(node, victim):
    store = Store()
    _freeze(store, victim.pid)
    assert _state(node, victim.pid) == "T"
    undone = HostResponderAdapter().remove_rules(store.rules)
    assert undone["success"], undone
    assert _state(node, victim.pid) == "S"


def test_a_partial_freeze_is_recorded_reported_and_undone(node, monkeypatch):
    monkeypatch.setattr(processes, "_STOP_TIMEOUT", 0.3)
    parent = subprocess.Popen(["bash", "-c", "sleep 60 & echo; wait"])
    try:
        time.sleep(0.3)
        child = processes.tree(node.control.table.all(), parent.pid)[1].pid
        real = node.control._signal
        monkeypatch.setattr(
            node.control, "_signal", lambda p, n: p.pid == child or real(p, n)
        )
        store = Store()
        answer = _freeze(store, parent.pid)
        assert (answer["rollback_state"], answer["not_stopped"]) == ("partial", [child])
        assert store.apply_result["not_stopped"] == [child]
        shown = describe(store.rules)
        assert (shown["process_count"], shown["not_stopped"]) == (1, [child])
        assert state_of({"rollback_state": "active", "rules": store.rules}) == "partial"
        assert _state(node, parent.pid) == "T"

        assert HostResponderAdapter().remove_rules(store.rules)["success"]
        assert _state(node, parent.pid) == "S"
    finally:
        os.kill(child, 9)
        parent.kill()
        parent.wait()


def test_a_freeze_whose_answer_never_came_is_undone_from_the_record(
    node, victim, monkeypatch
):
    real = responder_wire.call

    def lose_every_answer(operation, **arguments):
        if operation == "freeze":
            real(operation, **arguments)
        raise responder_wire.ResponderError("no answer")

    store = Store()
    monkeypatch.setattr(responder_wire, "call", lose_every_answer)
    with pytest.raises(ContainmentError):
        _freeze(store, victim.pid)
    assert _state(node, victim.pid) == "T"
    assert "frozen" not in store.rules[0]

    monkeypatch.setattr(responder_wire, "call", real)  # what the reaper does
    undone = HostResponderAdapter().remove_rules(store.rules)
    assert undone["success"], undone
    assert _state(node, victim.pid) == "S"


@pytest.mark.parametrize(
    "action, set_", [("DENY", "blocked"), ("RATE_LIMIT", "limited")]
)
@pytest.mark.parametrize(
    "address, prefix, family", [("203.0.113.5", "/32", 4), ("2001:db8::1", "/128", 6)]
)
def test_an_address_rule_and_its_undo(node, action, set_, address, prefix, family):
    adapter = HostResponderAdapter()
    rules = [{"action": action, "source_ip": address, "source_cidr": prefix}]
    element = f"element inet sentinel {set_}{family} {{ {address}{prefix} }}"

    applied = adapter.apply_rules(rules)
    assert applied["success"], applied
    assert node.scripts == [f"add {element}"]
    undone = adapter.remove_rules(applied["rules"])
    assert undone["success"], undone
    assert node.scripts[1:] == [f"add {element}\ndelete {element}"]


def test_a_recorded_ipv6_rule_with_an_ipv4_prefix_still_means_one_address(node):
    """Rules used to get /32 whatever the family."""
    adapter = HostResponderAdapter()
    rules = [{"action": "DENY", "source_ip": "2001:db8::1", "source_cidr": "/32"}]
    element = "element inet sentinel blocked6 { 2001:db8::1/128 }"

    adapter.restore(rules)
    assert node.scripts == [f"add {element}"]
    assert adapter.remove_rules(rules)["success"]
    assert node.scripts[1:] == [f"add {element}\ndelete {element}"]
    # A new rule means what it says, and that is too wide.
    assert adapter.apply_rules(rules)["success"] is False


def test_an_undo_the_responder_refuses_is_a_failure(node):
    """Otherwise the record would be closed with the block still in place."""
    rules = [{"action": "DENY", "source_ip": "2001:db8::1%x", "source_cidr": "/128"}]
    assert HostResponderAdapter().remove_rules(rules)["success"] is False


def test_the_adapter_uses_every_operation_there_is(node):
    used = {"status", "freeze", "thaw", "block", "unblock", "limit", "unlimit"}
    looks = {"reach_process", "reach_address"}
    assert set(node.service.operations) == used | looks
    assert HostResponderAdapter().get_status()["available"]


def test_looking_at_what_a_freeze_would_reach(node, victim):
    rule = {"kind": "process", "pid": victim.pid, "seen_at": time.time(), "name": "x"}
    found = HostResponderAdapter().reach([rule])
    assert found["process_count"] == 1
    assert found["programs"] == [{"name": "sleep", "count": 1}]
    assert _state(node, victim.pid) == "S" and node.scripts == []


def test_looking_at_an_address_that_cannot_be_blocked(node):
    rule = {"action": "DENY", "source_ip": "127.0.0.1", "source_cidr": "/32"}
    with pytest.raises(responder_wire.Declined, match="loopback"):
        HostResponderAdapter().reach([rule])
