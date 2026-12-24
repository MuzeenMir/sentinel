"""The verified human-approval bridge.

Only an authentic, unexpired, single-use, HUMAN-approved proposal may cross into
enforcement. Everything else fails closed. This is where the project's #1 hard
constraint — *no LLM output reaches enforcement; a human approves* — is
cryptographically enforced at the policy boundary.
"""

import pytest

from _lib.proposal_sig import ProposalError, ProposalSigner
from proposal_approval import ApprovalError, verify_approved_proposal

KEY = b"enforce-secret"


class _FakeNonce:
    """In-memory single-use nonce store (stand-in for the Redis NonceGuard)."""

    def __init__(self):
        self.seen: set[str] = set()

    def consume(self, nonce, keep_for=0) -> bool:
        if nonce in self.seen:
            return False
        self.seen.add(nonce)
        return True


def _signed(now: float = 1000, **over):
    draft = {
        "proposal_id": "proposal:1",
        "entity_id": "h1",
        "action_type": "block",
        "ttl_seconds": 900,
    }
    draft.update(over)
    return ProposalSigner(KEY).issue(draft, now=now)


def test_valid_signed_and_approved_proposal_passes():
    out = verify_approved_proposal(
        _signed(), approver="mir", key=KEY, nonce_guard=_FakeNonce(), now=1000
    )
    assert out["approved"] is True
    assert out["approver"] == "mir"
    assert out["proposal_id"] == "proposal:1"


def test_missing_human_approver_is_rejected():
    # The copilot/LLM cannot self-approve enforcement.
    with pytest.raises(ApprovalError):
        verify_approved_proposal(
            _signed(), approver="", key=KEY, nonce_guard=_FakeNonce(), now=1000
        )


def test_forged_proposal_is_rejected_and_nonce_not_consumed():
    p = _signed()
    p["action_type"] = "quarantine"  # escalate after signing
    guard = _FakeNonce()
    with pytest.raises(ProposalError):
        verify_approved_proposal(
            p, approver="mir", key=KEY, nonce_guard=guard, now=1000
        )
    # signature is checked BEFORE the nonce is consumed, so a forged proposal
    # cannot burn a victim's nonce.
    assert p["nonce"] not in guard.seen


def test_replay_is_rejected():
    p = _signed()
    guard = _FakeNonce()
    verify_approved_proposal(p, approver="mir", key=KEY, nonce_guard=guard, now=1000)
    with pytest.raises(ApprovalError):
        verify_approved_proposal(
            p, approver="mir", key=KEY, nonce_guard=guard, now=1000
        )


def test_expired_proposal_is_rejected():
    with pytest.raises(ProposalError):
        verify_approved_proposal(
            _signed(now=1000),
            approver="mir",
            key=KEY,
            nonce_guard=_FakeNonce(),
            now=1901,
        )


def test_nonce_guard_is_required():
    # The single-use replay gate is mandatory: a caller cannot skip it by
    # omitting or nulling the nonce_guard. The module docstring promises this is
    # fail-closed, so None must raise rather than silently return success.
    with pytest.raises(ApprovalError):
        verify_approved_proposal(
            _signed(), approver="mir", key=KEY, nonce_guard=None, now=1000
        )


# --- how long a person has -------------------------------------------------------


def _issued(**over):
    draft = {"proposal_id": "p", "entity_id": "alert-1", "action_type": "freeze",
             "ttl_seconds": 900, "rationale": "x", **over}  # fmt: skip
    return ProposalSigner(b"k" * 32).issue(draft, now=1000)


def _approve(proposal, now, guard=None):
    return verify_approved_proposal(
        proposal,
        approver="mir",
        nonce_guard=guard or _FakeNonce(),
        key=b"k" * 32,
        now=now,
    )


def test_the_deadline_is_separate_from_how_long_the_action_lasts():
    proposal = _issued(approve_by=1000 + 86_400)
    assert _approve(proposal, now=1000 + 80_000)["approved"]
    with pytest.raises(ProposalError, match="expired"):
        _approve(proposal, now=1000 + 86_401)
    with pytest.raises(ProposalError, match="expired"):
        _approve(_issued(), now=1000 + 901)


def test_the_deadline_is_signed_and_bounded():
    with pytest.raises(ProposalError, match="mismatch"):
        _approve({**_issued(approve_by=2000), "approve_by": 10**9}, now=1500)
    with pytest.raises(ProposalError, match="mismatch"):
        _approve({**_issued(), "approve_by": 10**9}, now=1500)
    with pytest.raises(ProposalError, match="expired"):
        _approve(_issued(approve_by=10**12), now=1000 + 8 * 86_400)


def test_a_used_proposal_is_remembered_until_it_would_expire():
    """Forgetting it sooner would let it be used again."""
    kept = []

    class Guard:
        def consume(self, nonce, keep_for=0):
            kept.append(keep_for)
            return True

    _approve(_issued(approve_by=1000 + 86_400), now=1000, guard=Guard())
    assert kept[0] >= 86_400
