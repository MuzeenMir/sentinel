"""Carry out an approved, reversible containment and account for it.

Every path that changes a host goes through ``Containment.apply``, so the order
is the same each time: record who authorised it, store what is needed to undo
it, act, mark the record active. The reaper undoes whatever is left unfinished,
so a crash at any point cannot leave a change that nothing will ever lift.
"""

from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

import psycopg2.extras

from audit_logger import AuditCategory

logger = logging.getLogger(__name__)

MIN_TTL = 60
MAX_TTL = 86_400
# What a freeze says about the processes it did not reach.
_MISSED = ("not_stopped", "incomplete")
_ALERT_REF = re.compile(r"alert-(\d{1,18})")


class ContainmentError(Exception):
    """Nothing was changed. ``status`` is the HTTP status that explains why."""

    def __init__(self, message: str, status: int):
        super().__init__(message)
        self.message = message  # written for the person asking
        self.status = status


def _line(value: Any) -> str:
    """One log line, whatever the value contains."""
    return str(value).replace("\r", " ").replace("\n", " ")[:500]


def clamp_ttl(value: Any, default: int) -> int:
    try:
        seconds = int(value if value is not None else default)
    except (TypeError, ValueError):
        raise ContainmentError("ttl_seconds must be a number", 400) from None
    return max(MIN_TTL, min(seconds, MAX_TTL))


class Containment:
    def __init__(self, store: Any, vendor_factory: Any, audit: Callable[..., Any]):
        self.store = store
        self.vendor_factory = vendor_factory
        self.audit = audit

    def apply(
        self,
        *,
        rules: list[dict[str, Any]],
        vendor_name: str,
        reference: str,
        ttl_seconds: int,
        approver: str,
        tenant_id: Optional[int],
        detail: dict[str, Any],
        spend_approval: Optional[Callable[[], Any]] = None,
    ) -> dict[str, Any]:
        """``spend_approval`` uses up a single-use approval, or raises. It runs
        last before acting, so an attempt that fails earlier can be repeated."""
        ttl_seconds = clamp_ttl(ttl_seconds, MIN_TTL)
        vendor = self.vendor_factory.get_vendor(vendor_name)
        if vendor is None:
            raise ContainmentError(f"unknown enforcement target: {vendor_name}", 500)

        # Audit first. If this fails, nothing has happened yet.
        self.audit(
            AuditCategory.POLICY,
            "enforcement_authorized",
            tenant_id=tenant_id,
            detail={**detail, "approver": approver},
        )
        if spend_approval is not None:
            spend_approval()

        # Which processes a freeze reaches is only known afterwards. Naming it
        # beforehand lets it be undone even if the answer never arrives.
        rules = [
            {**rule, "freeze_id": uuid.uuid4().hex}
            if rule.get("kind") == "process"
            else rule
            for rule in rules
        ]
        try:
            action_id = self.store.create_pending_record(
                policy_id=reference,
                vendor_name=vendor_name,
                rules=rules,
                tenant_id=tenant_id,
            )
        except Exception as exc:
            logger.exception("no undo record for %s; not acting", _line(reference))
            raise ContainmentError("Failed to record enforcement", 500) from exc

        try:
            result = vendor.apply_rules(rules)
        except Exception:
            self._take_back(vendor, action_id, rules, tenant_id)
            raise
        if not result.get("success"):
            logger.error("containment failed: %s", _line(result))
            if result.get("uncertain") is False:
                self._discard(action_id, tenant_id)
            else:
                self._take_back(vendor, action_id, rules, tenant_id)
            raise ContainmentError(
                str(result.get("message") or "the enforcement adapter failed"),
                422 if result.get("declined") else 502,
            )
        if result.get("enforce_mode") is False:
            self._discard(action_id, tenant_id)
            raise ContainmentError(
                f"{vendor_name} is in dry-run mode, so nothing was changed", 409
            )
        rules = result.get("rules", rules)

        expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        try:
            activated = self.store.activate(
                action_id,
                rules=rules,
                apply_result={k: v for k, v in result.items() if k != "rules"},
                expires_at=expires_at,
                tenant_id=tenant_id,
            )
        except Exception:
            logger.exception("could not record that %s was applied", _line(reference))
            activated = False
        if not activated:
            self._take_back(vendor, action_id, rules, tenant_id)
            raise ContainmentError("Failed to record enforcement", 500)

        # Only present when a freeze did not reach everything.
        missed = {k: result[k] for k in _MISSED if result.get(k)}
        # The record stays "active": it expires and is undone like any other.
        state = "partial" if missed else "active"
        self._audit_outcome(
            "enforcement_applied",
            tenant_id=tenant_id,
            detail={
                **detail,
                "approver": approver,
                "action_id": action_id,
                "vendor": vendor_name,
                "expires_at": expires_at.isoformat(),
                "rollback_state": state,
                **missed,
            },
        )
        return {
            "action_id": action_id,
            "expires_at": expires_at.isoformat(),
            "rollback_state": state,
            "approver": approver,
            **missed,
        }

    def _audit_outcome(self, event: str, **fields: Any) -> None:
        """Record what has already happened.

        Who authorised it is in the log by now. Failing here would tell the
        caller that nothing was done, which is worse than a missing entry.
        """
        try:
            self.audit(AuditCategory.POLICY, event, **fields)
        except Exception:
            logger.exception("could not audit %s: %s", event, _line(fields))

    def _discard(self, action_id: str, tenant_id: Optional[int]) -> None:
        """Remove the record of an action that is not in force."""
        try:
            self.store.discard(action_id, tenant_id=tenant_id)
        except Exception:
            # The reaper will undo it, which is harmless, and close it.
            logger.exception("could not discard %s", action_id)

    def _take_back(
        self,
        vendor: Any,
        action_id: str,
        rules: list[dict[str, Any]],
        tenant_id: Optional[int],
    ) -> None:
        try:
            undone = vendor.remove_rules(rules)
        except Exception as exc:
            undone = {"success": False, "message": str(exc)}
        if undone.get("success"):
            self._discard(action_id, tenant_id)
            return
        reason = str(undone.get("message"))
        logger.error("could not take back %s yet: %s", action_id, _line(reason))
        try:
            self.store.mark_revert_failed(action_id, reason=reason, tenant_id=tenant_id)
        except Exception:
            # It is still pending, which the reaper picks up as well.
            logger.exception("could not schedule the undo of %s", action_id)

    def release(
        self, action_id: str, *, approver: str, tenant_id: Optional[int]
    ) -> dict[str, Any]:
        """Undo an action now instead of waiting for it to expire."""

        detail = {"action_id": action_id, "approver": approver}
        # Lifting a control is recorded before it happens, like applying one.
        self.audit(
            AuditCategory.POLICY,
            "enforcement_release_authorized",
            tenant_id=tenant_id,
            detail=detail,
        )
        action = self.store.claim_for_release(action_id, tenant_id=tenant_id)
        if action is None:
            raise ContainmentError("no active action with that id", 404)
        vendor = self.vendor_factory.get_vendor(action["vendor_name"])
        result = (
            vendor.remove_rules(action["rules"] or [])
            if vendor
            else {"success": False, "message": "unknown enforcement target"}
        )
        if not result.get("success"):
            reason = str(result.get("message"))
            # The claim made it due, so the reaper keeps trying.
            self.store.mark_revert_failed(action_id, reason=reason, tenant_id=tenant_id)
            self._audit_outcome(
                "enforcement_revert_failed",
                tenant_id=tenant_id,
                detail={**detail, "reason": reason},
            )
            raise ContainmentError(
                f"could not be released yet and will be retried: {reason}", 502
            )
        self.store.mark_reverted(
            action_id, reason=f"released by {approver}", tenant_id=tenant_id
        )
        self._audit_outcome(
            "enforcement_reverted",
            tenant_id=tenant_id,
            detail={**detail, "reason": "released"},
        )
        return {"action_id": action_id, "rollback_state": "reverted"}


# --- what to freeze -------------------------------------------------------------


def _process_rule(**fields: Any) -> dict[str, Any]:
    return {"kind": "process", "action": "FREEZE", **fields}


def _epoch(value: str) -> float:
    return datetime.fromisoformat(value).timestamp()


class EvidenceStore:
    """Looks up the process an approval refers to.

    A caller names a piece of evidence, never a pid. So the most an approver can
    do through this path is stop a process Sentinel itself observed.
    """

    def __init__(self, connect: Callable[[], Any]):
        self._connect = connect

    def _one(self, sql: str, params: tuple) -> Optional[dict[str, Any]]:
        conn = self._connect()
        try:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(sql, params)
                return cur.fetchone()
        finally:
            conn.close()

    def chain_process(self, chain_id: str, node_id: str) -> dict[str, Any]:
        row = self._one(
            "SELECT hostname, graph FROM node_chains WHERE chain_id::text = %s",
            (chain_id,),
        )
        nodes = row["graph"]["nodes"] if row else []
        node = next((n for n in nodes if n["id"] == node_id), None)
        if row is None or node is None:
            raise ContainmentError("no such process in that chain", 404)
        if node["ghost"]:
            raise ContainmentError(
                "this process was never observed directly, so it cannot be "
                "identified safely",
                422,
            )
        return _process_rule(
            pid=node["pid"],
            seen_at=_epoch(node["start"]),
            name=node["name"],
            host=row["hostname"],
            chain_id=chain_id,
            entity=f"chain-{chain_id}",
        )

    def alert_process(self, reference: str) -> dict[str, Any]:
        match = _ALERT_REF.fullmatch(reference or "")
        row = match and self._one(
            "SELECT id, pid, comm, hostname, detail->>'timestamp' AS seen "
            "FROM node_alerts WHERE id = %s",
            (int(match.group(1)),),
        )
        if not row or not row["pid"] or not row["seen"]:
            raise ContainmentError("no such alert, or it names no process", 422)
        return _process_rule(
            pid=row["pid"],
            seen_at=_epoch(row["seen"]),
            name=row["comm"],
            host=row["hostname"],
            alert_id=row["id"],
            entity=reference,
        )


def state_of(row: dict[str, Any]) -> str:
    """The state of a stored action as people should see it.

    Whether a freeze reached everything is read from its result. It is not a
    state in the database, where every query that undoes things must know them.
    """
    state = row["rollback_state"]
    if state in ("active", "confirmed") and any(
        (rule.get("frozen") or {}).get(key)
        for rule in row["rules"] or []
        for key in _MISSED
    ):
        return "partial"
    return state


def describe(rules: list[dict[str, Any]]) -> dict[str, Any]:
    """A short account of an action for display."""
    rule = (rules or [{}])[0]
    if rule.get("kind") == "process":
        frozen = rule.get("frozen") or {}
        missed = frozen.get("not_stopped") or []
        reached = [p for p in frozen.get("processes") or [] if p[0] not in missed]
        return {
            "kind": "process",
            "target": rule.get("name"),
            "pid": rule.get("pid"),
            "process_count": len(reached),
            "not_stopped": missed,
            "incomplete": frozen.get("incomplete") or "",
            "chain_id": rule.get("chain_id"),
            "alert_id": rule.get("alert_id"),
        }
    prefix = str(rule.get("source_cidr") or "")
    single = prefix in ("/32", "/128") or not prefix.startswith("/")
    return {
        "kind": "rate_limit" if rule.get("action") == "RATE_LIMIT" else "address",
        "target": rule.get("source_ip") if single else rule["source_ip"] + prefix,
    }
