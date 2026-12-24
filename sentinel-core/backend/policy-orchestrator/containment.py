"""Carry out an approved, reversible containment and account for it.

Every path that changes a host goes through ``Containment.apply``, so the order
is the same each time: record who authorised it, act, store what is needed to
undo it. If the undo record cannot be stored the action is taken back at once.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Optional

import psycopg2.extras

from audit_logger import AuditCategory

logger = logging.getLogger(__name__)

MIN_TTL = 60
MAX_TTL = 86_400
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
    ) -> dict[str, Any]:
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

        result = vendor.apply_rules(rules)
        if not result.get("success"):
            logger.error("containment failed: %s", _line(result))
            raise ContainmentError(
                str(result.get("message") or "the enforcement adapter failed"), 502
            )
        if result.get("enforce_mode") is False:
            raise ContainmentError(
                f"{vendor_name} is in dry-run mode, so nothing was changed", 409
            )
        rules = result.get("rules", rules)

        expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
        try:
            record = self.store.create_active_record(
                policy_id=reference,
                vendor_name=vendor_name,
                rules=rules,
                apply_result={k: v for k, v in result.items() if k != "rules"},
                expires_at=expires_at,
                tenant_id=tenant_id,
            )
        except Exception as exc:
            logger.exception("no undo record for %s; taking it back", _line(reference))
            try:
                vendor.remove_rules(rules)
            except Exception:
                logger.exception("taking back %s FAILED; act by hand", _line(reference))
            raise ContainmentError("Failed to record enforcement", 500) from exc

        self.audit(
            AuditCategory.POLICY,
            "enforcement_applied",
            tenant_id=tenant_id,
            detail={
                **detail,
                "approver": approver,
                "action_id": record["action_id"],
                "vendor": vendor_name,
                "expires_at": expires_at.isoformat(),
                "rollback_state": "active",
            },
        )
        return {
            "action_id": record["action_id"],
            "expires_at": expires_at.isoformat(),
            "rollback_state": "active",
            "approver": approver,
        }

    def release(
        self, action_id: str, *, approver: str, tenant_id: Optional[int]
    ) -> dict[str, Any]:
        """Undo an action now instead of waiting for it to expire."""

        def audit(event: str, **more: Any) -> None:
            self.audit(
                AuditCategory.POLICY,
                event,
                tenant_id=tenant_id,
                detail={"action_id": action_id, "approver": approver, **more},
            )

        # Lifting a control is recorded before it happens, like applying one.
        audit("enforcement_release_authorized")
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
            audit("enforcement_revert_failed", reason=reason)
            raise ContainmentError(
                f"could not be released yet and will be retried: {reason}", 502
            )
        self.store.mark_reverted(
            action_id, reason=f"released by {approver}", tenant_id=tenant_id
        )
        audit("enforcement_reverted", reason="released")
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


def describe(rules: list[dict[str, Any]]) -> dict[str, Any]:
    """A short account of an action for display."""
    rule = (rules or [{}])[0]
    if rule.get("kind") == "process":
        frozen = (rule.get("frozen") or {}).get("processes") or []
        return {
            "kind": "process",
            "target": rule.get("name"),
            "pid": rule.get("pid"),
            "process_count": len(frozen),
            "chain_id": rule.get("chain_id"),
            "alert_id": rule.get("alert_id"),
        }
    return {
        "kind": "rate_limit" if rule.get("action") == "RATE_LIMIT" else "address",
        "target": rule.get("source_ip"),
    }
