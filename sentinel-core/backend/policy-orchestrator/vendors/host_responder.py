"""Containment on the protected host itself, through the node responder.

Unlike the firewall adapters this one has no dry-run mode: it either changed
the host or reports failure. An approval that quietly does nothing is worse
than one that is refused.
"""

from __future__ import annotations

import logging
import os
import sys
from typing import Any, Dict, List

from vendors.base import BaseVendorAdapter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from _lib import responder_wire  # noqa: E402

logger = logging.getLogger(__name__)

_LOOK_TIMEOUT = 8.0
_APPLY = {"DENY": "block", "RATE_LIMIT": "limit"}
# What a stored freeze says about how to undo it. The rest is for people.
_THAW = ("processes", "boot_id", "freeze_id")
_REMOVE = {"DENY": "unblock", "RATE_LIMIT": "unlimit"}


def _address(rule: Dict[str, Any]) -> str:
    source = str(rule.get("source_ip") or "")
    return source if "/" in source else source + str(rule.get("source_cidr") or "")


def _recorded(rule: Dict[str, Any]) -> Dict[str, Any]:
    """``rule`` as it was meant when it was stored.

    Single addresses used to be given /32 whatever their family.
    """
    if ":" in str(rule.get("source_ip") or "") and rule.get("source_cidr") == "/32":
        return {**rule, "source_cidr": "/128"}
    return rule


class HostResponderAdapter(BaseVendorAdapter):
    """Two kinds of rule: freeze a process tree, or block an address."""

    @property
    def name(self) -> str:
        return "This host"

    @property
    def vendor_type(self) -> str:
        return "host"

    def translate_rules(self, rules: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        for rule in rules:
            if rule.get("kind") == "process":
                out.append(
                    {
                        "op": "freeze",
                        "args": {
                            "pid": rule["pid"],
                            "seen_at": rule["seen_at"],
                            "freeze_id": rule["freeze_id"],
                        },
                    }
                )
            elif rule.get("action") in _APPLY:
                out.append(
                    {
                        "op": _APPLY[rule["action"]],
                        "args": {"address": _address(rule)},
                    }
                )
            else:
                raise responder_wire.NotDone(
                    f"this host cannot apply {rule.get('action')!r}"
                )
        return out

    def apply_rules(self, rules: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Apply all of ``rules`` or none.

        The result carries ``rules`` with what is needed to undo them, which for
        a frozen process is only known afterwards. A failure is ``uncertain`` if
        the host may have been changed all the same, and ``declined`` if trying
        again would not help.
        """
        applied: List[Dict[str, Any]] = []
        try:
            for rule, step in zip(rules, self.translate_rules(rules)):
                result = responder_wire.call(step["op"], **step["args"])
                if rule.get("kind") == "process":
                    rule = {**rule, "frozen": result}
                applied.append(rule)
        except responder_wire.ResponderError as exc:
            uncertain = not isinstance(exc, responder_wire.NotDone)
            if applied:
                undone = self.remove_rules(applied)
                if not undone["success"]:
                    logger.error("partial containment could not be undone: %s", undone)
                    uncertain = True
            return {
                "success": False,
                "message": str(exc),
                "errors": [str(exc)],
                "uncertain": uncertain,
                "declined": isinstance(exc, responder_wire.Declined),
            }
        # A freeze that missed something is worth having but must not go unsaid.
        missed: Dict[str, Any] = {}
        for rule in applied:
            for key in ("not_stopped", "incomplete"):
                if value := (rule.get("frozen") or {}).get(key):
                    missed[key] = value
        return {
            "success": True,
            "message": "partly applied to this host"
            if missed
            else "applied to this host",
            "rules": applied,
            **missed,
        }

    def reach(self, rules: List[Dict[str, Any]]) -> Dict[str, Any]:
        """What the first of ``rules`` would affect now. Changes nothing. Raises
        ``Declined``, with the reason, if applying it would be refused."""
        rule = rules[0]
        if rule.get("kind") == "process":
            return responder_wire.call(
                "reach_process",
                timeout=_LOOK_TIMEOUT,
                pid=rule["pid"],
                seen_at=rule["seen_at"],
            )
        return responder_wire.call(
            "reach_address", timeout=_LOOK_TIMEOUT, address=_address(rule)
        )

    def remove_rules(self, rules: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Undo ``rules``. Safe to repeat."""
        errors = []
        for rule in rules:
            try:
                if rule.get("kind") == "process":
                    if rule.get("frozen"):
                        frozen = rule["frozen"]
                        responder_wire.call(
                            "thaw", **{k: frozen[k] for k in _THAW if k in frozen}
                        )
                    elif rule.get("freeze_id"):
                        # The answer was lost, but the responder knows.
                        responder_wire.call("thaw", freeze_id=rule["freeze_id"])
                elif rule.get("action") in _REMOVE:
                    responder_wire.call(
                        _REMOVE[rule["action"]], address=_address(_recorded(rule))
                    )
            except responder_wire.ResponderError as exc:
                errors.append(str(exc))
        return {
            "success": not errors,
            "message": "; ".join(errors) or "removed from this host",
            "errors": errors,
        }

    def restore(self, rules: List[Dict[str, Any]]) -> None:
        """Put address blocks back if a reboot or another action removed them.

        Frozen processes are not restored: they do not outlive a reboot.
        """
        for step in self.translate_rules(
            [_recorded(r) for r in rules if r.get("kind") != "process"]
        ):
            responder_wire.call(step["op"], **step["args"])

    def get_status(self) -> Dict[str, Any]:
        try:
            return {
                "vendor": self.vendor_type,
                "available": True,
                "enforce_mode": True,
                **responder_wire.call("status", timeout=3),
            }
        except responder_wire.ResponderError as exc:
            return {
                "vendor": self.vendor_type,
                "available": False,
                "enforce_mode": True,
                "error": str(exc),
            }
