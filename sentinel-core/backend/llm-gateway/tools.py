"""Grounded tool registry for the analyst copilot.

The copilot may only call these tools. Three are **read-only** and fetch facts
from the database or the policy service; each returns the record ids that ground
the facts (used by the grounding enforcer). ``propose_reversible_action`` returns a *draft* action for a human to review and makes **no** network call —
the copilot can never execute enforcement (advisory-only invariant).

All upstream URLs and paths are configurable so this service does not hard-depend
on any sibling's routing. Tests inject a fake session; nothing here touches the
network at import time.
"""

from __future__ import annotations

import os
import re
import time
import uuid
from typing import Any, Callable, Optional

from proposals import ProposalSigner

SERVICE_TOKEN_HEADER = "X-Internal-Service-Token"
HTTP_TIMEOUT = 5.0

# entity_id is attacker/LLM-controlled and is interpolated into upstream URL
# path segments / query params. Restrict to a strict allowlist so it can never
# inject path traversal (``../``), a new path segment (``/``), a scheme/host
# (``:``, ``@``), or query/whitespace — anti-SSRF / path-injection.
_ENTITY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")

# node_alerts is the migration-owned sink the host detector writes to. The
# analyst reads it directly (single-host, offline — no inter-service HTTP hop).
_NODE_ALERT_COLS = (
    "id",
    "alert_id",
    "event_type",
    "severity",
    "score",
    "pid",
    "uid",
    "comm",
    "exe",
    "hostname",
    "source_event_id",
    "summary",
    "status",
    "created_at",
)
_SEVERITY_ALLOW = {"critical", "high", "medium", "low", "info"}
_NODE_ALERTS_MAX = 100

_AUDIT_COLS = ("id", "timestamp", "category", "action", "resource_type", "resource_id")
_AUDIT_EVENTS_MAX = 50
_WINDOW_RE = re.compile(r"([0-9]{1,3})([hd])")


class UnknownToolError(ValueError):
    """Raised when an unregistered tool is invoked."""


class InvalidEntityIdError(ValueError):
    """Raised when an entity_id fails the allowlist (anti-SSRF guard)."""


def validate_entity_id(entity_id: Any) -> str:
    if not isinstance(entity_id, str) or not _ENTITY_ID_RE.fullmatch(entity_id):
        raise InvalidEntityIdError(f"invalid entity_id: {entity_id!r}")
    return entity_id


def config_from_env() -> dict:
    return {
        "policy_url": os.environ.get(
            "POLICY_SERVICE_URL", "http://policy-orchestrator:5004"
        ),
    }


def _definitions() -> list[dict]:
    return [
        {
            "name": "get_audit_events",
            "description": (
                "Fetch recent audit-trail events for an entity within a time "
                "window of hours or days ('24h', '7d'). The entity is what was "
                "acted on or who acted. Returns event record ids for citation."
            ),
            "input_schema": {
                "type": "object",
                "properties": {
                    "entity_id": {"type": "string"},
                    "window": {"type": "string", "default": "24h"},
                },
                "required": ["entity_id"],
            },
        },
        {
            "name": "get_enforcement_state",
            "description": (
                "Fetch the current enforcement state for an entity (blocked, "
                "quarantined, none) including any active reversible action TTL."
            ),
            "input_schema": {
                "type": "object",
                "properties": {"entity_id": {"type": "string"}},
                "required": ["entity_id"],
            },
        },
        {
            "name": "get_node_alerts",
            "description": (
                "Fetch recent host-detector alerts from the local node_alerts "
                "table (severity, command, exe, score, summary) to triage. "
                "Optionally filter by severity. Returns grounded record ids."
            ),
            "input_schema": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "default": 10},
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                    },
                },
                "required": [],
            },
        },
        {
            "name": "propose_reversible_action",
            "description": (
                "Draft a reversible enforcement action for a HUMAN to review and "
                "confirm. Does NOT execute anything. Always carries a TTL."
            ),
            "input_schema": {
                "type": "object",
                "properties": {
                    "entity_id": {
                        "type": "string",
                        "description": (
                            "What to act on. For block, quarantine and "
                            "rate_limit: an IP address. For freeze: "
                            "alert-<id> of the node alert whose process "
                            "should be paused."
                        ),
                    },
                    "action_type": {
                        "type": "string",
                        "enum": ["block", "quarantine", "rate_limit", "freeze"],
                    },
                    "ttl_seconds": {"type": "integer", "default": 900},
                    "rationale": {"type": "string"},
                },
                "required": ["entity_id", "action_type", "rationale"],
            },
        },
    ]


class ToolRegistry:
    def __init__(
        self,
        config: Optional[dict] = None,
        session: Any = None,
        service_token: Optional[str] = None,
        db_connect: Optional[Callable[[], Any]] = None,
        tenant_id: Optional[int] = None,
        may_read_audit: bool = False,
    ):
        self.config = config or config_from_env()
        self.tenant_id = tenant_id
        # As on the audit page, only an admin may see who did what.
        self.may_read_audit = may_read_audit
        # Injectable connection factory for the database read tools. Defaults to
        # the shared _lib.db.connect (lazy import keeps psycopg2 off the import
        # path for tests/HTTP-only callers).
        self._db_connect = db_connect
        if session is None:
            import requests  # lazy: not needed when a session is injected

            session = requests.Session()
        self.session = session
        self.service_token = (
            service_token
            if service_token is not None
            else os.environ.get("INTERNAL_SERVICE_TOKEN", "")
        )

    def definitions(self) -> list[dict]:
        return [
            tool
            for tool in _definitions()
            if self.may_read_audit or tool["name"] != "get_audit_events"
        ]

    def _headers(self) -> dict:
        return {SERVICE_TOKEN_HEADER: self.service_token}

    def _get(self, url: str, params: Optional[dict] = None) -> dict:
        resp = self.session.get(
            url, headers=self._headers(), params=params or {}, timeout=HTTP_TIMEOUT
        )
        resp.raise_for_status()
        return resp.json()

    def _db(self):
        if self._db_connect is not None:
            return self._db_connect()
        from _lib.db import connect  # lazy: only when a DB-backed tool runs

        return connect()

    def execute(self, name: str, tool_input: dict) -> dict:
        handler = {
            "get_audit_events": self._audit_events,
            "get_enforcement_state": self._enforcement_state,
            "get_node_alerts": self._node_alerts,
            "propose_reversible_action": self._propose,
        }.get(name)
        if handler is None:
            raise UnknownToolError(name)
        if name == "propose_reversible_action":
            return handler(tool_input)
        try:
            return handler(tool_input)
        except Exception as exc:  # noqa: BLE001 - fail-soft to the model
            return {"tool": name, "ok": False, "error": str(exc), "record_ids": []}

    # --- read tools -------------------------------------------------------

    def _audit_events(self, args: dict) -> dict:
        entity = validate_entity_id(args["entity_id"])
        window = _WINDOW_RE.fullmatch(str(args.get("window") or "24h"))
        if window is None:
            raise ValueError("window must be a number of hours or days, like 24h or 7d")
        if not self.may_read_audit:
            raise PermissionError("only an admin may read the audit log")
        if self.tenant_id is None:
            raise ValueError("no tenant for this request")
        hours = int(window[1]) * (24 if window[2] == "d" else 1)
        conn = self._db()
        try:
            with conn.cursor() as cur:
                # Local to this transaction; row security reads it.
                cur.execute(
                    "SELECT set_config('app.tenant_id', %s, true)",
                    (str(self.tenant_id),),
                )
                # Not details or ip_address: the model may be a hosted one.
                cur.execute(
                    f"SELECT {', '.join(_AUDIT_COLS)} FROM audit_log "
                    "WHERE tenant_id = %s AND (resource_id = %s OR details->>'actor' = %s) "
                    "AND timestamp > now() - make_interval(hours => %s) "
                    "ORDER BY id DESC LIMIT %s",
                    (self.tenant_id, entity, entity, hours, _AUDIT_EVENTS_MAX),
                )
                rows = cur.fetchall()
        finally:
            conn.close()
        events = [dict(zip(_AUDIT_COLS, row)) for row in rows]
        for event in events:
            if hasattr(event["timestamp"], "isoformat"):
                event["timestamp"] = event["timestamp"].isoformat()
        return {
            "tool": "get_audit_events",
            "ok": True,
            "result": {"events": events},
            "record_ids": [f"audit:{e['id']}" for e in events],
        }

    def _enforcement_state(self, args: dict) -> dict:
        entity = validate_entity_id(args["entity_id"])
        data = self._get(f"{self.config['policy_url']}/enforcement/{entity}")
        return {
            "tool": "get_enforcement_state",
            "ok": True,
            "result": data,
            "record_ids": [f"enforce:{entity}"],
        }

    def _node_alerts(self, args: dict) -> dict:
        limit = max(1, min(int(args.get("limit", 10) or 10), _NODE_ALERTS_MAX))
        severity = args.get("severity")
        where = ""
        params: list[Any] = []
        if severity is not None:
            if severity not in _SEVERITY_ALLOW:
                raise InvalidEntityIdError(f"invalid severity: {severity!r}")
            where = "WHERE a.severity = %s"
            params.append(severity)
        params.append(limit)
        # The status an operator gave it. The one on node_alerts never changes.
        columns = ", ".join(
            "COALESCE(s.status, 'new')" if c == "status" else f"a.{c}"
            for c in _NODE_ALERT_COLS
        )
        sql = (
            f"SELECT {columns} FROM node_alerts a "
            "LEFT JOIN node_alert_status s ON s.alert_id = a.id "
            f"{where} ORDER BY a.id DESC LIMIT %s"
        )
        conn = self._db()
        try:
            with conn.cursor() as cur:
                cur.execute(sql, tuple(params))
                rows = cur.fetchall()
        finally:
            conn.close()
        alerts = [self._row_to_alert(r) for r in rows]
        return {
            "tool": "get_node_alerts",
            "ok": True,
            "result": {"alerts": alerts},
            "record_ids": [f"node_alert:{a['id']}" for a in alerts],
        }

    @staticmethod
    def _row_to_alert(row: Any) -> dict:
        out: dict[str, Any] = dict(zip(_NODE_ALERT_COLS, row))
        # Coerce non-JSON-native PG types (Decimal/UUID/datetime) to plain values
        # so the model reads them and the grounding enforcer can cite them.
        if out.get("score") is not None:
            out["score"] = float(out["score"])
        for key in ("alert_id", "created_at"):
            val = out.get(key)
            if val is not None and not isinstance(val, (str, int, float, bool)):
                out[key] = val.isoformat() if hasattr(val, "isoformat") else str(val)
        return out

    # --- propose tool (no network, never executed) ------------------------

    def _propose(self, args: dict) -> dict:
        entity = validate_entity_id(args["entity_id"])
        proposal_id = f"proposal:{uuid.uuid4().hex[:12]}"
        ttl = int(args.get("ttl_seconds", 900))
        draft = {
            "proposal_id": proposal_id,
            "executed": False,
            "reversible": True,
            "ttl_seconds": ttl,
            "entity_id": entity,
            "action_type": args["action_type"],
            "rationale": args["rationale"],
            "confirm_via": (
                f"{self.config['policy_url']}/enforcement (human confirmation required)"
            ),
        }
        if args.get("approval_seconds"):
            draft["approve_by"] = int(time.time()) + int(args["approval_seconds"])
        # Make the draft tamper-evident + single-use so it cannot be replayed or
        # escalated between proposal and human confirmation.
        signed = ProposalSigner().issue(draft)
        return {
            "tool": "propose_reversible_action",
            "ok": True,
            "result": signed,
            "record_ids": [proposal_id],
        }
