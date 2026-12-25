"""Read model for the approval queue.

Lists the reversible proposals the auto-triage worker drafted and stored in
``node_alert_triage`` (JSONB), joined with their originating ``node_alerts``
context, so the admin console can surface them for one-click human
confirmation. Read-only: nothing here mutates a proposal or executes anything.

Tenancy: ``node_alerts`` and ``node_alert_triage`` are single-host node-path
tables with **no ``tenant_id`` column** — the offline node is a single tenant
(``DEFAULT_TENANT_ID=1``). There is therefore no tenant dimension to scope this
read on, and no cross-tenant boundary to cross; this mirrors the already-shipped
``get_node_alerts`` grounding tool in ``tools.py``, which reads the same tables
the same way. The authenticated api-gateway proxy remains the access boundary.
"""

from __future__ import annotations

import json
import os
from typing import Any

PENDING_COLS = (
    "alert_id",
    "severity",
    "comm",
    "exe",
    "hostname",
    "summary",
    "triage_text",
    "citations",
    "proposal",
    "created_at",
    "command",
    "kind",
    "times",
    "explained_for",
)

_PENDING_MAX = 200

# Expiry: a proposal is only confirmable until approve_by, or without one until
# issued_at + ttl_seconds (the deadline that _lib.proposal_sig.verify and the enforcement boundary
# enforce). Listing expired proposals would only offer confirmations doomed to
# fail — and since nothing transitions a triage row on confirm, this window
# closing is precisely what drains the queue. Rows whose proposal lacks the
# signed timestamp fields are unverifiable and likewise excluded (NULL
# arithmetic makes the predicate non-true).
_SELECT_SQL = (
    "WITH waiting AS ("
    "SELECT t.alert_id, a.severity, a.comm, a.exe, a.hostname, a.summary, "
    "t.proposal, t.created_at, a.command, a.kind, "
    "row_number() OVER (PARTITION BY a.kind ORDER BY a.id DESC) > 1 AS repeat, "
    "count(*) OVER (PARTITION BY a.kind) AS times "
    "FROM node_alert_triage t "
    "JOIN node_alerts a ON a.id = t.alert_id "
    "WHERE t.proposal IS NOT NULL "
    # Carried out already. The action is under Containment, and approving the
    # proposal again would only be refused.
    "AND NOT EXISTS (SELECT 1 FROM enforcement_actions e "
    "WHERE e.policy_id = t.proposal->>'proposal_id') "
    "AND COALESCE((t.proposal->>'approve_by')::numeric, "
    "(t.proposal->>'issued_at')::numeric + (t.proposal->>'ttl_seconds')::numeric)"
    " > EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)), "
    # The newest of every kind before any repeats, however severe, so that hundreds
    # of the same cannot push another out of the list.
    "listed AS (SELECT * FROM waiting "
    "ORDER BY repeat, (severity <> 'critical'), alert_id DESC LIMIT %s) "
    # An explanation says what the kind of alert means, so one does for all.
    "SELECT l.alert_id, l.severity, l.comm, l.exe, l.hostname, l.summary, "
    "e.triage_text, e.citations, l.proposal, l.created_at, l.command, l.kind, "
    "l.times, e.alert_id "
    "FROM listed l "
    "LEFT JOIN LATERAL (SELECT x.triage_text, x.citations, x.alert_id "
    "FROM node_alert_triage x WHERE x.grounded AND x.alert_id = COALESCE("
    "(SELECT o.alert_id FROM node_alert_triage o "
    "WHERE o.alert_id = l.alert_id AND o.grounded), "
    "(SELECT o.alert_id FROM node_alert_triage o "
    "WHERE o.kind = l.kind AND o.grounded ORDER BY o.alert_id DESC LIMIT 1)"
    ")) e ON true "
    "ORDER BY l.repeat, (l.severity <> 'critical'), l.alert_id DESC"
)


def _coerce(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _load_json(value: Any) -> Any:
    """psycopg2 returns JSONB as a parsed object; tests inject JSON strings."""
    if isinstance(value, str):
        return json.loads(value)
    return value


def list_pending_proposals(conn, limit: int = 50) -> list[dict]:
    limit = max(1, min(int(limit), _PENDING_MAX))
    with conn.cursor() as cur:
        # enforcement_actions has row-level security. Unset, it hides every row,
        # and approved proposals would look as if they were still waiting.
        cur.execute(
            "SELECT set_config('app.tenant_id', %s, true)",
            (os.environ.get("DEFAULT_TENANT_ID", "1"),),
        )
        cur.execute(_SELECT_SQL, (limit,))
        rows = cur.fetchall()
    out: list[dict] = []
    for row in rows:
        item = dict(zip(PENDING_COLS, row))
        item["citations"] = _load_json(item["citations"]) or []
        item["proposal"] = _load_json(item["proposal"])
        item["created_at"] = _coerce(item["created_at"])
        out.append(item)
    return out
