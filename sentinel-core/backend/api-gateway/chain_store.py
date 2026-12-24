"""Read model for attack chains.

Reads ``node_chains`` directly as ``sentinel_app``, which has SELECT only. Like
``node_alerts``, these are single-host tables with no tenant column: the offline
node is one tenant, and the authenticated gateway is the access boundary.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any, Optional

from _lib.db import connect

logger = logging.getLogger(__name__)

_MAX_LIMIT = 200
_SUMMARY_COLS = (
    "chain_id",
    "hostname",
    "status",
    "merged_into",
    "origin",
    "severity",
    "score",
    "title",
    "tactics",
    "techniques",
    "step_count",
    "first_seen",
    "last_seen",
    "detected_at",
    "first_alert_at",
)
_ALERT_COLS = ("id", "source_event_id", "severity", "summary", "triage_text")

_LIST_SQL = (
    f"SELECT {', '.join(_SUMMARY_COLS)} FROM node_chains "
    "WHERE status = 'open' ORDER BY last_seen DESC, id DESC LIMIT %s"
)
_DETAIL_SQL = (
    f"SELECT {', '.join(_SUMMARY_COLS)}, graph, event_ids "
    "FROM node_chains WHERE chain_id = %s"
)
_ALERTS_SQL = (
    "SELECT a.id, a.source_event_id, a.severity, a.summary, "
    "CASE WHEN t.grounded THEN t.triage_text END "
    "FROM node_alerts a LEFT JOIN node_alert_triage t ON t.alert_id = a.id "
    "WHERE a.source_event_id = ANY(%s) ORDER BY a.id LIMIT 200"
)


class ChainStoreError(RuntimeError):
    """The chain tables could not be read."""


def _query(sql: str, params: tuple) -> list[tuple]:
    try:
        conn = connect()
        try:
            with conn.cursor() as cur:
                cur.execute(sql, params)
                return cur.fetchall()
        finally:
            conn.close()
    except Exception as exc:
        logger.error("chain_query_failed", exc_info=True)
        raise ChainStoreError("failed to read node_chains") from exc


def _plain(value: Any) -> Any:
    """Coerce Decimal, UUID and datetime to JSON types."""
    if value is None or isinstance(value, (str, int, float, bool, list, dict)):
        return value
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    return float(value)


def _summary(row: tuple) -> dict[str, Any]:
    return {col: _plain(value) for col, value in zip(_SUMMARY_COLS, row)}


def list_chains(limit: int = 50) -> list[dict[str, Any]]:
    clamped = max(1, min(limit, _MAX_LIMIT))
    return [_summary(row) for row in _query(_LIST_SQL, (clamped,))]


def get_chain(chain_id: str) -> Optional[dict[str, Any]]:
    try:
        key = str(uuid.UUID(chain_id))
    except ValueError:
        return None
    rows = _query(_DETAIL_SQL, (key,))
    if not rows:
        return None
    *summary, graph, event_ids = rows[0]
    alerts = _query(_ALERTS_SQL, (event_ids,))
    return {
        **_summary(tuple(summary)),
        "graph": graph,
        "alerts": [dict(zip(_ALERT_COLS, row)) for row in alerts],
    }
