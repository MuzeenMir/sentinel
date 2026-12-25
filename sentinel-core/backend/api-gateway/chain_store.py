"""Read model for attack chains.

Reads ``node_chains`` directly as ``sentinel_app``, which has SELECT only. Like
``node_alerts``, these are single-host tables with no tenant column: the offline
node is one tenant, and the authenticated gateway is the access boundary.
"""

from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timezone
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
# An explanation says what a kind of alert means, so the triage worker writes one
# for all of them. Alerts from before that may have their own.
EXPLANATION = (
    "COALESCE((SELECT x.triage_text FROM node_alert_triage x "
    "WHERE x.alert_id = a.id AND x.grounded), "
    "(SELECT x.triage_text FROM node_alert_triage x "
    "WHERE x.kind = a.kind AND x.grounded ORDER BY x.alert_id DESC LIMIT 1))"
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
    f"{EXPLANATION} FROM node_alerts a "
    "WHERE a.source_event_id = ANY(%s) ORDER BY a.id LIMIT 200"
)


_CHAINS_24H_SQL = (
    "SELECT severity, count(*) FROM node_chains WHERE status = 'open' "
    "AND last_seen > now() - interval '24 hours' GROUP BY severity"
)
_ALERTS_24H_SQL = (
    "SELECT h, count(a.id) FROM generate_series("
    "date_trunc('hour', now()) - interval '23 hours', date_trunc('hour', now()), "
    "interval '1 hour') AS h LEFT JOIN node_alerts a "
    "ON a.created_at >= h AND a.created_at < h + interval '1 hour' "
    "GROUP BY h ORDER BY h"
)


class ChainStoreError(RuntimeError):
    """The chain tables could not be read."""


def _query(sql: str, params: tuple | dict[str, Any]) -> list[tuple]:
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


def last_event_at(redis_client: Any, stream: str) -> Optional[str]:
    """When the newest host event arrived, or None if none ever did.

    Stream ids start with the arrival time in milliseconds.
    """
    newest = redis_client.xrevrange(stream, count=1)
    if not newest:
        return None
    millis = int(str(newest[0][0]).split("-", 1)[0])
    return datetime.fromtimestamp(millis / 1000, tz=timezone.utc).isoformat()


def detector_behind(redis_client: Any, stream: str) -> Optional[float]:
    """Seconds between the newest event and the last one the detector took.

    None if there is no detector, or nothing for it to do yet.
    """
    newest = redis_client.xrevrange(stream, count=1)
    if not newest:
        return None
    for group in redis_client.xinfo_groups(stream):
        if group["name"] == "node-detector":
            ends = (str(newest[0][0]), str(group["last-delivered-id"]))
            last, taken = (int(event_id.split("-")[0]) for event_id in ends)
            return max(0.0, (last - taken) / 1000)
    return None


def overview(redis_client: Any, stream: str) -> dict[str, Any]:
    """What an operator needs first: is it watching, and has it found anything."""
    try:
        seen = last_event_at(redis_client, stream)
        behind = detector_behind(redis_client, stream)
    except Exception as exc:
        raise ChainStoreError("failed to read the event stream") from exc
    silent = None
    if seen is not None:
        silent = max(0.0, time.time() - datetime.fromisoformat(seen).timestamp())
    return {
        "last_event_at": seen,
        "seconds_since_event": silent,
        "detector_seconds_behind": behind,
        "chains_by_severity": dict(_query(_CHAINS_24H_SQL, ())),
        "alerts_by_hour": [
            {"hour": hour.isoformat(), "alerts": count}
            for hour, count in _query(_ALERTS_24H_SQL, ())
        ],
    }
