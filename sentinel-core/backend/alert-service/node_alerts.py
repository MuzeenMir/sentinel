"""Reads the alerts raised on this node, for sending them elsewhere.

Ids are handed out in the order alerts are stored: node-consumer is the only
writer and uses one connection. That is what makes "after this id" complete.
"""

from __future__ import annotations

from typing import Any, Optional

from integrations.settings import SEVERITIES

_EXAMPLES = 5
_WANTED = (
    "FROM node_alerts WHERE id > %(after)s AND id <= %(upto)s "
    "AND severity = ANY(%(levels)s) "
)
# Not ``detail``: it holds the command line, and that can hold secrets.
_COLS = (
    "id",
    "alert_id",
    "timestamp",
    "severity",
    "description",
    "program",
    "path",
    "hostname",
    "source_event_id",
)
_SELECT = (
    "SELECT id, alert_id, created_at, severity, left(summary, 1000), comm, exe, "
    f"hostname, source_event_id {_WANTED}"
)
# Open chains last, so that they win over the older rows they absorbed.
_CHAINS_SQL = (
    "SELECT title, event_ids FROM node_chains WHERE event_ids ?| %s "
    "ORDER BY (status = 'open'), last_seen"
)


def _rows(conn, sql: str, params: Any) -> list[tuple]:
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def newest_id(conn) -> int:
    return _rows(conn, "SELECT COALESCE(max(id), 0) FROM node_alerts", ())[0][0]


def count(conn, after: int, levels: list[str]) -> int:
    params = {"after": after, "upto": newest_id(conn), "levels": levels}
    return _rows(conn, f"SELECT count(*) {_WANTED}", params)[0][0]


def fetch(
    conn,
    after: int,
    upto: int,
    levels: list[str],
    limit: int,
    order: str = "id",
) -> list[dict[str, Any]]:
    params = {"after": after, "upto": upto, "levels": levels, "limit": limit}
    rows = _rows(conn, f"{_SELECT} ORDER BY {order} LIMIT %(limit)s", params)
    alerts = [dict(zip(_COLS, row)) for row in rows]
    chains = _chain_titles(conn, [a["source_event_id"] for a in alerts])
    return [
        {
            "type": "node_alert",
            **{k: v for k, v in alert.items() if k != "source_event_id"},
            "alert_id": str(alert["alert_id"]),
            "timestamp": alert["timestamp"].isoformat(),
            "chain": chains.get(alert["source_event_id"]),
        }
        for alert in alerts
    ]


def _chain_titles(conn, event_ids: list[Optional[str]]) -> dict[str, str]:
    wanted = {event_id for event_id in event_ids if event_id}
    if not wanted:
        return {}
    return {
        event_id: title
        for title, members in _rows(conn, _CHAINS_SQL, (list(wanted),))
        for event_id in wanted.intersection(members)
    }


def digest(conn, after: int, upto: int, levels: list[str]) -> Optional[dict[str, Any]]:
    """One event that stands for every alert in the range, or None if empty."""
    params = {"after": after, "upto": upto, "levels": levels}
    counts = dict(
        _rows(conn, f"SELECT severity, count(*) {_WANTED} GROUP BY severity", params)
    )
    if not counts:
        return None
    worst_first = "array_position(%(levels)s, severity::text), id"
    examples = fetch(conn, after, upto, levels, _EXAMPLES, worst_first)
    by_severity = {s: counts[s] for s in (*SEVERITIES, "info") if s in counts}
    total = sum(counts.values())
    parts = ", ".join(f"{n} {severity}" for severity, n in by_severity.items())
    return {
        "type": "digest",
        "id": f"{after + 1}-{upto}",
        "timestamp": max(e["timestamp"] for e in examples),
        "severity": next(iter(by_severity)),
        "description": f"{total} more alert{'' if total == 1 else 's'}: {parts}",
        "hostname": examples[0]["hostname"],
        "by_severity": by_severity,
        "examples": examples,
    }
