"""Reads the alerts and attack chains of this node, for sending them elsewhere.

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

# A chain is one row that keeps changing, so there is no "after this id". The
# caller remembers which it has sent. A new one waits a moment, so that an alert
# from the same event is stored first.
_OPEN_CHAINS_SQL = """
    SELECT chain_id::text, severity, left(title, 200), hostname, detected_at,
           step_count,
           ARRAY(SELECT m.chain_id::text FROM node_chains m
                 WHERE m.merged_into = c.chain_id)
    FROM node_chains c
    WHERE status = 'open' AND last_seen > now() - interval '30 days'
      AND created_at < now() - interval '15 seconds'
    ORDER BY last_seen DESC LIMIT 1000
"""
_CHAIN_COLS = (
    "id",
    "severity",
    "description",
    "hostname",
    "timestamp",
    "steps",
    "merged",
)
_CHAIN_ALERTS_SQL = """
    SELECT DISTINCT c.chain_id::text, a.severity
    FROM node_chains c
    JOIN node_alerts a ON a.hostname = c.hostname
     AND a.source_event_id IN (SELECT jsonb_array_elements_text(c.event_ids))
    WHERE c.chain_id = ANY(%s::uuid[])
"""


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


def open_chains(conn) -> list[dict[str, Any]]:
    """Every current attack chain, with the ids of those that became part of it."""
    return [
        {
            "type": "attack_chain",
            **dict(zip(_CHAIN_COLS, row)),
            "timestamp": row[4].isoformat(),
        }
        for row in _rows(conn, _OPEN_CHAINS_SQL, ())
    ]


def alert_severities(conn, chain_ids: list[str]) -> dict[str, set[str]]:
    """How severe the alerts are that belong to each of these chains."""
    found: dict[str, set[str]] = {chain_id: set() for chain_id in chain_ids}
    if chain_ids:
        for chain_id, severity in _rows(conn, _CHAIN_ALERTS_SQL, (chain_ids,)):
            found[chain_id].add(severity)
    return found
