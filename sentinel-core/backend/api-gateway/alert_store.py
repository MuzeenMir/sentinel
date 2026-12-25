"""Alerts raised on this node, and what an operator has decided about them.

``node_alerts`` is evidence and ``sentinel_app`` can only read it. Decisions go
to ``node_alert_status``, where a missing row means the alert is new. As with
``node_chains``, these tables have no tenant column: the node is one tenant and
the authenticated gateway is the access boundary.
"""

from __future__ import annotations

import logging
import posixpath
import re
from typing import Any, Optional

from _lib.db import connect
from chain_store import EXPLANATION, ChainStoreError, _plain, _query
from expected_store import is_shared_dir, prefix

logger = logging.getLogger(__name__)

SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = ("new", "acknowledged", "resolved")
_MAX_LIMIT = 100

_COLS = (
    "id",
    "created_at",
    "severity",
    "comm",
    "hostname",
    "summary",
    "source_event_id",
    "triage_text",
    "status",
    "changed_by",
    "changed_at",
    "uid",
    "exe",
    "argv",
    "command",
    "kind",
)
_FROM = (
    "FROM node_alerts a LEFT JOIN node_alert_status s ON s.alert_id = a.id "
    "WHERE (%(severity)s IS NULL OR a.severity = %(severity)s) "
)
_SELECT = (
    "a.id, a.created_at, a.severity, a.comm, a.hostname, a.summary, "
    f"a.source_event_id, {EXPLANATION}, "
    "COALESCE(s.status, 'new'), s.changed_by, s.changed_at, a.uid, a.exe, "
    # Where a script's own path is, and no more: the rest can be megabytes.
    "jsonb_path_query_array(a.detail, '$.args[0 to 2]'), "
    "a.command, a.kind "
)
_LIST_SQL = (
    f"SELECT {_SELECT}{_FROM}"
    "AND (%(status)s IS NULL OR COALESCE(s.status, 'new') = %(status)s) "
    "AND (%(kind)s IS NULL OR a.kind = %(kind)s) "
    "ORDER BY a.id DESC LIMIT %(limit)s OFFSET %(offset)s"
)
# One row for all alerts of a kind that are handled alike: the newest, and how
# many there are. Handling one of them takes it out of its group.
_GROUPS = (
    "SELECT max(a.id) AS id, count(*) AS times, min(a.created_at) AS first_at, "
    "count(DISTINCT a.argv_hash) AS commands, "
    "(array_agg(a.source_event_id ORDER BY a.id DESC))[1:200] AS events "
    f"{_FROM}"
    "AND (%(status)s IS NULL OR COALESCE(s.status, 'new') = %(status)s) "
    "GROUP BY a.kind, COALESCE(s.status, 'new')"
)
_GROUPED_SQL = (
    f"WITH g AS ({_GROUPS} ORDER BY 1 DESC LIMIT %(limit)s OFFSET %(offset)s) "
    f"SELECT {_SELECT}, g.times, g.first_at, g.commands, g.events "
    "FROM g JOIN node_alerts a ON a.id = g.id "
    "LEFT JOIN node_alert_status s ON s.alert_id = a.id ORDER BY a.id DESC"
)
_COUNT_GROUPS_SQL = f"SELECT count(*) FROM ({_GROUPS}) g"
_COUNT_SQL = f"SELECT COALESCE(s.status, 'new'), count(*) {_FROM}GROUP BY 1"
_SEVERITY_SQL = "SELECT severity, count(*) FROM node_alerts GROUP BY severity"

# The whole summary: an alert with any other finding in it is never "expected".
_ONLY_STARTED_RE = re.compile(r"exec from world-writable path '([^']+)'")

# One scan for the whole page. Open chains sort last so that they win over the
# older rows they absorbed, which still list the same events.
_CHAINS_SQL = (
    "SELECT chain_id, title, event_ids FROM node_chains WHERE event_ids ?| %s "
    "ORDER BY (status = 'open'), last_seen"
)

_CURRENT_SQL = (
    "SELECT COALESCE(s.status, 'new') FROM node_alerts a "
    "LEFT JOIN node_alert_status s ON s.alert_id = a.id WHERE a.id = %s"
)
# A page left open must not take an alert back from resolved.
_SET_SQL = (
    "INSERT INTO node_alert_status (alert_id, status, changed_by) "
    "VALUES (%s, %s, %s) ON CONFLICT (alert_id) DO UPDATE SET "
    "status = EXCLUDED.status, changed_by = EXCLUDED.changed_by, "
    "changed_at = CURRENT_TIMESTAMP WHERE node_alert_status.status <> 'resolved'"
)


def list_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
    grouped: bool = False,
    kind: Optional[str] = None,
) -> dict[str, Any]:
    params = {
        "severity": severity,
        "status": status,
        "kind": kind,
        "limit": max(1, min(limit, _MAX_LIMIT)),
        "offset": max(0, min(offset, 2**31)),
    }
    columns = _COLS + (("times", "first_at", "commands", "events") if grouped else ())
    alerts = [
        {col: _plain(value) for col, value in zip(columns, row)}
        for row in _query(_GROUPED_SQL if grouped else _LIST_SQL, params)
    ]
    for alert in alerts:
        # Of a group, any member may be the one that belongs to a chain.
        alert["events"] = alert.pop("events", None) or [alert["source_event_id"]]
        del alert["source_event_id"]
    chains = _chains_for([event for a in alerts for event in a["events"]])
    for alert in alerts:
        linked = (chains[e] for e in alert.pop("events") if e in chains)
        alert["chain"] = next(linked, None)
        alert["could_be_expected"] = _could_be_expected(
            alert["summary"],
            alert.pop("uid"),
            [alert.pop("exe"), *(alert.pop("argv") or [])],
        )
    counts = {**dict.fromkeys(STATUSES, 0), **dict(_query(_COUNT_SQL, params))}
    if grouped:
        total = _query(_COUNT_GROUPS_SQL, params)[0][0]
    else:
        total = counts[status] if status else sum(counts.values())
    return {
        "alerts": alerts,
        "total": total,
        "by_status": counts,
    }


def _could_be_expected(
    summary: Optional[str], uid: Optional[int], paths: list[Any]
) -> Optional[dict[str, Any]]:
    """Where and as whom it ran, if an admin may call that normal.

    The path is empty for a program right in /tmp, which is too much to cover.
    """
    found = _ONLY_STARTED_RE.fullmatch(summary or "")
    if not found or uid is None:
        return None
    # The summary is in lower case. These are the paths as they were.
    path = next((p for p in paths if str(p).lower() == found[1]), None)
    if path is None:
        return None
    directory = posixpath.dirname(path)
    if is_shared_dir(directory):
        return {"path": "", "uid": uid}
    try:
        return {"path": prefix(directory), "uid": uid}
    except ValueError:
        return None


def _chains_for(event_ids: list[Optional[str]]) -> dict[str, dict[str, str]]:
    wanted = {event_id for event_id in event_ids if event_id}
    if not wanted:
        return {}
    return {
        event_id: {"chain_id": str(chain_id), "title": title}
        for chain_id, title, members in _query(_CHAINS_SQL, (list(wanted),))
        for event_id in wanted.intersection(members)
    }


def totals() -> dict[str, Any]:
    by_severity = dict(_query(_SEVERITY_SQL, ()))
    return {
        "alerts_total": sum(by_severity.values()),
        "alerts_by_severity": by_severity,
        "alerts_by_status": dict(_query(_COUNT_SQL, {"severity": None})),
    }


def current_status(alert_id: int) -> Optional[str]:
    """None when there is no such alert."""
    rows = _query(_CURRENT_SQL, (alert_id,))
    return rows[0][0] if rows else None


_LIKE_SQL = (
    "FROM node_alerts shown JOIN node_alerts a "
    "ON a.kind = shown.kind AND a.id <= shown.id "
    "LEFT JOIN node_alert_status s ON s.alert_id = a.id "
    "WHERE shown.id = %(id)s AND COALESCE(s.status, 'new') = %(was)s"
)


def count_like(alert_id: int, was: str) -> int:
    """How many alerts up to this one, of its kind, have the status ``was``."""
    return _query(f"SELECT count(*) {_LIKE_SQL}", {"id": alert_id, "was": was})[0][0]


def set_status_like(alert_id: int, was: str, status: str, changed_by: str) -> int:
    """The same decision for all that ``count_like`` counts. Returns how many.

    Ones raised since the page was loaded are newer, so they are left alone.
    """
    sql = (
        "INSERT INTO node_alert_status (alert_id, status, changed_by) "
        f"SELECT a.id, %(status)s, %(by)s {_LIKE_SQL} "
        "ON CONFLICT (alert_id) DO UPDATE SET status = EXCLUDED.status, "
        "changed_by = EXCLUDED.changed_by, changed_at = CURRENT_TIMESTAMP "
        "WHERE node_alert_status.status <> 'resolved'"
    )
    return _write(sql, {"id": alert_id, "was": was, "status": status, "by": changed_by})


def set_status(alert_id: int, status: str, changed_by: str) -> bool:
    """False when the alert was resolved in the meantime, so nothing changed."""
    return _write(_SET_SQL, (alert_id, status, changed_by)) == 1


def _write(sql: str, params: Any) -> int:
    try:
        conn = connect()
        try:
            with conn, conn.cursor() as cur:
                cur.execute(sql, params)
                return cur.rowcount
        finally:
            conn.close()
    except Exception as exc:
        logger.error("alert_status_write_failed", exc_info=True)
        raise ChainStoreError("failed to write node_alert_status") from exc
