"""Activity an admin has said is normal on this node.

A build job that runs its own scripts from /tmp would otherwise raise the same
alert, and ask for the same approval, forever. An entry covers one directory and
one user id for a limited time, and only the two findings that say no more than
"something was started from, or made executable in, a directory anyone can write
to". A reverse shell or a setuid bit in the same place is reported as before.

The detector and the chain worker both ask here, right after reading an event, so
they agree. An event is judged by what applied when it happened: both replay old
events.

This must never get in the way of detecting. If the entries cannot be read there
are none, and counting how often they are used gives way to everything else.
"""

from __future__ import annotations

import logging
from collections import Counter
from datetime import datetime
from typing import Any, NamedTuple, Optional

logger = logging.getLogger(__name__)

_LOAD_SQL = (
    "SELECT id, path_prefix, uid, extract(epoch FROM created_at), "
    "extract(epoch FROM ends_at) FROM node_expected"
)
# The API's role can lock a row. Such a use is not counted, rather than waited for.
_USED_SQL = """
    UPDATE node_expected e
    SET times_used = times_used + u.n, last_used_at = CURRENT_TIMESTAMP
    FROM unnest(%s::bigint[], %s::bigint[]) AS u (id, n)
    WHERE e.id = u.id AND e.id IN (
        SELECT id FROM node_expected WHERE id = ANY(%s) FOR UPDATE SKIP LOCKED)
"""


class Entry(NamedTuple):
    id: int
    prefix: str
    uid: int
    start: float
    end: float


class Match:
    """Answers for one event, and remembers which entries were needed."""

    def __init__(self, entries: list[Entry]):
        self._entries = entries
        self.used: set[int] = set()

    def __call__(self, path: str) -> bool:
        # Where ".." leads depends on symbolic links, so it is never expected.
        if ".." in path.split("/"):
            return False
        while "//" in path:
            path = path.replace("//", "/")
        found = [e.id for e in self._entries if path.startswith(e.prefix)]
        self.used.update(found[:1])
        return bool(found)


class Expected:
    def __init__(self) -> None:
        self._entries: list[Entry] = []

    def refresh(self, conn: Any) -> None:
        """Read the entries. Raises only if the connection itself is gone."""
        try:
            with conn.cursor() as cur:
                cur.execute(_LOAD_SQL)
                self._entries = [
                    Entry(int(i), prefix, int(uid), float(start), float(end))
                    for i, prefix, uid, start, end in cur.fetchall()
                ]
            conn.rollback()  # do not sit in a transaction while waiting for events
        except Exception as exc:
            self._entries = []
            if conn.closed:
                raise
            conn.rollback()
            logger.error("Expected activity cannot be read, so it alerts: %r", exc)

    def match(self, event: dict) -> Match:
        uid, at = event.get("uid"), _when(event)
        if at is None or type(uid) is not int:
            return Match([])
        return Match(
            [e for e in self._entries if e.uid == uid and e.start <= at < e.end]
        )


def count(conn: Any, uses: Counter) -> None:
    """For an admin to see which entries are still needed. Best effort."""
    if not uses:
        return
    try:
        with conn.cursor() as cur:
            ids = list(uses)
            cur.execute(_USED_SQL, (ids, [uses[i] for i in ids], ids))
        conn.commit()
    except Exception as exc:
        if conn.closed:
            raise
        conn.rollback()
        logger.warning("Uses of expected activity were not counted: %r", exc)


def _when(event: dict) -> Optional[float]:
    try:
        return datetime.fromisoformat(str(event.get("timestamp"))).timestamp()
    except ValueError:
        return None
