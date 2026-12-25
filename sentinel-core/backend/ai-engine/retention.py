"""Deletes old alerts and attack chains, if the operator has asked for that.

Off unless ``NODE_RETENTION_DAYS`` is set. Runs in the detector, because only the
owner of the tables may delete from them, and gives way to detecting: a small
batch at a time, and an error is logged and left for later. The audit log is never
touched, so what was decided about an alert stays on record.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Callable

logger = logging.getLogger(__name__)

# Below this, chains that the worker finds again when it replays recent events
# would be reported as new.
SHORTEST = 30
_BATCH = 500
_EVERY = 3600.0
_TABLES = (("node_alerts", "created_at"), ("node_chains", "last_seen"))


def days_from(value: str) -> int:
    """The setting as a number, 0 for never. An unusable one deletes nothing."""
    value = value.strip()
    if not value or value == "0":
        return 0
    if not (value.isascii() and value.isdigit() and int(value) <= 36500):
        logger.error("NODE_RETENTION_DAYS is not a number of days: nothing is deleted")
        return 0
    if int(value) < SHORTEST:
        logger.error("NODE_RETENTION_DAYS is too short; using %d", SHORTEST)
        return SHORTEST
    return int(value)


class Retention:
    def __init__(self, days: int, clock: Callable[[], float] = time.monotonic):
        self.days = days
        self._clock = clock
        self._due = float("-inf")

    def step(self, conn: Any) -> int:
        """Delete one batch if it is time to. Returns how many rows went."""
        if not self.days or self._clock() < self._due:
            return 0
        deleted = 0
        full = False
        try:
            with conn.cursor() as cur:
                cur.execute("SET LOCAL lock_timeout = '2s'")
                for table, column in _TABLES:
                    cur.execute(
                        f"DELETE FROM {table} WHERE id IN (SELECT id FROM {table} "
                        f"WHERE {column} < now() - make_interval(days => %s) "
                        f"ORDER BY {column} LIMIT %s FOR UPDATE SKIP LOCKED)",
                        (self.days, _BATCH),
                    )
                    deleted += cur.rowcount
                    full = full or cur.rowcount == _BATCH
            conn.commit()
        except Exception as exc:
            if conn.closed:
                raise
            conn.rollback()
            logger.warning("Old alerts were not deleted, trying again later: %r", exc)
            deleted, full = 0, False
        if deleted:
            logger.info("deleted %d rows older than %d days", deleted, self.days)
        # More is waiting: go on after the next events, not in one go.
        self._due = self._clock() if full else self._clock() + _EVERY
        return deleted
