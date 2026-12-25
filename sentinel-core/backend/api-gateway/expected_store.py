"""Activity an admin has said is normal on this node.

What an entry covers, and what it cannot, is decided in ai-engine/expected.py.
Entries are ended, not deleted: the detector may replay events from before.
"""

from __future__ import annotations

import logging
import posixpath
import re
from typing import Any, Optional

from _lib.db import connect
from chain_store import ChainStoreError, _plain, _query

logger = logging.getLogger(__name__)

MAX_ACTIVE = 100
MAX_DAYS = 365
_SHARED_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")

_COLS = (
    "id",
    "path",
    "uid",
    "reason",
    "created_by",
    "created_at",
    "ends_at",
    "times_used",
    "last_used_at",
)
_LIST_SQL = (
    "SELECT id, path_prefix, uid, reason, created_by, created_at, ends_at, "
    "times_used, last_used_at FROM node_expected "
    "WHERE ends_at > CURRENT_TIMESTAMP ORDER BY id DESC LIMIT 200"
)
_COUNT_SQL = "SELECT count(*) FROM node_expected WHERE ends_at > CURRENT_TIMESTAMP"
_ADD_SQL = (
    "INSERT INTO node_expected (path_prefix, uid, reason, created_by, ends_at) "
    "VALUES (%s, %s, %s, %s, CURRENT_TIMESTAMP + make_interval(days => %s)) "
    "RETURNING id"
)
_END_SQL = (
    "UPDATE node_expected SET ends_at = CURRENT_TIMESTAMP, ended_by = %s "
    "WHERE id = %s AND ends_at > CURRENT_TIMESTAMP RETURNING id"
)


def is_shared_dir(path: str) -> bool:
    return f"{path}/" in _SHARED_DIRS


def prefix(path: Any) -> str:
    """``/tmp/build/`` for that directory, ``/tmp/pip-`` for ``/tmp/pip-*``."""
    if not isinstance(path, str) or not path.isprintable() or len(path) > 512:
        raise ValueError("path must be a directory, such as /tmp/build/")
    path = path.strip()
    any_ending = path.endswith("*")
    path = path.removesuffix("*")
    if "*" in path:
        raise ValueError("path may have one *, at its end")
    if ".." in path.split("/") or "." in path.split("/"):
        raise ValueError("path must not contain . or ..")
    clean = re.sub("/+", "/", path)
    if not any_ending or clean.endswith("/"):
        clean = clean.rstrip("/") + "/"
    shared = next((d for d in _SHARED_DIRS if clean.startswith(d)), None)
    if shared is None:
        raise ValueError(
            "only a directory below /tmp, /var/tmp or /dev/shm can be expected"
        )
    below = clean[len(shared) :]
    if not below.strip("/") or ("/" not in below and len(below) < 3):
        raise ValueError(
            f"path must name a directory below {posixpath.dirname(shared)}, "
            "or at least 3 characters of its name before a *"
        )
    if len(clean) > 512:
        raise ValueError("path is too long")
    return clean


def _whole(value: Any, low: int, high: int, problem: str) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not low <= value <= high
    ):
        raise ValueError(problem)
    return value


def validate(data: Any) -> dict[str, Any]:
    """Checked input for ``add``. Raises ValueError with words for the sender."""
    if not isinstance(data, dict):
        raise ValueError("path, uid, reason and days are required")
    reason = data.get("reason")
    if not isinstance(reason, str) or not reason.isprintable():
        raise ValueError("reason must be text on one line")
    if not 0 < len(reason.strip()) <= 500:
        raise ValueError("reason must be 1 to 500 characters")
    return {
        "path": prefix(data.get("path")),
        "uid": _whole(data.get("uid"), 0, 2**32 - 1, "uid must be a user id"),
        "reason": reason.strip(),
        "days": _whole(
            data.get("days"), 1, MAX_DAYS, f"days must be between 1 and {MAX_DAYS}"
        ),
    }


def list_entries() -> list[dict[str, Any]]:
    entries = [
        {col: _plain(value) for col, value in zip(_COLS, row)}
        for row in _query(_LIST_SQL, ())
    ]
    for entry in entries:
        if not entry["path"].endswith("/"):
            entry["path"] += "*"
    return entries


def count_active() -> int:
    return _query(_COUNT_SQL, ())[0][0]


def is_active(entry_id: int) -> bool:
    return bool(_query(f"{_COUNT_SQL} AND id = %s", (entry_id,))[0][0])


def _write(sql: str, params: tuple) -> Optional[int]:
    try:
        conn = connect()
        try:
            with conn, conn.cursor() as cur:
                cur.execute(sql, params)
                row = cur.fetchone()
                return row[0] if row else None
        finally:
            conn.close()
    except Exception as exc:
        logger.error("node_expected_write_failed", exc_info=True)
        raise ChainStoreError("failed to write node_expected") from exc


def add(path: str, uid: int, reason: str, days: int, created_by: str) -> Optional[int]:
    return _write(_ADD_SQL, (path, uid, reason, created_by, days))


def end(entry_id: int, ended_by: str) -> bool:
    """False when there is no such entry in force."""
    return _write(_END_SQL, (ended_by, entry_id)) is not None
