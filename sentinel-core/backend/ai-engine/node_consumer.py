"""Consume host events from the Redis stream, score them, persist alerts."""

from __future__ import annotations

import json
import logging
import os
import shlex
import sys
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any

import redis

from chains.redact import redact_args
from expected import Expected, count as count_uses
from node_scoring import HostEventScorer
from retention import Retention, days_from

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from _lib.audit_text import unpack  # noqa: E402

logger = logging.getLogger(__name__)

_INSERT_SQL = """
    INSERT INTO node_alerts
        (event_type, severity, score, pid, uid, comm, exe, hostname,
         source_event_id, summary, detail, status, command)
    VALUES
        """
_ROW = "(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)"


_STORED_SQL = "SELECT 1 FROM node_alerts WHERE source_event_id = %s LIMIT 1"


def storable(value: Any) -> Any:
    """Drop what PostgreSQL text and jsonb reject: NUL and lone surrogates.

    argv is attacker-controlled bytes. Left in, one crafted command would fail
    the insert, end the process, and fail again on every replay.
    """
    if isinstance(value, str):
        return value.replace("\x00", "").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, list):
        return [storable(v) for v in value]
    if isinstance(value, dict):
        return {k: storable(v) for k, v in value.items()}
    return value


_MAX_COMMAND = 1000
# A batch is read in steps, until it holds this many events or bytes. One command
# line can hold megabytes, and that is only known once it has been read.
_STEP = 20
_LARGEST = 500
_ENOUGH = 8 * 2**20


# Printable by the book, but nothing is seen.
_BLANK = set("\u115f\u1160\u2800\u3164\uffa0")


def _plain_to_see(text: str) -> str:
    """Without line breaks, codes and marks that make it read as something else."""
    out, marks = [], 0
    for char in text:
        marks = marks + 1 if unicodedata.category(char) in ("Mn", "Me") else 0
        hidden = not char.isprintable() or char in _BLANK or marks > 2
        out.append("\N{REPLACEMENT CHARACTER}" if hidden else char)
    return "".join(out)


def _records(fields: dict) -> dict:
    """The audit records that an event was read from, as evidence for the alert. An
    older collector has them in the event already."""
    packed = fields.get("raw") or fields.get(b"raw")
    if packed is None:
        return {}
    try:
        text = packed.decode() if isinstance(packed, bytes) else packed
        return {"raw": storable(unpack(text))}
    except ValueError as exc:  # the alert matters more
        logger.warning("audit records of an alert cannot be read: %r", exc)
        return {}


def _command(event: dict) -> str | None:
    """What was run, on one line, for people to read."""
    args = event.get("args")
    if not isinstance(args, list) or not args:
        return None
    text = shlex.join(redact_args([str(a) for a in args]))
    # Cut first, since argv can be long and what follows looks at each character.
    text = _plain_to_see(text[: _MAX_COMMAND + 1])
    return text if len(text) <= _MAX_COMMAND else text[:_MAX_COMMAND] + "…"


def _text(value: Any, limit: int) -> str | None:
    """Cut to the column's width. ``detail`` keeps the whole value."""
    return None if value is None else str(value)[:limit]


def _int4(value: Any) -> int | None:
    """User ids go up to 2**32 but the column does not."""
    return value if isinstance(value, int) and abs(value) < 2**31 else None


def _refused(exc: Exception) -> bool:
    """The database will never take this value, as opposed to not now."""
    return isinstance(exc, ValueError) or str(
        getattr(exc, "pgcode", None) or ""
    ).startswith("22")


class NodeConsumer:
    def __init__(
        self,
        redis_client,
        scorer: HostEventScorer,
        stream: str = os.environ.get("NODE_EVENT_STREAM", "node:events"),
        group: str = "node-detector",
        consumer: str = os.environ.get("NODE_CONSUMER_NAME", "ai-1"),
    ):
        self.redis = redis_client
        self.scorer = scorer
        self.stream = stream
        self.group = group
        self.consumer = consumer
        self.expected = Expected()

    def ensure_group(self) -> None:
        try:
            self.redis.xgroup_create(self.stream, self.group, id="0", mkstream=True)
        except redis.exceptions.ResponseError as e:
            if "BUSYGROUP" not in str(e):
                raise

    def _insert_alerts(self, conn, alerts: list[tuple]) -> None:
        rows = [self._row(*alert) for alert in alerts]
        with conn.cursor() as cur:
            cur.execute(
                _INSERT_SQL + ", ".join([_ROW] * len(rows)),
                tuple(value for row in rows for value in row),
            )
        conn.commit()

    @staticmethod
    def _row(source_id, event: dict, verdict: dict) -> tuple:
        return (
            _text(event.get("event_type") or "execve", 50),
            verdict["severity"],
            verdict["score"],
            _int4(event.get("pid")),
            _int4(event.get("uid")),
            _text(event.get("comm"), 64),
            _text(event.get("exe"), 512),
            _text(event.get("hostname"), 255),
            str(source_id),
            verdict["summary"],
            json.dumps(event),
            "new",
            _command(event),
        )

    def _store(self, conn, alerts: list[tuple]) -> int:
        """Store all alerts of a batch at once. Raises if the database is away."""
        if not alerts:
            return 0
        try:
            self._insert_alerts(conn, alerts)
            return len(alerts)
        except Exception as exc:
            if not _refused(exc):
                raise
            conn.rollback()
        # One of them can never be stored. Then each on its own, or that one would
        # hold up the others, and every event behind it, for good.
        written = 0
        for msg_id, event, verdict in alerts:
            try:
                self._insert_alerts(conn, [(msg_id, event, verdict)])
                written += 1
            except Exception as exc:
                if not _refused(exc):
                    raise
                conn.rollback()
                logger.error(
                    "ALERT NOT STORED: event %s (%s: %s) was refused: %r",
                    msg_id,
                    verdict["severity"],
                    verdict["summary"],
                    exc,
                )
        return written

    def _already_stored(self, conn, source_id) -> bool:
        with conn.cursor() as cur:
            cur.execute(_STORED_SQL, (str(source_id),))
            found = cur.fetchone() is not None
        conn.rollback()  # do not sit in a transaction while waiting for events
        return found

    def _handle_entries(self, conn, entries, redelivered: bool = False) -> int:
        """Judge a batch, store its alerts, and only then acknowledge all of it."""
        if not entries:
            return 0
        self.expected.refresh(conn)
        alerts: list[tuple] = []
        uses: Counter = Counter()
        for msg_id, fields in entries:
            try:
                raw = fields.get("event") or fields.get(b"event")
                if isinstance(raw, bytes):
                    raw = raw.decode()
                if raw is None:
                    raise ValueError("missing 'event' field")
                event = storable(json.loads(raw))
                match = self.expected.match(event)
                verdict = self.scorer.score(event, match)
                if verdict["is_threat"]:
                    event = {**event, **_records(fields)}
            except Exception as exc:
                logger.warning("Skipping malformed message %s: %r", msg_id, exc)
                continue
            if not verdict["is_threat"]:
                uses.update(match.used)
            # Whoever had this before may have stored it and died before the ack.
            elif not (redelivered and self._already_stored(conn, msg_id)):
                alerts.append((msg_id, event, verdict))
        written = self._store(conn, alerts)
        self.redis.xack(self.stream, self.group, *(msg_id for msg_id, _ in entries))
        count_uses(conn, uses)
        return written

    def process_once(self, conn, block_ms: int = 5000, count: int | None = None) -> int:
        entries: list = []
        size = 0
        while True:
            step = min(count or _LARGEST, _STEP)
            resp = self.redis.xreadgroup(
                self.group,
                self.consumer,
                {self.stream: ">"},
                count=step,
                block=None if entries else block_ms,
            )
            new = [entry for _stream, found in resp or [] for entry in found]
            entries += new
            size += sum(len(v) for _, fields in new for v in fields.values())
            if (
                len(new) < step
                or len(entries) >= (count or _LARGEST)
                or size >= _ENOUGH
            ):
                return self._handle_entries(conn, entries)

    def reclaim_once(
        self, conn, min_idle_ms: int | None = None, count: int | None = None
    ) -> int:
        """Adopt and process messages stranded in the group's PEL.

        A consumer that dies between XREADGROUP and XACK leaves its messages
        pending forever; XAUTOCLAIM transfers anything idle past
        ``min_idle_ms`` to this consumer so no event is silently lost.
        """
        if min_idle_ms is None:
            min_idle_ms = int(os.environ.get("NODE_RECLAIM_MIN_IDLE_MS", "60000"))
        resp = self.redis.xautoclaim(
            self.stream,
            self.group,
            self.consumer,
            min_idle_time=min_idle_ms,
            start_id="0-0",
            count=count or _STEP,
        )
        # redis-py returns (next_id, entries) on Redis 6.2 and adds a third
        # deleted-ids element on Redis 7.
        entries = resp[1] if resp and len(resp) >= 2 else []
        return self._handle_entries(conn, entries, redelivered=True)

    def poll_cycle(self, conn, block_ms: int = 5000, count: int | None = None) -> int:
        """One reclaim+read pass, tolerant of idle-stream read timeouts.

        redis-py 8.x can surface the server's block expiry on an idle stream
        as TimeoutError instead of an empty reply; that is a normal idle tick,
        not a failure. DB and other Redis errors still propagate.
        """
        try:
            written = self.reclaim_once(conn, count=count)
            written += self.process_once(conn, block_ms=block_ms, count=count)
        except redis.exceptions.TimeoutError:
            logger.debug("blocking read timed out on idle stream; polling again")
            return 0
        return written

    def run(self, conn) -> None:  # pragma: no cover - long-running loop
        self.ensure_group()
        retention = Retention(days_from(os.environ.get("NODE_RETENTION_DAYS", "")))
        while True:
            self.poll_cycle(conn)
            retention.step(conn)
            Path("/tmp/consumer-heartbeat").touch()


def main() -> None:  # pragma: no cover - process wiring; loop pieces unit-tested
    import psycopg2

    from node_scoring import RuleScorer

    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))

    redis_client = redis.from_url(
        os.environ.get("REDIS_URL", "redis://localhost:6379"),
        decode_responses=True,
    )
    # Fail loud: without a DB there is nowhere to persist alerts. The role
    # must be the node_alerts owner — sentinel_app cannot INSERT (20260627_001).
    conn = psycopg2.connect(os.environ["DATABASE_URL"])

    consumer = NodeConsumer(redis_client, RuleScorer())
    logger.info(
        "consuming stream %s as group=%s consumer=%s",
        consumer.stream,
        consumer.group,
        consumer.consumer,
    )
    consumer.run(conn)


if __name__ == "__main__":
    main()
