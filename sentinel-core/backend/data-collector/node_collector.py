"""Tail auditd and publish normalized host events onto a Redis stream."""

from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Iterable

import redis

from auditd_source import parse_event

_SERIAL_RE = re.compile(r"audit\(\d+\.\d+:(\d+)\)")
DEFAULT_STREAM = os.environ.get("NODE_EVENT_STREAM", "node:events")
# Events kept once the detector has read them.
DEFAULT_STREAM_MAXLEN = int(os.environ.get("NODE_STREAM_MAXLEN", "100000"))
# Unread events are kept up to this many, then dropped with an error: losing the
# oldest is better than exhausting Redis, which every service depends on.
DEFAULT_STREAM_HARD_MAXLEN = int(os.environ.get("NODE_STREAM_HARD_MAXLEN", "300000"))
_TRIM_EVERY = 1000  # events between trims

logger = logging.getLogger("node_collector")


_MAX_BUFFER = 1000  # lines held before emitting without an end of file


def _split_last_event(lines: list[str]) -> tuple[list[str], list[str]]:
    """Split ``lines`` into (complete events, records of the newest event).

    One audit event spans several records, and a read can land between them.
    The newest event may still be missing records, so the caller holds it back.
    """
    serial = next(
        (m.group(1) for ln in reversed(lines) if (m := _SERIAL_RE.search(ln))), None
    )
    if serial is None:
        return lines, []
    ready, held = [], []
    for line in lines:
        m = _SERIAL_RE.search(line)
        (held if m and m.group(1) == serial else ready).append(line)
    return ready, held


def _group_by_serial(lines: Iterable[str]) -> list[list[str]]:
    groups: dict[str, list[str]] = {}
    order: list[str] = []
    for line in lines:
        m = _SERIAL_RE.search(line)
        if not m:
            continue
        serial = m.group(1)
        if serial not in groups:
            groups[serial] = []
            order.append(serial)
        groups[serial].append(line)
    return [groups[s] for s in order]


class NodeCollector:
    def __init__(
        self,
        redis_client,
        stream: str = DEFAULT_STREAM,
        maxlen: int = DEFAULT_STREAM_MAXLEN,
        hard_maxlen: int = DEFAULT_STREAM_HARD_MAXLEN,
    ):
        self.redis = redis_client
        self.stream = stream
        self.maxlen = maxlen
        self.hard_maxlen = max(hard_maxlen, maxlen)
        self._since_trim = 0

    def emit(self, event: dict) -> str:
        event_id = self._add(json.dumps(event))
        self._since_trim += 1
        if self._since_trim >= _TRIM_EVERY:
            self._since_trim = 0
            try:
                self.trim()
            except redis.exceptions.RedisError as exc:
                logger.warning("could not trim %s: %r", self.stream, exc)
        return event_id

    def _add(self, event: str) -> str:
        """Add to the stream, waiting for as long as Redis is away.

        The audit log keeps what arrives meanwhile. Exiting instead would lose
        it, since a restarted collector starts at the end of that log.
        """
        delay = 0.5
        while True:
            try:
                return self.redis.xadd(self.stream, {"event": event})
            except redis.exceptions.RedisError as exc:
                logger.error("Redis unavailable, retrying in %.1fs: %r", delay, exc)
            time.sleep(delay)
            delay = min(delay * 2, 10.0)

    def trim(self) -> None:
        """Bound the stream without discarding events the detector has not read.

        Trimming blindly would let anyone who can run many commands flush out
        the one that matters while the detector is slow or down.
        """
        length = self.redis.xlen(self.stream)
        if length <= self.maxlen:
            return
        if self._unread() <= self.maxlen:
            self.redis.xtrim(self.stream, maxlen=self.maxlen, approximate=True)
        elif length > self.hard_maxlen:
            logger.error(
                "EVENTS DROPPED: stream %s holds %d events and the detector is "
                "not keeping up; discarding the oldest beyond %d",
                self.stream,
                length,
                self.hard_maxlen,
            )
            self.redis.xtrim(self.stream, maxlen=self.hard_maxlen, approximate=True)

    def _unread(self) -> float:
        """Most events any consumer group still has to finish. Infinite when no
        group exists yet or Redis cannot tell."""
        groups = self.redis.xinfo_groups(self.stream)
        if not groups:
            return float("inf")
        return max(
            float("inf") if g.get("lag") is None else g["lag"] + g["pending"]
            for g in groups
        )

    def feed_lines(self, lines: Iterable[str]) -> int:
        count = 0
        for group in _group_by_serial(lines):
            try:
                event = parse_event(group)
            except Exception as exc:  # noqa: BLE001 - must not stop the rest
                logger.warning("Skipping unreadable audit event: %r", exc)
                continue
            if event is not None:
                self.emit(event)
                count += 1
        return count

    def tail(
        self,
        path: str = "/var/log/audit/audit.log",
        poll: float = 0.5,
        from_start: bool = False,
    ) -> None:
        """Follow ``path``, returning when it rotates so the caller reopens it.

        auditd renames the live log away on rotation; holding the old fd
        would read nothing forever, silently blinding the node. Pass
        ``from_start`` when reopening after a rotation: the new file already
        holds events that were written before we noticed.
        """
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            if not from_start:
                fh.seek(0, os.SEEK_END)
            buf: list[str] = []
            partial = ""
            settled = rotated = False
            while True:
                chunk = fh.readline()
                if chunk:
                    settled = False
                    partial += chunk
                    if partial.endswith("\n"):
                        buf.append(partial.rstrip("\n"))
                        partial = ""
                    if len(buf) >= _MAX_BUFFER:
                        # A busy host may never reach end of file.
                        ready, buf = _split_last_event(buf)
                        self.feed_lines(ready)
                    continue
                # End of file. Emit what is certainly complete now; give the
                # newest event one more poll to finish arriving. Emitting it
                # early would score a command with no arguments.
                if _rotated(fh, path) and not rotated:
                    # Read once more: records may have landed in the old file
                    # between our last read and the rename.
                    rotated = True
                    continue
                if settled or rotated:
                    ready, buf = buf, []
                else:
                    ready, buf = _split_last_event(buf)
                if ready:
                    self.feed_lines(ready)
                if rotated:
                    return
                settled = True
                time.sleep(poll)


def _rotated(fh, path: str) -> bool:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return True
    fst = os.fstat(fh.fileno())
    # new inode = renamed away and recreated; shrunk = truncated in place
    return st.st_ino != fst.st_ino or st.st_size < fh.tell()


def main() -> None:  # pragma: no cover - supervisor loop; pieces unit-tested
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))

    redis_client = redis.from_url(
        os.environ.get("REDIS_URL", "redis://localhost:6379"),
        decode_responses=True,
    )
    path = os.environ.get("AUDIT_LOG_PATH", "/var/log/audit/audit.log")
    poll = float(os.environ.get("NODE_TAIL_POLL_SECONDS", "0.5"))
    retry = float(os.environ.get("NODE_TAIL_RETRY_SECONDS", "5"))

    collector = NodeCollector(redis_client)
    logger.info("tailing %s onto stream %s", path, collector.stream)
    from_start = False
    while True:
        try:
            collector.tail(path, poll=poll, from_start=from_start)
            from_start = True
            logger.info("audit log rotated; reopening %s", path)
        except FileNotFoundError:
            logger.warning("%s not found; retrying in %.0fs", path, retry)
            time.sleep(retry)


if __name__ == "__main__":
    main()
