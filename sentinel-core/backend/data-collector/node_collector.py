"""Tail auditd and publish normalized host events onto a Redis stream."""

from __future__ import annotations

import json
import os
import re
import time
from typing import Iterable

from auditd_source import parse_event

_SERIAL_RE = re.compile(r"audit\(\d+\.\d+:(\d+)\)")
DEFAULT_STREAM = os.environ.get("NODE_EVENT_STREAM", "node:events")
# Cap the stream so an idle or dead consumer cannot grow Redis without bound.
# Trimming is approximate (Redis drops whole macro-nodes) and never below this.
DEFAULT_STREAM_MAXLEN = int(os.environ.get("NODE_STREAM_MAXLEN", "100000"))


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
    ):
        self.redis = redis_client
        self.stream = stream
        self.maxlen = maxlen

    def emit(self, event: dict) -> str:
        return self.redis.xadd(
            self.stream,
            {"event": json.dumps(event)},
            maxlen=self.maxlen,
            approximate=True,
        )

    def feed_lines(self, lines: Iterable[str]) -> int:
        count = 0
        for group in _group_by_serial(lines):
            event = parse_event(group)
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
        with open(path, "r", encoding="utf-8") as fh:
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
    import logging

    import redis

    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    logger = logging.getLogger("node_collector")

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
