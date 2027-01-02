"""Tail auditd and publish normalized host events onto a Redis stream."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import BinaryIO, Container, Iterable

import redis

from auditd_source import parse_event

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from _lib import audit_text  # noqa: E402

_SERIAL_RE = re.compile(r"audit\(\d+\.\d+:(\d+)\)")
DEFAULT_STREAM = os.environ.get("NODE_EVENT_STREAM", "node:events")
# Events kept once the detector has read them.
DEFAULT_STREAM_MAXLEN = int(os.environ.get("NODE_STREAM_MAXLEN", "100000"))
# Unread events are kept up to this many, then dropped with an error: losing the
# oldest is better than exhausting Redis, which every service depends on.
DEFAULT_STREAM_HARD_MAXLEN = int(os.environ.get("NODE_STREAM_HARD_MAXLEN", "300000"))
_TRIM_EVERY = 1000  # events between trims
_TRIM_EVERY_BYTES = 64 * 2**20
# Events sent to Redis at once.
_TOGETHER = 200
_TOGETHER_BYTES = 4 * 2**20
# One command line can hold megabytes, so counting events alone is no limit.
DEFAULT_STREAM_MAX_BYTES = int(
    os.environ.get("NODE_STREAM_MAX_BYTES", str(512 * 2**20))
)
_POSITION_KEY = "node:collector:position"
HEARTBEAT = "/tmp/collector-heartbeat"
# When and why events were last lost. alert-service/node_watch.py passes it on.
_LOST_KEY = "node:events:lost"
_MARKS_KEY = "node:collector:marks"

logger = logging.getLogger("node_collector")


# Our rule's key on a program start that succeeded.
_STARTED_RE = re.compile(r"success=yes .*key=\"?sentinel_exec")
_WAIT_SECONDS = 3.0  # for the rest of an event, while others go on
_MAX_BUFFER = 1000  # lines held before emitting without an end of file


def _id_key(event_id: str) -> tuple[int, int]:
    millis, _, number = event_id.partition("-")
    return int(millis), int(number or 0)


def _split_last_event(
    lines: list[str], waited: Container[str | None] = ()
) -> tuple[list[str], list[str]]:
    """Split ``lines`` into (complete events, records of the newest event).

    One audit event spans several records, and a read can land between them. The
    newest event may still be missing records, and so may any that started a program
    and has no arguments yet: records of events at the same time are interleaved.
    The caller holds those back, but not the ones that have ``waited`` enough.
    """
    serials = [m.group(1) if (m := _SERIAL_RE.search(ln)) else None for ln in lines]
    newest = next((serial for serial in reversed(serials) if serial), None)
    if newest is None:
        return lines, []
    started, told = set(), set()
    for line, serial in zip(lines, serials):
        if line.startswith("type=EXECVE"):
            told.add(serial)
        elif line.startswith("type=SYSCALL") and _STARTED_RE.search(line):
            started.add(serial)
    waiting = {s for s in started - told if s not in waited} | {newest}
    ready, held = [], []
    for line, serial in zip(lines, serials):
        (held if serial in waiting else ready).append(line)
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


def _fields(event: dict) -> dict[str, str]:
    """``event`` as it goes into the stream. Only an alert needs the audit records it
    was read from, so they stand apart, packed."""
    event = dict(event)
    records = event.pop("raw", "")
    fields = {"event": json.dumps(event, separators=(",", ":"))}
    if records:
        fields["raw"] = audit_text.pack(records)
    return fields


def _size(fields: dict[str, str]) -> int:
    return sum(map(len, fields.values()))


class NodeCollector:
    def __init__(
        self,
        redis_client,
        stream: str = DEFAULT_STREAM,
        maxlen: int = DEFAULT_STREAM_MAXLEN,
        hard_maxlen: int = DEFAULT_STREAM_HARD_MAXLEN,
        max_bytes: int = DEFAULT_STREAM_MAX_BYTES,
    ):
        self.redis = redis_client
        self.stream = stream
        self.maxlen = maxlen
        self.hard_maxlen = max(hard_maxlen, maxlen)
        self.max_bytes = max_bytes
        self._since_trim = 0
        self._bytes_since_trim = 0
        self._started = False
        self._next_beat = 0.0
        self._marks = max(1, maxlen // _TRIM_EVERY) + 1  # how many to keep

    def _lost(self, why: str) -> None:
        now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        try:
            self.redis.hset(_LOST_KEY, mapping={"at": now, "why": why})
        except redis.exceptions.RedisError as exc:
            logger.warning("could not note that events were lost: %r", exc)

    def beat(self) -> None:
        """For the health check. Not while Redis is away: then nothing is seen."""
        Path(HEARTBEAT).touch()
        self._next_beat = time.monotonic() + 5

    def emit(self, event: dict) -> str:
        return self._emit_all([_fields(event)])[-1]

    def _emit_all(self, payloads: list[dict[str, str]]) -> list[str]:
        event_ids = self._add(payloads)
        self._since_trim += len(payloads)
        self._bytes_since_trim += sum(map(_size, payloads))
        if (
            self._since_trim >= _TRIM_EVERY
            or self._bytes_since_trim >= _TRIM_EVERY_BYTES
        ):
            self._since_trim = self._bytes_since_trim = 0
            try:
                self.trim()
            except redis.exceptions.RedisError as exc:
                logger.warning("could not trim %s: %r", self.stream, exc)
        return event_ids

    def _add(self, payloads: list[dict[str, str]]) -> list[str]:
        """Add to the stream, waiting for as long as Redis is away. The audit log
        keeps what arrives meanwhile."""
        delay = 0.5
        while True:
            try:
                if delay > 0.5 and (known := self._arrived(payloads[-1])):
                    return known  # only the answer was lost
                # All or none, and this is the only writer.
                pipe = self.redis.pipeline(transaction=True)
                for payload in payloads:
                    pipe.xadd(self.stream, payload)
                return pipe.execute()
            except redis.exceptions.RedisError as exc:
                logger.error("Redis unavailable, retrying in %.1fs: %r", delay, exc)
            time.sleep(delay)
            delay = min(delay * 2, 10.0)

    def _arrived(self, payload: dict[str, str]) -> list[str] | None:
        for event_id, fields in self.redis.xrevrange(self.stream, count=1):
            if fields == payload:
                return [event_id]
        return None

    def trim(self) -> None:
        """Bound the stream without discarding events the detector has not read.

        Trimming blindly would let anyone who can run many commands flush out
        the one that matters while the detector is slow or down.
        """
        needed = self._needed()
        # The newest event at each of the last trims, so that the first of them is
        # ``maxlen`` events old. In Redis, or a node that restarts often would never
        # have enough of them.
        newest = self.redis.xrevrange(self.stream, count=1)
        if newest:
            self.redis.rpush(_MARKS_KEY, newest[0][0])
            self.redis.ltrim(_MARKS_KEY, -self._marks, -1)
        marks = self.redis.lrange(_MARKS_KEY, 0, -1)
        if self._bytes() > self.max_bytes:
            if needed:
                self.redis.xtrim(self.stream, minid=needed, approximate=False)
            if (used := self._bytes()) > self.max_bytes:
                length = self.redis.xlen(self.stream)
                self._drop(int(length * self.max_bytes / used * 0.9), length)
            return
        if needed and len(marks) == self._marks:
            # The newest ``maxlen`` stay, for the chain worker to start from.
            oldest = min(needed, marks[0], key=_id_key)
            self.redis.xtrim(self.stream, minid=oldest, approximate=False)
        if needed and self.redis.xlen(self.stream) > self.hard_maxlen:
            # What everyone has finished with is no loss.
            self.redis.xtrim(self.stream, minid=needed, approximate=False)
        if needed and (length := self.redis.xlen(self.stream)) > self.hard_maxlen:
            self._drop(self.hard_maxlen, length)

    def _drop(self, keep: int, length: int) -> None:
        logger.error(
            "EVENTS DROPPED: the detector is not keeping up; keeping the newest %d "
            "of %d events in %s",
            keep,
            length,
            self.stream,
        )
        self.redis.xtrim(self.stream, maxlen=keep, approximate=False)
        self._lost("the detector did not keep up")

    def _bytes(self) -> int:
        return self.redis.memory_usage(self.stream, samples=0) or 0

    def _needed(self) -> str | None:
        """The oldest event that some reader has not finished with, or the last one
        that all have. None if there is no reader yet.

        Not a count: after a crash, what a reader took and did not finish is older
        than much of what it has done since.
        """
        ids = [
            # The reader may finish the last of them between these two questions.
            (
                group["pending"]
                and self.redis.xpending(self.stream, group["name"])["min"]
            )
            or group["last-delivered-id"]
            for group in self.redis.xinfo_groups(self.stream)
        ]
        return min(ids, key=_id_key) if ids else None

    def feed_lines(self, lines: Iterable[str]) -> int:
        count = size = 0
        ready: list[dict[str, str]] = []
        for group in _group_by_serial(lines):
            if group[0].startswith("type=SENTINEL_LOST "):
                logger.error("EVENTS MISSED: the sensor could not keep up")
                self._lost("the sensor could not keep up")
                continue
            try:
                event = parse_event(group)
            except Exception as exc:  # noqa: BLE001 - must not stop the rest
                logger.warning("Skipping unreadable audit event: %r", exc)
                continue
            if event is None:
                continue
            count += 1
            ready.append(_fields(event))
            size += _size(ready[-1])
            if len(ready) >= _TOGETHER or size >= _TOGETHER_BYTES:
                self._emit_all(ready)
                ready, size = [], 0
        if ready:
            self._emit_all(ready)
        return count

    def tail(self, path: str = "/var/log/audit/audit.log", poll: float = 0.5) -> None:
        """Follow ``path`` until it rotates, then return so the caller starts over.

        Begins where the last run stopped, in a rotated file if need be, so that
        nothing done while the collector was down goes unseen. An event may be
        repeated after a crash, but not skipped. Only the very first run starts
        at the end of the log.
        """
        files = self._files_to_read(path)
        try:
            for fh in files[:-1]:
                self._follow(fh, None, poll)
            self._follow(files[-1], path, poll)
        finally:
            for fh in files:
                fh.close()

    def _files_to_read(self, path: str) -> list[BinaryIO]:
        """Open files, oldest first, each at the first byte not yet read."""
        files = _open_log(path)
        position = self._load_position()
        if position is None:
            for fh in files[1:]:
                fh.close()
            if not self._started:
                files[0].seek(0, os.SEEK_END)
                self._started = True
                self._save_position(files[0], files[0].tell())
            return files[:1]
        self._started = True
        reached = next(
            (
                i
                for i, fh in enumerate(files)
                if _identity(fh) == position["file"]
                and os.fstat(fh.fileno()).st_size >= position["offset"]
            ),
            None,
        )
        if reached is not None:
            files[reached].seek(position["offset"])
            wanted = files[: reached + 1]
        else:
            # Everything written since, give or take: file times are coarse.
            wanted = [
                fh
                for i, fh in enumerate(files)
                if i == 0 or os.fstat(fh.fileno()).st_mtime >= position["at"] - 1
            ]
            if position["file"]:
                logger.error(
                    "EVENTS MISSED: the audit log no longer reaches back to where "
                    "the collector stopped at %s; reading all there is",
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(position["at"])),
                )
                self._lost("the audit log was overwritten before it was read")
        for fh in files:
            if fh not in wanted:
                fh.close()
        return wanted[::-1]

    def _load_position(self) -> dict | None:
        delay = 0.5
        while True:
            try:
                saved = self.redis.get(_POSITION_KEY)
                break
            except redis.exceptions.RedisError as exc:
                # Guessing "first run" here would skip everything unread.
                logger.error("Redis unavailable, retrying in %.1fs: %r", delay, exc)
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
        try:
            position = json.loads(saved) if saved else None
            if position:
                return {
                    "file": str(position["file"]),
                    "offset": int(position["offset"]),
                    "at": float(position["at"]),
                }
        except (ValueError, TypeError, KeyError):
            logger.error("Ignoring an unreadable collector position")
        return None

    def _save_position(self, fh: BinaryIO, offset: int) -> None:
        # No name yet means an empty log, so that all of it is still to be read.
        position = {"file": _identity(fh) or "", "offset": offset, "at": time.time()}
        try:
            self.redis.set(_POSITION_KEY, json.dumps(position))
        except redis.exceptions.RedisError as exc:
            logger.warning("could not save the collector position: %r", exc)

    def _follow(self, fh: BinaryIO, path: str | None, poll: float) -> None:
        """Read ``fh`` to its end, and on until ``path`` is no longer that file.

        auditd renames the live log away on rotation; holding the old file
        would read nothing forever, silently blinding the node. Without a
        ``path`` the file is an old one, and is only read to its end.
        """
        offset = fh.tell()  # of the next byte to read
        lines: list[str] = []
        starts: list[int] = []  # where each of ``lines`` begins
        partial = b""
        since: dict[str, float] = {}  # when each held event was first held

        def split() -> tuple[list[str], list[str]]:
            # Without a limit, a trickle of other events would keep one here.
            nonlocal since
            now = time.monotonic()
            waited = {s for s, at in since.items() if now - at >= _WAIT_SECONDS}
            ready, held = _split_last_event(lines, waited)
            found = (_SERIAL_RE.search(line) for line in held)
            since = {m.group(1): since.get(m.group(1), now) for m in found if m}
            return ready, held

        def flush(ready: list[str], held: list[str]) -> None:
            nonlocal lines, starts
            first_held = next(
                (i for i, ln in enumerate(lines) if held and ln is held[0]), None
            )
            if ready:
                self.feed_lines(ready)
                self._save_position(
                    fh,
                    offset - len(partial) if first_held is None else starts[first_held],
                )
            starts = [] if first_held is None else _starts_of(lines, starts, held)
            lines = held

        settled = rotated = False
        while True:
            if time.monotonic() >= self._next_beat:
                self.beat()
            chunk = fh.readline()
            if chunk:
                settled = False
                offset += len(chunk)
                partial += chunk
                if partial.endswith(b"\n"):
                    lines.append(partial.rstrip(b"\n").decode("utf-8", "replace"))
                    starts.append(offset - len(partial))
                    partial = b""
                if len(lines) >= _MAX_BUFFER and len(lines) % _MAX_BUFFER == 0:
                    # A busy host may never reach end of file.
                    flush(*split())
                continue
            # End of file. Emit what is certainly complete now; give the
            # newest event one more poll to finish arriving. Emitting it
            # early would score a command with no arguments.
            if not rotated and (path is None or _rotated(fh, path)):
                # Read once more: records may have landed in the old file
                # between our last read and the rename.
                rotated = True
                continue
            if settled or rotated:
                flush(lines, [])
            else:
                flush(*split())
            if rotated:
                return
            settled = True
            time.sleep(poll)


def _starts_of(lines: list[str], starts: list[int], held: list[str]) -> list[int]:
    """Offsets of ``held``, which is a subsequence of ``lines``."""
    wanted = {id(line) for line in held}
    return [start for line, start in zip(lines, starts) if id(line) in wanted]


def _identity(fh: BinaryIO) -> str | None:
    """Names a log file by its first record, which holds a time and a serial.

    Survives renaming, and unlike an inode number is never used again.
    """
    head = os.pread(fh.fileno(), 4096, 0)
    if b"\n" not in head and len(head) < 4096:
        return None  # its first record is not written yet
    return hashlib.sha256(head.partition(b"\n")[0]).hexdigest()


def _open_log(path: str) -> list[BinaryIO]:
    """The log and its rotated predecessors (``.1`` is the newest), newest first."""
    while True:
        files = [open(path, "rb")]
        try:
            while True:
                files.append(open(f"{path}.{len(files)}", "rb"))
        except (FileNotFoundError, PermissionError):
            pass
        if not _rotated(files[0], path):
            return files
        # Rotated while opening: one may be here twice and another not at all.
        for fh in files:
            fh.close()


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
    while True:
        try:
            collector.tail(path, poll=poll)
            logger.info("audit log rotated; reopening %s", path)
        except FileNotFoundError:
            logger.warning("%s not found; retrying in %.0fs", path, retry)
            time.sleep(retry)


if __name__ == "__main__":
    main()
