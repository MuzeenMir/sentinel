"""Rebuild process causality from exec events.

An exec event names its own pid and its parent's, nothing more. Four things
make that harder than following pointers, and each is handled explicitly:

* A process may exec several times (``sudo`` becoming ``bash``). Same node,
  another image.
* Pids are reused. A pid seen again with a different parent is a new process.
* A process that forks without exec is never reported. Its children hang off a
  *ghost* node; if the audit session identifies where it belongs the link is
  kept but marked ``inferred``.
* A file written by one tree and run by another is causal even though no
  process link exists. That is an *artifact* edge.
"""

from __future__ import annotations

import os
import re
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterator, Optional

from chains.redact import redact_args
from chains.signals import (
    INTERPRETERS,
    SHELLS,
    Signal,
    base_name,
    in_program_dir,
    one_name,
    program_name,
)
from node_scoring import unwrapped

# Anything started by these is its own story. Without this stop every process
# on the host would share one root. The name alone is not trusted: see
# Process.boundary.
_BOUNDARY = {
    "systemd", "init", "sshd", "sshd-session", "cron", "crond", "atd", "login",
    "dockerd", "containerd", "containerd-shim", "containerd-shim-runc-v2", "runc",
    "docker-init", "tini", "conmon", "tmux", "screen", "supervisord",
}  # fmt: skip
_USER_BOUNDARY = {"systemd", "tmux", "screen"}  # those that ordinary users run
_SYSTEM_PATHS = ("/usr/", "/bin/", "/sbin/", "/lib/")
_REEXEC_MAX_GAP = 600.0
# One process can exec, and so signal, without limit. Keep recent images, and
# enough signals that only repeats of a known technique are ever dropped.
_MAX_IMAGES = 10
_MAX_SIGNALS = 50
# Files a command writes come from argv, so one command could name thousands.
_MAX_WRITES = 32
_MAX_PATH = 4096
_MAX_WRITERS = 50_000
_REDIRECT = re.compile(r">{1,2}\s*[\"']?([\w./~+-]+)")


class Shared:
    """One copy of what is the same. A host runs the same few commands over and over,
    and tens of thousands of them are remembered. Starts over when full, which costs
    some copies and no meaning."""

    def __init__(self, most: int = 10_000):
        self._most = most
        self._known: dict[Any, Any] = {}
        self._safe: dict[tuple[str, ...], tuple[str, ...]] = {}

    def __call__(self, value: Any) -> Any:
        if len(self._known) >= self._most:
            self._known.clear()
        return self._known.setdefault(value, value)

    def argv(self, args: list[str]) -> tuple[str, ...]:
        """``args`` safe to show. Working that out is slow, so it is remembered for
        what came up lately, unless it is long."""
        given = tuple(args)
        if found := self._safe.get(given):
            return found
        safe = self(tuple(self(word) for word in redact_args(args)))
        if sum(map(len, given)) < 1000:
            if len(self._safe) >= self._most // 10:
                self._safe.clear()
            self._safe[given] = safe
        return safe


@dataclass(slots=True)
class Image:
    """One program a process has been, with its argv already made safe to show."""

    ts: float
    event_id: str
    name: str
    exe: str
    argv: tuple[str, ...]
    uid: Optional[int]


@dataclass(eq=False, slots=True)
class Process:
    key: str
    host: str
    pid: int
    start: float
    ppid: Optional[int] = None
    uid: Optional[int] = None
    ses: Optional[int] = None
    images: list[Image] = field(default_factory=list)
    signals: list[tuple[Signal, Image]] = field(default_factory=list)
    parent: Optional["Process"] = None
    inferred_parent: bool = False
    children: dict[str, "Process"] = field(default_factory=dict)

    @property
    def ghost(self) -> bool:
        return not self.images

    @property
    def name(self) -> str:
        return self.images[-1].name if self.images else "?"

    @property
    def boundary(self) -> bool:
        """Whether this is a service manager whose children stand alone.

        A user can name any script "tmux", which would cut their activity loose
        from what follows. So it must run as root, or really be the program: a
        script runs as its interpreter, whose file has another name.
        """
        if self.ghost or self.name not in _BOUNDARY:
            return False
        image = self.images[-1]
        if image.uid == 0:
            return True
        genuine = "/" not in image.exe or (  # sensor that does not resolve paths
            image.exe.startswith(_SYSTEM_PATHS) and base_name(image.exe) == image.name
        )
        return image.name in _USER_BOUNDARY and genuine


@dataclass(frozen=True)
class Step:
    """One signal observed on one process."""

    ts: float
    event_id: str
    proc: Process
    signal: Signal
    image: Image


@dataclass(frozen=True)
class ArtifactEdge:
    writer: Process
    runner: Process
    path: str
    written: float
    run: float


def parse_ts(value: object) -> float:
    try:
        return datetime.fromisoformat(str(value)).timestamp()
    except ValueError:
        return 0.0


def written_paths(name: str, args: list[str], cwd: Optional[str]) -> list[str]:
    """Absolute paths this command visibly creates. Best effort from argv."""
    rest = args[1:]
    found: list[str] = []
    if name in {"curl", "wget"}:
        flags = {"-o", "--output"} if name == "curl" else {"-O", "--output-document"}
        for flag, value in zip(rest, rest[1:]):
            if flag in flags or (name == "curl" and re.fullmatch(r"-[A-Za-z]+o", flag)):
                found.append(value)
        remote_name = name == "wget" and not found
        remote_name |= name == "curl" and any(
            a == "--remote-name" or re.fullmatch(r"-[A-Za-z]*O", a) for a in rest
        )
        if remote_name:
            urls = [a for a in rest if "://" in a]
            if not urls:  # http is understood
                urls = [a for a in rest if "/" in a and not a.startswith(("-", "/"))]
            found += [os.path.basename(u.split("?")[0]) for u in urls]
    elif name in {"cp", "mv", "install"}:
        names = [a for a in rest if not a.startswith("-")]
        if len(names) >= 2:
            dest = names[-1]
            found.append(dest)
            # The destination may be a directory; argv alone cannot tell.
            found += [os.path.join(dest, os.path.basename(s)) for s in names[:-1]]
    elif name == "tftp":
        given = dict(zip(rest, rest[1:]))
        found += [v for v in (given.get("-l"), given.get("-r")) if v][:1]
    elif name == "ftpget":
        found += [a for a in rest if not a.startswith("-")][1:2]
    elif name == "scp" and "-t" in rest[:-1]:
        found.append(rest[-1])
    elif name == "tee":
        found += [a for a in rest if not a.startswith("-")]
    elif name in {"gcc", "cc", "g++", "clang", "ld"}:
        found += [v for f, v in zip(rest, rest[1:]) if f == "-o"]
    elif name in SHELLS and "-c" in rest:
        found += _REDIRECT.findall(" ".join(rest))
    return [p for p in (_absolute(f, cwd) for f in found[:_MAX_WRITES]) if p]


def run_paths(exe: str, args: list[str], cwd: Optional[str]) -> list[str]:
    """Absolute paths whose *content* this exec runs."""
    candidates = [exe] + args[:1]
    # argv[0] rather than the process name: a script is named after itself.
    if args and base_name(args[0]) in INTERPRETERS and "-c" not in args:
        candidates += [a for a in args[1:] if not a.startswith("-")][:1]
    return [p for p in (_absolute(c, cwd) for c in candidates) if p]


def _absolute(path: str, cwd: Optional[str]) -> Optional[str]:
    if not path or len(path) > _MAX_PATH or path.startswith(("~", "&")):
        return None
    if not path.startswith("/"):
        # Without a working directory a relative path is ambiguous; a bare name
        # such as argv[0] "ls" is not a path at all.
        if not cwd:
            return None
        path = os.path.join(cwd, path)
    path = os.path.normpath(path)
    return None if path.startswith(("/dev/null", "/proc/")) else path


class ProcessGraph:
    def __init__(self, max_processes: int = 50_000, artifact_window: float = 86_400.0):
        self.max_processes = max_processes
        self.artifact_window = artifact_window
        self.artifacts: list[ArtifactEdge] = []
        self.suspects: dict[str, Process] = {}  # processes carrying signals
        self._shared = Shared()
        self._live: dict[tuple[str, int], Process] = {}
        self._order: deque[Process] = deque()
        self._sessions: dict[tuple[str, int], Process] = {}
        self._writers: dict[tuple[str, str], tuple[Process, float]] = {}
        self._sftp: dict[tuple[str, int], None] = {}  # logins that moved files
        # Who last ran each program that means something if it is then deleted.
        self._ran: dict[tuple[str, str], Process] = {}

    def __len__(self) -> int:
        return len(self._order)

    # --- ingest ------------------------------------------------------------

    def add(self, event_id: str, event: dict) -> Process:
        host = self._shared(str(event.get("hostname") or ""))
        pid = int(event.get("pid") or 0)
        ppid, ses = event.get("ppid"), event.get("ses")
        args = [str(a) for a in event.get("args") or []]
        plain = unwrapped(event)
        image = Image(
            ts=parse_ts(event.get("timestamp")),
            event_id=event_id,
            name=self._shared(program_name(plain)),
            exe=self._shared(str(event.get("exe") or "")[:512]),
            # Redacted once, here: argv is large, hostile and costly to scan.
            argv=self._shared.argv(args),
            uid=event.get("uid"),
        )

        proc = self._live.get((host, pid))
        if proc is None or not self._same_process(proc, ppid, ses, image.ts):
            proc = self._new(host, pid, image.ts)
        was_ghost = proc.ghost
        proc.images = [*proc.images[1 - _MAX_IMAGES :], image]
        proc.uid = event.get("uid")
        if was_ghost:
            proc.ppid, proc.ses = ppid, ses
            self._attach(proc, image.ts)

        if image.name == "sftp-server" and proc.ses is not None:
            self._sftp[(host, proc.ses)] = None
            if len(self._sftp) > _MAX_WRITERS:
                del self._sftp[next(iter(self._sftp))]
        words = [str(a) for a in plain.get("args") or []]
        self._track_files(proc, image, words, event.get("cwd"))
        self._evict()
        return proc

    def mark(self, proc: Process, signals: list[Signal]) -> None:
        """Record what the process's latest exec suggests."""
        seen = {s.technique for s, _ in proc.signals}
        for signal in signals:
            if len(proc.signals) < _MAX_SIGNALS or signal.technique not in seen:
                proc.signals.append((signal, proc.images[-1]))
        if signals:
            self.suspects[proc.key] = proc

    def remember_run(self, proc: Process, path: str) -> None:
        key = (proc.host, one_name(path))
        self._ran.pop(key, None)
        self._ran[key] = proc
        if len(self._ran) > _MAX_WRITERS:
            del self._ran[next(iter(self._ran))]

    def moved_files(self, proc: Process) -> bool:
        """Whether files were copied over sftp in the login this belongs to. Which
        ones, and in which direction, no sensor sees."""
        return proc.ses is not None and (proc.host, proc.ses) in self._sftp

    def deleted_by(self, proc: Process, event: dict) -> list[Process]:
        """Those that ran the programs which this command deletes by name."""
        if proc.name not in {"rm", "unlink", "shred"}:
            return []
        words = [str(a) for a in unwrapped(event).get("args") or []][1:]
        paths = (_absolute(w, event.get("cwd")) for w in words[:_MAX_WRITES])
        found = (self._ran.pop((proc.host, one_name(p)), None) for p in paths if p)
        return [ran for ran in found if ran is not None]

    @staticmethod
    def _same_process(
        proc: Process, ppid: Optional[int], ses: Optional[int], ts: float
    ) -> bool:
        if proc.ghost:
            return True  # first sighting of a parent we only knew by pid
        if ppid is None or proc.ses != ses:
            return False
        # ppid 1 means the original parent exited, not that this is a new pid.
        return ppid in (proc.ppid, 1) and ts - proc.images[-1].ts <= _REEXEC_MAX_GAP

    def _new(self, host: str, pid: int, ts: float) -> Process:
        proc = Process(key=f"{host}:{pid}:{ts:.3f}", host=host, pid=pid, start=ts)
        self._live[(host, pid)] = proc
        self._order.append(proc)
        return proc

    def _attach(self, proc: Process, ts: float) -> None:
        session = (proc.host, proc.ses) if proc.ses is not None else None
        anchor = self._sessions.get(session) if session else None

        if proc.ppid is not None and proc.ppid > 1:
            parent = self._live.get((proc.host, proc.ppid))
            if parent is not None and not parent.ghost and parent.ses != proc.ses:
                # Services keep their session across children, so a mismatch
                # means the pid was reused. Boundaries are where sessions start.
                parent = parent if parent.boundary else None
            if parent is None:
                parent = self._new(proc.host, proc.ppid, ts)
                parent.ses = proc.ses
                if anchor is not None:
                    self._link(parent, anchor, inferred=True)
            self._link(proc, parent, inferred=False)
        elif proc.ppid == 1 and anchor is not None:
            # Daemonised: the parent exited, but the session remembers.
            self._link(proc, anchor, inferred=True)

        if session and anchor is None:
            self._sessions[session] = proc

    @staticmethod
    def _link(child: Process, parent: Process, inferred: bool) -> None:
        node: Optional[Process] = parent
        while node is not None:
            if node is child:
                return  # would close a loop; keep the older knowledge
            node = node.parent
        if child.parent is not None:
            child.parent.children.pop(child.key, None)
        child.parent, child.inferred_parent = parent, inferred
        parent.children[child.key] = child

    def _track_files(
        self, proc: Process, image: Image, args: list[str], cwd: Optional[str]
    ) -> None:
        if in_program_dir(image.exe):
            self.remember_run(proc, image.exe)
        for path in run_paths(image.exe, args, cwd):
            hit = self._writers.get((proc.host, path))
            if hit is None:
                continue
            writer, written = hit
            if writer is proc or image.ts - written > self.artifact_window:
                continue
            self.artifacts.append(ArtifactEdge(writer, proc, path, written, image.ts))
            break
        for path in written_paths(image.name, args, cwd):
            # Reinsert so that iteration order is oldest write first.
            self._writers.pop((proc.host, path), None)
            self._writers[(proc.host, path)] = (proc, image.ts)
        while len(self._writers) > _MAX_WRITERS:
            del self._writers[next(iter(self._writers))]

    # --- queries -----------------------------------------------------------

    @staticmethod
    def ancestry(proc: Process) -> Iterator[Process]:
        """``proc`` and its ancestors, stopping below any service manager."""
        node: Optional[Process] = proc
        while node is not None:
            yield node
            node = node.parent
            if node is not None and node.boundary:
                return

    def root(self, proc: Process) -> Process:
        *_, last = self.ancestry(proc)
        return last

    # --- memory bound ------------------------------------------------------

    def _evict(self) -> None:
        if len(self._order) <= self.max_processes:
            return
        # Drop the oldest tenth in one pass so the cost is amortised. Suspects
        # and their ancestors carry chain evidence and outlive ordinary noise.
        keep = {
            id(a)
            for s in list(self.suspects.values())[-self.max_processes // 4 :]
            for a in self.ancestry(s)
        }
        budget = self.max_processes // 10
        kept: deque[Process] = deque()
        dropped: set[int] = set()
        while self._order and len(dropped) < budget:
            proc = self._order.popleft()
            if id(proc) in keep:
                kept.append(proc)
                continue
            dropped.add(id(proc))
            self._forget(proc)
        self._order.extendleft(reversed(kept))
        self.artifacts = [
            e
            for e in self.artifacts
            if id(e.writer) not in dropped and id(e.runner) not in dropped
        ]
        self._writers = {
            k: v for k, v in self._writers.items() if id(v[0]) not in dropped
        }
        self._ran = {k: v for k, v in self._ran.items() if id(v) not in dropped}
        self._sessions = {
            k: v for k, v in self._sessions.items() if id(v) not in dropped
        }

    def _forget(self, proc: Process) -> None:
        if proc.parent is not None:
            proc.parent.children.pop(proc.key, None)
        for child in proc.children.values():
            child.parent = None
        self.suspects.pop(proc.key, None)
        if self._live.get((proc.host, proc.pid)) is proc:
            del self._live[(proc.host, proc.pid)]
