"""Freeze and thaw a process tree on the host.

Freezing sends SIGSTOP, which cannot be caught or ignored. Nothing is lost:
memory, open files and connections stay as they are until SIGCONT. That is what
makes it safe to offer as a first response to something only suspected.
"""

from __future__ import annotations

import json
import math
import os
import signal
import time
from dataclasses import dataclass, replace
from typing import Callable, Container

# A process that existed when it was observed cannot have started later. The
# slack covers the wall clock being corrected in between, which WSL2 does by
# several seconds. That is only safe where pids cannot come round again so soon:
# four million forks in 30 seconds is out of reach, the old limit of 32768 is not.
_CLOCK_SLACK = 30.0
_CLOCK_SLACK_SMALL_PID_SPACE = 2.0
_LARGE_PID_SPACE = 4_194_304
_MAX_PROCESSES = 5000
_THREAD_TRIES = 20
# For a whole freeze. Well inside the time a caller waits for an answer.
_STOP_TIMEOUT = 5.0
SOCKET_DIRECTORY = "/run/sentinel"
# An empty volume mounted into the services that hold what is needed to undo an
# action. Only root can add a mount, so unlike a name it cannot be claimed.
MARKER_DIRECTORY = "/run/sentinel-protected"

# Stopping any of these would take the host, or this product, down with it. They
# only count when they run as root in the host's own pid namespace: otherwise
# any user could keep a copy of sshd running in a tree to make it unfreezable.
_PROTECTED = {
    "/usr/lib/systemd/systemd",
    "/lib/systemd/systemd",
    "/sbin/init",
    "/usr/bin/dockerd",
    "/usr/bin/containerd",
    "/usr/bin/containerd-shim-runc-v2",
    "/usr/sbin/sshd",
    "/usr/sbin/auditd",
}


# What is frozen, by the id its caller gave each freeze. Kept beside the socket
# so that it outlives this service. The directory belongs to root.
JOURNAL = os.path.join(SOCKET_DIRECTORY, "frozen.json")


class Refused(ValueError):
    """The request is understood and will not be carried out."""


@dataclass(frozen=True)
class Proc:
    pid: int
    ppid: int
    state: str
    ticks: int  # start time since boot; with the pid it identifies a process


class ProcessTable:
    def __init__(self, root: str = "/proc"):
        self.root = root
        self.deadline = math.inf  # after which nothing more is looked up

    def late(self) -> bool:
        return time.monotonic() > self.deadline

    def _read(self, *parts: str) -> str:
        with open(
            os.path.join(self.root, *parts), encoding="utf-8", errors="replace"
        ) as f:
            return f.read()

    def _stat(self, directory: str) -> list[str] | None:
        """The fields after the name, or None if it has gone."""
        try:
            stat = self._read(directory, "stat")
        except OSError:
            return None
        # The name is in parentheses and may itself contain spaces and ")".
        return stat[stat.rindex(")") + 2 :].split()

    def look(self, pid: int) -> Proc | None:
        """``pid`` as its first thread shows it, which is enough to place it."""
        fields = self._stat(str(pid))
        if fields is None:
            return None
        return Proc(pid, int(fields[1]), fields[0], int(fields[19]))

    def get(self, pid: int) -> Proc | None:
        """``pid`` with the state of all its threads."""
        proc = self.look(pid)
        return proc and replace(proc, state=self.state(pid))

    def _threads(self, pid: int) -> list[str]:
        """The /proc directories of the threads of ``pid``."""
        try:
            threads = os.listdir(os.path.join(self.root, str(pid), "task"))
        except OSError:
            return []
        return [os.path.join(str(pid), "task", thread) for thread in sorted(threads)]

    def state(self, pid: int) -> str:
        """Say "T" if every thread is stopped, "Z" if every thread has ended,
        "?" if there was no time to tell, and otherwise that of a thread which is
        neither.

        The first thread says little: it may have ended while others work. A
        list of threads is out of date once read, so it only counts as all of
        them if nothing changed in the meantime.
        """
        for _ in range(_THREAD_TRIES):
            threads = self._threads(pid)
            seen = set()
            for thread in threads:
                if self.late():
                    return "?"
                state = (self._stat(thread) or "?")[0]
                if state not in "TtZX?":
                    return state
                seen.add(state)
            if self.late():
                return "?"
            if "?" not in seen and self._threads(pid) == threads:
                return "t" if "t" in seen else "T" if "T" in seen else "Z"
        return "R"  # something keeps starting them

    def _ask(self, pid: int, read: Callable[[str], str]) -> str | None:
        """``read`` from the first thread of ``pid`` that can answer.

        One that has ended has no executable, namespaces or mounts. None means
        that the process has gone, or that its threads changed too fast.
        """
        asked = self.look(pid)
        for _ in range(_THREAD_TRIES):
            # The threads are only listed if the first has no answer.
            for directories in (lambda: [str(pid)], lambda: self._threads(pid)):
                for directory in directories():
                    try:
                        return read(directory)
                    except OSError:
                        continue
            now = self.look(pid)
            gone = asked is None or now is None or now.ticks != asked.ticks
            if gone or self.late():
                break
        return None

    def _link(self, pid: int, *parts: str) -> str:
        return (
            self._ask(pid, lambda d: os.readlink(os.path.join(self.root, d, *parts)))
            or ""
        )

    def all(self) -> dict[int, Proc]:
        pids = (int(name) for name in os.listdir(self.root) if name.isdigit())
        found = (self.look(pid) for pid in pids)
        return {p.pid: p for p in found if p is not None}

    def executable(self, pid: int) -> str:
        """Path of the running program. An upgrade replaces the file under a
        running service, which the kernel reports as "(deleted)"."""
        return self._link(pid, "exe").removesuffix(" (deleted)")

    def runs_as_host_root(self, pid: int) -> bool:
        """Also true if its namespace cannot be read, to be on the safe side."""
        try:
            is_root = os.stat(os.path.join(self.root, str(pid))).st_uid == 0
        except OSError:
            return False
        return is_root and self._link(pid, "ns", "pid") in (
            "",
            self._link(1, "ns", "pid"),
        )

    def is_sentinel(self, pid: int) -> bool | None:
        """Whether this process belongs to a service that undoing depends on.
        None if that cannot be told."""
        theirs = self._ask(pid, lambda d: self._read(d, "mountinfo"))
        if theirs is None:
            return None
        ours = _shared_mounts(self._read("self", "mountinfo"))
        return bool(ours & _shared_mounts(theirs))

    def tracers(self, pid: int) -> set[int]:
        """The processes that trace a thread of ``pid``."""
        found = set()
        for thread in self._threads(pid):
            tracer = self._status(thread, "TracerPid")
            if tracer:  # a thread, whose process is what we know it by
                found.add(self._status(str(tracer), "Tgid") or tracer)
        return found

    def _status(self, directory: str, name: str) -> int:
        try:
            for line in self._read(directory, "status").splitlines():
                if line.startswith(name + ":"):
                    return int(line.split()[1])
        except OSError:
            pass
        return 0

    def started_at(self, proc: Proc) -> float:
        for line in self._read("stat").splitlines():
            if line.startswith("btime "):
                return int(line.split()[1]) + proc.ticks / os.sysconf("SC_CLK_TCK")
        raise RuntimeError("no boot time in /proc/stat")

    def clock_slack(self) -> float:
        largest = int(self._read("sys", "kernel", "pid_max"))
        if largest >= _LARGE_PID_SPACE:
            return _CLOCK_SLACK
        return _CLOCK_SLACK_SMALL_PID_SPACE

    def boot_id(self) -> str:
        return self._read("sys", "kernel", "random", "boot_id").strip()


def _shared_mounts(mountinfo: str) -> set[tuple[str, str]]:
    """(device, directory within it) of each volume that marks our services."""
    rows = (line.split() for line in mountinfo.splitlines())
    return {
        (row[2], row[3])
        for row in rows
        if len(row) > 4 and row[4] in (SOCKET_DIRECTORY, MARKER_DIRECTORY)
    }


def _identities(held: dict[str, list[list[int]]]) -> set[tuple[int, int]]:
    return {(pid, ticks) for frozen in held.values() for pid, ticks in frozen}


def tree(table: dict[int, Proc], root: int) -> list[Proc]:
    children: dict[int, list[Proc]] = {}
    for proc in table.values():
        children.setdefault(proc.ppid, []).append(proc)
    out, queue = [], [table[root]] if root in table else []
    while queue:
        proc = queue.pop()
        out.append(proc)
        queue += children.get(proc.pid, [])
    return out


class ProcessControl:
    def __init__(self, table: ProcessTable | None = None, journal: str = JOURNAL):
        self.table = table or ProcessTable()
        self.journal = journal

    def freeze(self, pid: int, seen_at: float, freeze_id: str) -> dict:
        """Stop ``pid`` and everything under it.

        ``seen_at`` is when the sensor saw this pid run something. If the
        process now holding the pid started after that, the one we have evidence
        about is gone and its number was reused.

        ``freeze_id`` is enough to undo this, even if nobody hears the answer.

        What does not stop in time is listed as ``not_stopped``. The rest stays
        frozen all the same, or one stubborn process could free the others.
        """
        self.table.deadline = time.monotonic() + _STOP_TIMEOUT
        try:
            return self._freeze(pid, seen_at, freeze_id)
        finally:
            self.table.deadline = math.inf

    def _freeze(self, pid: int, seen_at: float, freeze_id: str) -> dict:
        target = self.table.get(pid)
        if target is None or target.state in "ZX":
            raise Refused("the process has already exited")
        if self.table.started_at(target) > seen_at + self.table.clock_slack():
            raise Refused("the process has exited and its pid was reused")
        held = self._held()
        if not freeze_id or freeze_id in held:
            raise Refused("a freeze needs an id that is not in use")
        elsewhere = _identities(held)

        known: set[tuple[int, int]] = set()
        unclear: list[Proc] = []
        ours: dict[tuple[int, int], bool] = {}  # and whether we saw it running
        still: set[tuple[int, int]] = set()  # stopped or ended when last seen

        def stop(procs: list[Proc], running: bool = True) -> None:
            new = [p for p in procs if (p.pid, p.ticks) not in ours]
            if new:
                # Written down before the first signal, or a crash between the
                # two would leave processes frozen for good.
                held.setdefault(freeze_id, []).extend([p.pid, p.ticks] for p in new)
                self._hold(held)
                ours.update({(p.pid, p.ticks): running for p in new})
            if running:
                still.difference_update((p.pid, p.ticks) for p in procs)
                for proc in procs:
                    self._signal(proc, signal.SIGSTOP)

        try:
            # A stopped process cannot start another. So once a whole pass finds
            # everything still, and the tree unchanged after it, that is all.
            while True:
                members = tree(self.table.all(), pid)
                if not members or members[0].ticks != target.ticks:
                    raise Refused("the process has exited")
                new = [p for p in members if (p.pid, p.ticks) not in known]
                if ours and len(known) + len(new) > _MAX_PROCESSES:
                    break  # it is forking to get away; keep what there is
                unidentified = self._check(new, len(known))
                if self.table.late():
                    break
                known |= {(p.pid, p.ticks) for p in new}
                unclear += unidentified

                # Whatever is plainly running is stopped before the closer look
                # at the others, which may take a while.
                running = [p for p in members if p.state not in "TtZX"]
                stop(running)
                awake = []
                for proc in members:
                    if proc.state not in "TtZX":
                        continue
                    key = (proc.pid, proc.ticks)
                    state = self.table.state(proc.pid)
                    if state == "Z" and proc is members[0]:
                        raise Refused("the process has exited")
                    if state in "TZ" or (state == "t" and self._held_still(proc, ours)):
                        still.add(key)
                        # What another freeze stopped is ours as well, so that
                        # it stays frozen when that one ends. What someone else
                        # paused is not: thawing must not resume it.
                        if state == "T" and key in elsewhere:
                            stop([proc], running=False)
                    elif state != "?":
                        awake.append(proc)
                stop(awake)
                if self.table.late():
                    break
                if not running and not awake:
                    if tree(self.table.all(), pid) == members:
                        break
                    continue
                time.sleep(0.002)

            self.table.deadline = math.inf
            for proc in unclear:
                # It holds still now, so there is no excuse left.
                if (
                    (proc.pid, proc.ticks) in still
                    and not self._identify(proc)
                    and self._alive(proc)
                ):
                    raise Refused(f"pid {proc.pid} cannot be identified")
            if not any(ours.values()):
                raise Refused("nothing was running to freeze")
            if not any(running and key in still for key, running in ours.items()):
                raise Refused(f"pid {pid} did not stop")
        except BaseException:
            self.table.deadline = math.inf
            self.thaw(freeze_id=freeze_id)
            raise
        return {
            "boot_id": self.table.boot_id(),
            "processes": [list(key) for key in ours],
            "freeze_id": freeze_id,
            "not_stopped": sorted(
                p.pid for p in members if (p.pid, p.ticks) not in still
            )[:_MAX_PROCESSES],
        }

    def _held_still(self, proc: Proc, ours: Container[tuple[int, int]]) -> bool:
        """Whether a traced process is stopped by a tracer that is frozen too.
        Otherwise it moves again as soon as the tracer says so."""
        if (proc.pid, proc.ticks) not in ours:
            return False
        tracers = [self.table.look(pid) for pid in self.table.tracers(proc.pid)]
        return bool(tracers) and all(
            tracer is not None and (tracer.pid, tracer.ticks) in ours
            for tracer in tracers
        )

    def thaw(
        self,
        processes: list[list[int]] | None = None,
        boot_id: str = "",
        freeze_id: str = "",
    ) -> dict:
        """Resume what a freeze stopped, unless another still covers it.

        Safe to repeat. The id is enough. The list is for a freeze that is not
        in the journal, such as one made before there was a journal.
        """
        held = self._held()
        mine = held.pop(freeze_id, None)
        recorded = mine is not None
        if mine is None:
            mine = processes or []
            if boot_id != self.table.boot_id():
                return {"resumed": 0, "gone": len(mine)}  # none survive a reboot
        elsewhere = _identities(held)
        resumed = kept = 0
        # Children first, so a parent does not wake to find them missing.
        for pid, ticks in reversed(mine):
            if (int(pid), int(ticks)) in elsewhere:
                kept += 1
                continue
            proc = self.table.look(int(pid))
            if proc is not None and proc.ticks == int(ticks):
                resumed += self._signal(proc, signal.SIGCONT)
        if recorded:
            self._hold(held)
        return {"resumed": resumed, "gone": len(mine) - resumed - kept}

    def _held(self) -> dict[str, list[list[int]]]:
        """Every freeze in force since this boot."""
        try:
            with open(self.journal, encoding="utf-8") as f:
                journal = json.load(f)
        except FileNotFoundError:
            return {}
        return journal["held"] if journal["boot_id"] == self.table.boot_id() else {}

    def _hold(self, held: dict[str, list[list[int]]]) -> None:
        """Replace the journal in one step, so a crash cannot leave half of it."""
        partial = self.journal + ".new"
        with open(partial, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)
            json.dump({"boot_id": self.table.boot_id(), "held": held}, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(partial, self.journal)

    def _check(self, members: list[Proc], already: int) -> list[Proc]:
        """Refuse what must not be frozen. Returns what could not be told yet."""
        if len(members) + already > _MAX_PROCESSES:
            raise Refused("the process tree is too large")
        ours = self._own_ancestry()
        for proc in members:
            if proc.pid <= 2 or proc.ppid == 2:
                raise Refused("the kernel and init cannot be frozen")
            if proc.pid in ours:
                raise Refused("this would freeze Sentinel itself")
        return [proc for proc in members if not self._identify(proc)]

    def _identify(self, proc: Proc) -> bool:
        """False if it cannot be told what this is."""
        executable = self.table.executable(proc.pid)
        if executable in _PROTECTED and self.table.runs_as_host_root(proc.pid):
            raise Refused(f"this would freeze {executable}, which the host depends on")
        sentinel = self.table.is_sentinel(proc.pid)
        if sentinel:
            raise Refused("this would freeze Sentinel itself")
        return bool(executable) and sentinel is not None

    def _alive(self, proc: Proc) -> bool:
        current = self.table.get(proc.pid)
        return (
            current is not None
            and current.ticks == proc.ticks
            and current.state not in "ZX"
        )

    def _own_ancestry(self) -> set[int]:
        out: set[int] = set()
        pid = os.getpid()
        while pid > 0 and pid not in out:
            out.add(pid)
            proc = self.table.look(pid)
            pid = proc.ppid if proc else 0
        return out

    def _signal(self, proc: Proc, number: int) -> bool:
        """Signal ``proc`` only if the pid still belongs to it."""
        try:
            handle = os.pidfd_open(proc.pid)
        except ProcessLookupError:
            return False
        try:
            # The descriptor pins the process, so this check cannot go stale.
            current = self.table.look(proc.pid)
            if current is None or current.ticks != proc.ticks:
                return False
            signal.pidfd_send_signal(handle, number)
            return True
        except ProcessLookupError:
            return False
        finally:
            os.close(handle)


def wait_stopped(table: ProcessTable, pid: int, timeout: float = 2.0) -> bool:
    """Whether ``pid`` stops, or ends first. The signal is asynchronous."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        proc = table.get(pid)
        if proc is None or proc.state in "TtZX":
            return True
        time.sleep(0.01)
    return False
