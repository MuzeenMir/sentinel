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
_MAX_MOUNTINFO = 1_000_000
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

    def _read(self, *parts: str, limit: int = -1) -> str:
        with open(
            os.path.join(self.root, *parts), encoding="utf-8", errors="replace"
        ) as f:
            return f.read(limit)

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

    def name(self, pid: int) -> str:
        """What ``pid`` calls itself. It can choose that, so it is only for show."""
        try:
            name = self._read(str(pid), "comm").strip()
        except OSError:
            return "?"
        return "".join(c if c.isprintable() else "?" for c in name) or "?"

    def owner(self, pid: int) -> int:
        return os.stat(os.path.join(self.root, str(pid))).st_uid

    def network(self, pid: int) -> str:
        return self._link(pid, "ns", "net")

    def sockets(self, pid: int, kind: str, limit: int) -> str:
        """The kernel's list of sockets in the network of ``pid``."""
        return self._read(str(pid), "net", kind, limit=limit)

    def socket_inodes(self, pid: int) -> set[str]:
        """The sockets ``pid`` has open. Refused for processes of other users."""
        directory = os.path.join(self.root, str(pid), "fd")
        found = set()
        for number in os.listdir(directory):
            try:
                target = os.readlink(os.path.join(directory, number))
            except OSError:
                continue  # closed meanwhile
            if target.startswith("socket:["):
                found.add(target[8:-1])
        return found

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

    def is_sentinel(self, pid: int, own_mounts: set[tuple[str, str]]) -> bool:
        """Whether this process certainly belongs to a service that undoing
        depends on. Those have few mounts. Anyone can create very many."""
        mounts = self._ask(pid, self._mounts)
        return bool(mounts and own_mounts & _shared_mounts(mounts))

    def own_mounts(self) -> set[tuple[str, str]]:
        return _shared_mounts(self._mounts("self"))

    def _mounts(self, directory: str) -> str:
        """The mounts, or nothing if there are more than we care to read."""
        text = self._read(directory, "mountinfo", limit=_MAX_MOUNTINFO + 1)
        return "" if len(text) > _MAX_MOUNTINFO else text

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


def tree(table: dict[int, Proc], *roots: int) -> list[Proc]:
    """The ``roots`` that exist and everything under them, each once."""
    children: dict[int, list[Proc]] = {}
    for proc in table.values():
        children.setdefault(proc.ppid, []).append(proc)
    out: dict[int, Proc] = {}
    queue = [table[root] for root in reversed(roots) if root in table]
    while queue:
        proc = queue.pop()
        if proc.pid not in out:
            out[proc.pid] = proc
            queue += children.get(proc.pid, [])
    return list(out.values())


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

        What is not seen to stop in time is listed as ``not_stopped``. Running
        out of time never resumes anything, or stalling would be a way out.
        """
        self.table.deadline = time.monotonic() + _STOP_TIMEOUT
        try:
            return self._freeze(pid, seen_at, freeze_id)
        finally:
            self.table.deadline = math.inf

    def _target(self, pid: int, seen_at: float) -> Proc:
        target = self.table.get(pid)
        if target is None or target.state in "ZX":
            raise Refused("the process has already exited")
        if self.table.started_at(target) > seen_at + self.table.clock_slack():
            raise Refused("the process has exited and its pid was reused")
        return target

    def would_freeze(self, pid: int, seen_at: float) -> list[Proc]:
        """What ``freeze`` would stop now. Changes nothing, and refuses the same."""
        target = self._target(pid, seen_at)
        members = [p for p in tree(self.table.all(), target.pid) if p.state not in "ZX"]
        if len(members) > _MAX_PROCESSES:
            raise Refused("the process tree is too large")
        self._check(members)
        own_mounts = self.table.own_mounts()
        for proc in members:
            if self.table.late():
                break
            if self.table.is_sentinel(proc.pid, own_mounts):
                raise Refused("this would freeze Sentinel itself")
        return members

    def _freeze(self, pid: int, seen_at: float, freeze_id: str) -> dict:
        target = self._target(pid, seen_at)
        held = self._held()
        if not freeze_id or freeze_id in held:
            raise Refused("a freeze needs an id that is not in use")
        elsewhere = _identities(held)
        own_mounts = self.table.own_mounts()

        known: dict[tuple[int, int], Proc] = {}
        ours: dict[tuple[int, int], bool] = {}  # and whether we saw it running
        seen: dict[tuple[int, int], str] = {}  # stopped or ended when last seen
        root = (target.pid, target.ticks)
        stopped: set[tuple[int, int]] = set()  # at any time
        exited = growing = complete = False
        deadline = self.table.deadline
        # Looking first must leave time for stopping. Everything is looked at
        # again, more closely, once it holds still.
        check_until = deadline - _STOP_TIMEOUT / 2

        def stop(procs: list[Proc], running: bool = True) -> None:
            new = [p for p in procs if (p.pid, p.ticks) not in ours]
            if new:
                # Written down before the first signal, or a crash between the
                # two would leave processes frozen for good.
                held.setdefault(freeze_id, []).extend([p.pid, p.ticks] for p in new)
                self._hold(held)
                ours.update({(p.pid, p.ticks): running for p in new})
            if running:
                for proc in procs:
                    seen.pop((proc.pid, proc.ticks), None)
                    self._signal(proc, signal.SIGSTOP)

        def listing() -> list[Proc]:
            # What we stopped is followed by itself too. It leaves the tree if
            # the process it was started by ends.
            table = self.table.all()
            roots = [
                pid
                for pid, ticks in (root, *ours)
                if pid in table and table[pid].ticks == ticks
            ]
            found = tree(table, *roots)
            return [p for p in found if not growing or (p.pid, p.ticks) in known]

        try:
            # A stopped process cannot start another. So once a whole pass finds
            # everything still, and the tree unchanged after it, that is all.
            while True:
                members = listing()
                new = [p for p in members if (p.pid, p.ticks) not in known]
                if sum(p.state not in "ZX" for p in members) > _MAX_PROCESSES:
                    if not ours:
                        raise Refused("the process tree is too large")
                    growing = True  # stop these, and look for no more
                self.table.deadline = check_until
                self._check(new)
                self.table.deadline = deadline
                known |= {(p.pid, p.ticks): p for p in new}

                # Whatever is plainly running is stopped before the closer look
                # at the others, which may take a while.
                running = [p for p in members if p.state not in "TtZX"]
                stop(running)
                awake = []
                unsure = False
                for proc in members:
                    if proc.state not in "TtZX":
                        continue
                    key = (proc.pid, proc.ticks)
                    state = self.table.state(proc.pid)
                    if state in "TZ" or (state == "t" and self._held_still(proc, ours)):
                        seen[key] = state
                        if state != "Z":
                            stopped.add(key)
                        # What another freeze stopped is ours as well, so that
                        # it stays frozen when that one ends. What someone else
                        # paused is not: thawing must not resume it.
                        if state == "T" and key in elsewhere:
                            stop([proc], running=False)
                    elif state != "?" or (proc.state != "T" and key not in seen):
                        awake.append(proc)
                    else:
                        unsure = True
                stop(awake)

                exited = exited or seen.get(root) == "Z" or self._gone(root)
                if exited and not ours:
                    raise Refused("the process has exited")
                if not (running or awake or unsure):
                    if growing or listing() == members:
                        complete = True
                        break
                if self.table.late():
                    # New ones after the first pass were started meanwhile.
                    growing = growing or 0 < len(new) < len(known)
                    break
                time.sleep(0.002)

            # Only a positive match lets anything go again. What cannot be told,
            # or was not reached in time, stays as it is.
            self.table.deadline = time.monotonic() + _STOP_TIMEOUT / 2
            for proc in known.values():
                if self.table.late():
                    break
                self._refuse_protected(proc)
                if self.table.is_sentinel(proc.pid, own_mounts):
                    raise Refused("this would freeze Sentinel itself")

            def ended(key: tuple[int, int]) -> bool:
                return seen.get(key) == "Z" or self._gone(key)

            if not any(ours.values()):
                raise Refused("nothing was running to freeze")
            if exited and all(ended(key) for key in ours):
                raise Refused("the process has exited")
            # Whatever ended while we worked may have started something first,
            # and that has left the tree.
            exited = exited or any(
                proc.state not in "ZX" and key not in stopped and ended(key)
                for key, proc in known.items()
            )
            not_stopped = sorted(
                key[0]
                for key in ((p.pid, p.ticks) for p in members)
                if key not in seen and not ended(key)
            )
        except BaseException:
            self.table.deadline = math.inf
            self.thaw(freeze_id=freeze_id)
            raise
        # Why something may be running that is in neither list.
        reasons = (
            (growing, "growing"),
            (exited, "exited"),
            (not complete, "timeout"),
        )
        # The journal has every process. The answer has to fit in a message.
        return {
            "boot_id": self.table.boot_id(),
            "processes": [list(key) for key in ours][: 2 * _MAX_PROCESSES],
            "freeze_id": freeze_id,
            "not_stopped": not_stopped[:_MAX_PROCESSES],
            "incomplete": next((why for applies, why in reasons if applies), ""),
        }

    def _gone(self, key: tuple[int, int]) -> bool:
        proc = self.table.look(key[0])
        return proc is None or proc.ticks != key[1]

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

    def _check(self, members: list[Proc]) -> None:
        """Refuse what can quickly be told must not be frozen."""
        ours = self._own_ancestry()
        for proc in members:
            if proc.pid <= 2 or proc.ppid == 2:
                raise Refused("the kernel and init cannot be frozen")
            if proc.pid in ours:
                raise Refused("this would freeze Sentinel itself")
        for proc in members:
            if not self.table.late():
                self._refuse_protected(proc)

    def _refuse_protected(self, proc: Proc) -> None:
        executable = self.table.executable(proc.pid)
        if executable in _PROTECTED and self.table.runs_as_host_root(proc.pid):
            raise Refused(f"this would freeze {executable}, which the host depends on")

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
