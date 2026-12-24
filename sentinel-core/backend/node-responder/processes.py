"""Freeze and thaw a process tree on the host.

Freezing sends SIGSTOP, which cannot be caught or ignored. Nothing is lost:
memory, open files and connections stay as they are until SIGCONT. That is what
makes it safe to offer as a first response to something only suspected.
"""

from __future__ import annotations

import os
import signal
import time
from dataclasses import dataclass

# A process that existed when it was observed cannot have started later. The
# slack covers the wall clock being corrected in between, which WSL2 does by
# several seconds. That is only safe where pids cannot come round again so soon:
# four million forks in 30 seconds is out of reach, the old limit of 32768 is not.
_CLOCK_SLACK = 30.0
_CLOCK_SLACK_SMALL_PID_SPACE = 2.0
_LARGE_PID_SPACE = 4_194_304
_MAX_PROCESSES = 5000
_MAX_ROUNDS = 50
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

    def _working_thread(self, pid: int) -> str | None:
        """The /proc directory of a thread of ``pid`` that has not ended.

        A process whose first thread ended looks like a zombie, with no
        executable or mounts, for as long as its other threads keep working.
        """
        try:
            threads = os.listdir(os.path.join(self.root, str(pid), "task"))
        except OSError:
            return None
        for thread in threads:
            directory = os.path.join(str(pid), "task", thread)
            fields = self._stat(directory)
            if fields is not None and fields[0] not in "ZX":
                return directory
        return None

    def _directory(self, pid: int) -> str:
        fields = self._stat(str(pid))
        if fields is not None and fields[0] in "ZX":
            return self._working_thread(pid) or str(pid)
        return str(pid)

    def get(self, pid: int) -> Proc | None:
        fields = self._stat(str(pid))
        if fields is None:
            return None
        state = fields[0]
        if state in "ZX" and (thread := self._working_thread(pid)):
            state = (self._stat(thread) or fields)[0]
        return Proc(pid, int(fields[1]), state, int(fields[19]))

    def all(self) -> dict[int, Proc]:
        pids = (int(name) for name in os.listdir(self.root) if name.isdigit())
        found = (self.get(pid) for pid in pids)
        return {p.pid: p for p in found if p is not None}

    def _link(self, pid: int, *parts: str) -> str:
        try:
            return os.readlink(os.path.join(self.root, self._directory(pid), *parts))
        except OSError:
            return ""

    def executable(self, pid: int) -> str:
        """Path of the running program. An upgrade replaces the file under a
        running service, which the kernel reports as "(deleted)"."""
        return self._link(pid, "exe").removesuffix(" (deleted)")

    def runs_as_host_root(self, pid: int) -> bool:
        try:
            is_root = os.stat(os.path.join(self.root, str(pid))).st_uid == 0
        except OSError:
            return False
        return is_root and self._link(pid, "ns", "pid") == self._link(1, "ns", "pid")

    def is_sentinel(self, pid: int) -> bool:
        """Whether this process belongs to a service that undoing depends on."""
        ours = _shared_mounts(self._read_or_empty("self", "mountinfo"))
        theirs = _shared_mounts(self._read_or_empty(self._directory(pid), "mountinfo"))
        return bool(ours & theirs)

    def _read_or_empty(self, *parts: str) -> str:
        try:
            return self._read(*parts)
        except OSError:
            return ""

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
    def __init__(self, table: ProcessTable | None = None):
        self.table = table or ProcessTable()

    def freeze(self, pid: int, seen_at: float) -> dict:
        """Stop ``pid`` and everything under it.

        ``seen_at`` is when the sensor saw this pid run something. If the
        process now holding the pid started after that, the one we have evidence
        about is gone and its number was reused.
        """
        target = self.table.get(pid)
        if target is None or target.state in "ZX":
            raise Refused("the process has already exited")
        if self.table.started_at(target) > seen_at + self.table.clock_slack():
            raise Refused("the process has exited and its pid was reused")

        stopped: list[Proc] = []
        known: set[tuple[int, int]] = set()
        try:
            # A stopped process cannot fork, so repeating until nothing new
            # appears catches children started while we were working.
            for _ in range(_MAX_ROUNDS):
                members = [
                    p
                    for p in tree(self.table.all(), pid)
                    if (p.pid, p.ticks) not in known
                ]
                if not members:
                    break
                self._check(members, len(known))
                for proc in members:
                    known.add((proc.pid, proc.ticks))
                    # Leave out what someone already paused: thawing later
                    # must not resume a job they stopped on purpose.
                    if proc.state not in "TtZX" and self._signal(proc, signal.SIGSTOP):
                        stopped.append(proc)
            else:
                raise Refused("the process tree keeps growing")
        except BaseException:
            for proc in stopped:
                self._signal(proc, signal.SIGCONT)
            raise
        if not stopped:
            raise Refused("nothing was running to freeze")
        return {
            "boot_id": self.table.boot_id(),
            "processes": [[p.pid, p.ticks] for p in stopped],
        }

    def thaw(self, processes: list[list[int]], boot_id: str) -> dict:
        """Resume exactly what ``freeze`` stopped. Safe to repeat."""
        if boot_id != self.table.boot_id():
            return {"resumed": 0, "gone": len(processes)}  # nothing survives a reboot
        resumed = 0
        # Children first, so a parent does not wake to find them missing.
        for pid, ticks in reversed(processes):
            proc = self.table.get(int(pid))
            if proc is not None and proc.ticks == int(ticks):
                resumed += self._signal(proc, signal.SIGCONT)
        return {"resumed": resumed, "gone": len(processes) - resumed}

    def _check(self, members: list[Proc], already: int) -> None:
        if len(members) + already > _MAX_PROCESSES:
            raise Refused("the process tree is too large")
        ours = self._own_ancestry()
        for proc in members:
            if proc.pid <= 2 or proc.ppid == 2:
                raise Refused("the kernel and init cannot be frozen")
            if proc.pid in ours:
                raise Refused("this would freeze Sentinel itself")
            executable = self.table.executable(proc.pid)
            if not executable and self._alive(proc):
                raise Refused(f"pid {proc.pid} cannot be identified")
            if executable in _PROTECTED and self.table.runs_as_host_root(proc.pid):
                raise Refused(
                    f"this would freeze {executable}, which the host depends on"
                )
            if self.table.is_sentinel(proc.pid):
                raise Refused("this would freeze Sentinel itself")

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
            proc = self.table.get(pid)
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
            current = self.table.get(proc.pid)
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
