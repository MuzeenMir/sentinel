"""Exec sensor for kernels where auditd cannot run, such as WSL2.

There the audit subsystem is compiled in but refuses to be enabled, so auditd
exits at start. This reads the same facts from the kernel with bpftrace and
writes them as auditd records. ``node_collector.py`` tails the result unchanged.

Arguments are only readable when execve is entered, and only its return tells
whether the program really started. A shell looking for a command tries every
PATH directory, so reporting entries would invent launches that never happened.
Each launch is therefore held until its return says it succeeded.
"""

from __future__ import annotations

import json
import os
import secrets
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Iterator

OUT_PATH = os.environ.get("AUDIT_LOG_PATH", "/host/audit/audit.log")
MAX_LOG_BYTES = int(os.environ.get("EXEC_TAP_MAX_LOG_BYTES", str(64 * 1024 * 1024)))
_SEP = "\x1f"
_JOIN_MAX_ARGS, _JOIN_MAX_BYTES = 16, 1000  # what bpftrace's join() keeps
_MAX_PATH = 200  # the longest string this bpftrace can take; 64 unless told
_MAX_CMDLINE = 65_536  # so that one command cannot flush the log
_INITIAL_PID_NAMESPACE = 4026531836  # fixed by the kernel

# Strings from the process come last in each message, and bpftrace emits every
# message as one JSON record, so no argument can pass for a field or a record.
#
# The scheduler reports every success, whoever started what. The syscall
# tracepoints do not: they are silent while a process is a 32-bit one, on entry or
# on return. They add the arguments, and say when a launch failed.
_PROBE = r"""
tracepoint:syscalls:sys_enter_execve, tracepoint:syscalls:sys_enter_execveat {
  printf("E %%d %%s", tid, str(args->filename)); join(args->argv, "\x1f");
}
tracepoint:sched:sched_process_exec {
  // The thread that asked; it has the pid of the whole process by now. Read once,
  // because the kernel rejects what two reads are compiled into.
  $asked = args->old_pid;
  printf("P %%d %%s", $asked, str(args->filename));
  printf("X %%d %%d %%d %%d %%d %%d %%s", $asked, 0, %(pid)s, %(ppid)s,
         curtask->sessionid, uid, comm);
}
tracepoint:syscalls:sys_exit_execve, tracepoint:syscalls:sys_exit_execveat
/args->ret != 0/ {
  printf("X %%d %%d %%d %%d %%d %%d %%s", tid, args->ret, 0, 0, 0, uid, comm);
}
"""


def probe_source(depth: int, namespace: int = 0) -> str:
    """The bpftrace program reporting pids as seen ``depth`` namespaces down.

    WSL2 runs each distribution in its own pid namespace. The kernel's global
    pids mean nothing there: every later step, above all freezing a process,
    would act on some other one. ``numbers`` is the array at the end of struct
    pid holding the pid at each depth. Anything in a sibling namespace, such as
    another WSL distribution, is reported as pid 0: its numbers overlap ours.
    """
    if depth == 0:
        return _PROBE % {"pid": "pid", "ppid": "curtask->real_parent->tgid"}

    def local(task: str) -> str:
        pid = f"{task}->group_leader->thread_pid"
        entry = (
            f"((struct upid *)((uint64){pid} + sizeof(struct pid)"
            f" + {depth} * sizeof(struct upid)))"
        )
        ours = f"{entry}->ns->ns.inum == {namespace}"
        return f"({pid}->level >= {depth} ? ({ours} ? {entry}->nr : 0) : 0)"

    return _PROBE % {"pid": local("curtask"), "ppid": local("curtask->real_parent")}


@dataclass
class Launch:
    pid: int
    ppid: int
    ses: int
    uid: int
    comm: str
    exe: str
    cwd: str
    argv: list[str]
    partial: bool = False  # arguments are missing, or are the process's own word


class Proc:
    """Best effort: a short-lived process is gone by the time we look."""

    def link(self, pid: int, name: str) -> str:
        try:
            return os.readlink(f"/proc/{pid}/{name}")
        except OSError:
            return ""

    def argv(self, pid: int) -> tuple[list[str], bool]:
        """(arguments, whether some were left out)."""
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                raw = f.read(_MAX_CMDLINE + 1)
        except OSError:
            return [], False
        cut = len(raw) > _MAX_CMDLINE
        raw = raw[:_MAX_CMDLINE].removesuffix(b"\0")
        argv = [a.decode("utf-8", "surrogateescape") for a in raw.split(b"\0")]
        return argv, cut


def _size(argument: str) -> int:
    return len(argument.encode("utf-8", "surrogateescape"))


def _extends(full: list[str], seen: list[str]) -> bool:
    """Whether ``full`` could be the whole of which ``seen`` is the start."""
    return len(full) >= len(seen) and all(
        whole == part or (_size(part) >= _JOIN_MAX_BYTES and whole.startswith(part))
        for whole, part in zip(full, seen)
    )


def _may_be_cut(argv: list[str]) -> bool:
    return len(argv) >= _JOIN_MAX_ARGS or any(_size(a) >= _JOIN_MAX_BYTES for a in argv)


class Pairing:
    """Joins the entry, arguments and return of each execve."""

    def __init__(self, proc: Proc | None = None):
        self._proc = proc or Proc()
        self._entered: dict[int, tuple[str, list[str]]] = {}
        self._awaiting: int | None = None

    def feed(self, line: str) -> Launch | None:
        record = json.loads(line, strict=False)
        kind, data = record.get("type"), record.get("data")
        awaiting, self._awaiting = self._awaiting, None
        if kind == "join" and awaiting is not None:
            # Follows its entry at once, or belongs to something else.
            self._entered[awaiting] = (self._entered[awaiting][0], data.split(_SEP))
        elif kind == "printf" and data.startswith("E "):
            _, tid, path = data.split(" ", 2)
            if len(self._entered) > 10_000:  # returns lost under load
                self._entered.clear()
            self._entered[int(tid)] = (path, [])
            self._awaiting = int(tid)
        elif kind == "printf" and data.startswith("P "):
            # The kernel's own copy of the path. What was read on entry may be
            # empty, and the process could have changed it since. A launch from a
            # file descriptor has none, only a made-up name.
            _, tid, path = data.split(" ", 2)
            seen, argv = self._entered.get(int(tid), ("", []))
            made_up = path.startswith("/dev/fd/")
            self._entered[int(tid)] = (seen if made_up else path, argv)
        elif kind == "printf" and data.startswith("X "):
            return self._returned(data)
        elif kind == "lost_events":
            print(f"exec_tap: LOST EVENTS {data}", file=sys.stderr, flush=True)
        return None

    def _complete(self, pid: int, argv: list[str]) -> tuple[list[str], bool]:
        """(arguments, whether they are partial).

        Padding a command line pushes the telling part past what the kernel side
        can carry. The process's own copy may then add to what was seen at
        launch, never replace it, since the process can rewrite that copy.
        """
        if argv and not _may_be_cut(argv):
            return argv, False
        full, _ = self._proc.argv(pid)
        return (full if full and _extends(full, argv) else argv), True

    def _whole(self, path: str, pid: int, argv: list[str]) -> str:
        """``path``, completed if it was too long to be reported in full.

        A script's is found again as its first argument, or after the interpreter
        in the process's own copy.
        """
        if _size(path) < _MAX_PATH - 1:
            return path
        candidates = argv[:1] + self._proc.argv(pid)[0][1:3]
        return next((c for c in candidates if c.startswith(path)), path)

    def _returned(self, data: str) -> Launch | None:
        fields = data.split(" ", 7)
        tid, ret, pid, ppid, ses, uid = (int(f) for f in fields[1:7])
        name = fields[7] if len(fields) > 7 else ""
        path, argv = self._entered.pop(tid, ("", []))
        if ret != 0 or pid == 0:  # failed, or outside our namespace
            return None
        # An empty path is a launch from a file descriptor, which is how code
        # is run without touching disk. Report every success, even if partial.
        exe = self._proc.link(pid, "exe") or path or f"[{name}]"
        argv, partial = self._complete(pid, argv)
        argv = argv or [path or name]
        path = self._whole(path, pid, argv)
        base = os.path.basename
        # For a "#!" script the kernel runs the interpreter with the script as
        # its argument, but names the process after the script.
        if exe != path and base(path).startswith(name) and base(argv[0]) != base(exe):
            if not base(exe).startswith(name) and path not in argv[1:]:
                argv = [exe, path, *argv[1:]]
        return Launch(
            pid,
            ppid,
            ses & 0xFFFFFFFF,
            uid,
            name,
            exe,
            self._proc.link(pid, "cwd"),
            argv,
            partial,
        )


def _encode(value: str) -> str:
    """As auditd does: quoted when harmless, otherwise hexadecimal."""
    raw = value.encode("utf-8", "surrogateescape")
    if raw and all(0x21 <= b <= 0x7E and b != 0x22 for b in raw):
        return f'"{value}"'
    return raw.hex().upper() or '""'


def render(launch: Launch, serial: int, now: float) -> str:
    stamp = f"msg=audit({int(now)}.{int(now * 1000) % 1000:03d}:{serial}):"
    argv = " ".join(f"a{i}={_encode(a)}" for i, a in enumerate(launch.argv))
    lines = [
        f"type=SYSCALL {stamp} syscall=59 success=yes ppid={launch.ppid} "
        f"pid={launch.pid} uid={launch.uid} ses={launch.ses} "
        f"comm={_encode(launch.comm)} exe={_encode(launch.exe)}"
        f"{' args_partial=1' if launch.partial else ''}",
        f"type=EXECVE {stamp} argc={len(launch.argv)} {argv}",
    ]
    if launch.cwd:
        lines.append(f"type=CWD {stamp} cwd={_encode(launch.cwd)}")
    return "\n".join(lines) + "\n"


class Log:
    """Appends records, rotating like auditd so the file cannot fill the disk."""

    def __init__(self, path: str, max_bytes: int = MAX_LOG_BYTES):
        self.path, self.max_bytes = path, max_bytes
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self._open()

    def _open(self) -> None:
        # Command lines hold secrets; auditd's own log is 0600 too.
        descriptor = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._file = os.fdopen(descriptor, "ab", buffering=0)

    def write(self, text: str) -> None:
        if self._file.tell() > self.max_bytes:
            self._file.close()
            os.replace(self.path, self.path + ".1")
            self._open()
        # One write per event, so a reader never sees half of one.
        self._file.write(text.encode("utf-8", "surrogateescape"))


class Probe:  # pragma: no cover - needs bpftrace and privileges
    """A running bpftrace whose pids have been checked against a known process."""

    def __init__(self, depth: int, namespace: int):
        self._process = subprocess.Popen(
            ["bpftrace", "-f", "json", "-e", probe_source(depth, namespace)],
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            bufsize=1,
            env={**os.environ, "BPFTRACE_STRLEN": str(_MAX_PATH)},
        )

    def launches(self) -> Iterator[Launch]:
        pairing = Pairing()
        assert self._process.stdout is not None
        for line in self._process.stdout:
            try:
                launch = pairing.feed(line)
            except (ValueError, AttributeError):
                continue
            if launch is not None:
                yield launch

    def stop(self) -> None:
        self._process.terminate()
        self._process.wait()

    def sees_itself(self, timeout: float = 8.0) -> bool:
        """Start marked processes until one is reported under its real pid."""
        marker, started, done = secrets.token_hex(16), set(), threading.Event()

        def start() -> None:
            while not done.wait(0.3):
                child = subprocess.Popen(["/bin/true", marker])
                started.add(child.pid)
                child.wait()

        starter = threading.Thread(target=start, daemon=True)
        killer = threading.Timer(timeout, self._process.terminate)
        starter.start()
        killer.start()
        try:
            for launch in self.launches():
                # Someone may copy the marker from the process list, so a
                # mismatch proves nothing. Keep looking until time runs out.
                if (
                    marker in launch.argv
                    and launch.pid in started
                    and launch.ppid == os.getpid()
                ):
                    return True
            return False
        finally:
            done.set()
            killer.cancel()
            starter.join()


def open_probe() -> Probe:  # pragma: no cover - needs bpftrace and privileges
    namespace = os.stat("/proc/self/ns/pid").st_ino
    nested = namespace != _INITIAL_PID_NAMESPACE
    for depth in (1, 2, 3) if nested else (0,):
        probe = Probe(depth, namespace)
        if probe.sees_itself():
            print(
                f"exec_tap: pids verified at depth {depth}", file=sys.stderr, flush=True
            )
            return probe
        probe.stop()
    # Wrong pids are worse than none: they point containment at bystanders.
    sys.exit("exec_tap: could not verify the pids this kernel reports")


def main() -> None:  # pragma: no cover - process wiring; pieces unit-tested
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    probe, log = open_probe(), Log(OUT_PATH)
    serial = int(time.time() * 1000) % 1_000_000_000
    print(f"exec_tap: capturing launches to {OUT_PATH}", file=sys.stderr, flush=True)
    for launch in probe.launches():
        serial += 1
        log.write(render(launch, serial, time.time()))
    # Without the probe the node is blind. Exit, so the restart is visible.
    sys.exit("exec_tap: bpftrace ended")


if __name__ == "__main__":
    main()
