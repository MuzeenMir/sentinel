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
_MAX_STRING = 200  # the most this bpftrace can read at once; 64 unless told
_MAX_CMDLINE = 65_536  # so that one command cannot flush the log
_INITIAL_PID_NAMESPACE = 4026531836  # fixed by the kernel

# Everything is read once the kernel has replaced the program: its own copy of the
# arguments, complete, in the memory of the new program before that has run. So it
# makes no difference what started it, a 32-bit program, a thread or a script, and
# nobody can change it. (``exe`` is looked up afterwards.) Bytes come as hexadecimal, and bpftrace emits every message
# as one JSON record, so no argument can pass for a field or a record.
_PIECE = r"""
tracepoint:sched:sched_process_exec {
  $mm = curtask->mm;
  $size = (uint64)$mm->arg_end - (uint64)$mm->arg_start;
  if ($size > %(at)d) {
    $left = $size - %(at)d;
    printf("A %%d %(at)d %%rx", pid,
           buf(uptr($mm->arg_start + %(at)d), $left < %(most)d ? $left : %(most)d));
  }
}
"""
_PIECES = 10  # a program each, since one may only hold a few hundred bytes
_ARGUMENTS = "".join(
    _PIECE % {"at": n * _MAX_STRING, "most": _MAX_STRING} for n in range(_PIECES)
)
_ENDING = r"""
tracepoint:sched:sched_process_exec {
  printf("P %%d %%s", pid, str(args->filename));
}
tracepoint:sched:sched_process_exec {
  $mm = curtask->mm;
  printf("X %%d %%d %%d %%d %%d %%d %%s", pid,
         (uint64)$mm->arg_end - (uint64)$mm->arg_start, %(pid)s, %(ppid)s,
         curtask->sessionid, uid, comm);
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
        return _ARGUMENTS + _ENDING % {
            "pid": "pid",
            "ppid": "curtask->real_parent->tgid",
        }

    def local(task: str) -> str:
        pid = f"{task}->group_leader->thread_pid"
        entry = (
            f"((struct upid *)((uint64){pid} + sizeof(struct pid)"
            f" + {depth} * sizeof(struct upid)))"
        )
        ours = f"{entry}->ns->ns.inum == {namespace}"
        return f"({pid}->level >= {depth} ? ({ours} ? {entry}->nr : 0) : 0)"

    return _ARGUMENTS + _ENDING % {
        "pid": local("curtask"),
        "ppid": local("curtask->real_parent"),
    }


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
    launched: str = ""  # the path the kernel used; ``exe`` may be the next one already
    partial: bool = False  # arguments are missing, or are the process's own word


class Proc:
    """Best effort: a short-lived process is gone by the time we look."""

    def link(self, pid: int, name: str) -> str:
        try:
            return os.readlink(f"/proc/{pid}/{name}")
        except OSError:
            return ""

    def cmdline(self, pid: int) -> bytes:
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                return f.read(_MAX_CMDLINE)
        except OSError:
            return b""


def _split(raw: bytes) -> list[str]:
    """Arguments from how the kernel keeps them, each ended by a zero byte."""
    if not raw:
        return []
    words = raw.removesuffix(b"\0").split(b"\0")
    return [word.decode("utf-8", "surrogateescape") for word in words]


class Assembler:
    """Puts together the messages about one launch. The kernel sends them in order
    and from one processor, so those of two launches can mix but not swap."""

    def __init__(self, proc: Proc | None = None):
        self._proc = proc or Proc()
        self._begun: dict[int, tuple[bytearray, list[str]]] = {}
        self.lost = 0  # messages since last asked

    def feed(self, line: str) -> Launch | None:
        record = json.loads(line, strict=False)
        kind, data = record.get("type"), record.get("data")
        if kind == "lost_events":
            self.lost += int(data.get("events", 1)) if isinstance(data, dict) else 1
            print(f"exec_tap: LOST EVENTS {data}", file=sys.stderr, flush=True)
        if kind != "printf" or data[:2] not in ("A ", "P ", "X "):
            return None
        what, number, rest = data.split(" ", 2)
        pid = int(number)
        if what == "X":
            return self._launched(rest, *self._begun.pop(pid, (bytearray(), [])))
        if len(self._begun) > 10_000:  # their ends were lost
            self._begun.clear()
        raw, path = self._begun.setdefault(pid, (bytearray(), []))
        if what == "P":
            path.append(rest)
        else:
            at, _, text = rest.partition(" ")
            if at == "0":
                raw.clear()  # what is left of a launch whose end was lost
                path.clear()
            if int(at) == len(raw):  # otherwise a piece is missing before it
                raw += bytes.fromhex(text.replace("\\x", ""))
        return None

    def _arguments(self, pid: int, raw: bytes, size: int) -> tuple[list[str], bool]:
        """(arguments, whether they are partial).

        What did not fit is taken from the process's own copy. That may only add to
        what the kernel gave, never replace it, since a process can rewrite its copy.
        """
        if len(raw) == size:
            return _split(raw), False
        own = self._proc.cmdline(pid)
        return _split(own if own.startswith(raw) else raw), True

    def _launched(self, data: str, raw: bytes, paths: list[str]) -> Launch | None:
        fields = data.split(" ", 5)
        size, pid, ppid, ses, uid = (int(f) for f in fields[:5])
        name = fields[5] if len(fields) > 5 else ""
        if pid == 0:  # outside our namespace
            return None
        path = paths[-1] if paths else ""
        if path.startswith("/dev/fd/"):
            # A launch from a file descriptor, which is how code is run without
            # touching disk. The kernel makes up a name.
            path = ""
        exe = self._proc.link(pid, "exe") or path or f"[{name}]"
        argv, partial = self._arguments(pid, bytes(raw), size)
        return Launch(
            pid,
            ppid,
            ses & 0xFFFFFFFF,
            uid,
            name,
            exe,
            self._proc.link(pid, "cwd"),
            argv or [path or name],
            path,
            partial,
        )


def _encode(value: str) -> str:
    """As auditd does: quoted when harmless, otherwise hexadecimal."""
    raw = value.encode("utf-8", "surrogateescape")
    if raw and all(0x21 <= b <= 0x7E and b != 0x22 for b in raw):
        return f'"{value}"'
    return raw.hex().upper() or '""'


def _stamp(serial: int, now: float) -> str:
    return f"msg=audit({int(now)}.{int(now * 1000) % 1000:03d}:{serial}):"


def render_loss(count: int, serial: int, now: float) -> str:
    """For node_collector.py, which tells people."""
    return f"type=SENTINEL_LOST {_stamp(serial, now)} count={count}\n"


def render(launch: Launch, serial: int, now: float) -> str:
    stamp = _stamp(serial, now)
    argv = " ".join(f"a{i}={_encode(a)}" for i, a in enumerate(launch.argv))
    lines = [
        f"type=SYSCALL {stamp} syscall=59 success=yes ppid={launch.ppid} "
        f"pid={launch.pid} uid={launch.uid} ses={launch.ses} "
        f"comm={_encode(launch.comm)} exe={_encode(launch.exe)} "
        f"launched={_encode(launch.launched)}"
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
        self.assembler = Assembler()
        self._process = subprocess.Popen(
            ["bpftrace", "-f", "json", "-e", probe_source(depth, namespace)],
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            bufsize=1,
            env={**os.environ, "BPFTRACE_STRLEN": str(_MAX_STRING)},
        )

    def launches(self) -> Iterator[Launch]:
        assembler = self.assembler
        assert self._process.stdout is not None
        for line in self._process.stdout:
            try:
                launch = assembler.feed(line)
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
        if probe.assembler.lost:
            serial += 1
            log.write(render_loss(probe.assembler.lost, serial, time.time()))
            probe.assembler.lost = 0
    # Without the probe the node is blind. Exit, so the restart is visible.
    sys.exit("exec_tap: bpftrace ended")


if __name__ == "__main__":
    main()
