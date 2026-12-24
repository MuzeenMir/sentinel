"""Convert an strace log into the exec events a node sensor would report.

strace also shows forks, which an exec sensor does not. They are used only to
learn each process's true parent pid and working directory, exactly the facts
the kernel stamps on an audit record. The forks themselves are not emitted, so
a parent that never exec'd stays invisible, as it is in production.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from datetime import datetime, timezone
from typing import Iterable, Iterator

_LINE = re.compile(r"^(\d+)\s+(\d+\.\d+)\s+(.*)$")
_EXEC = re.compile(r'^execve\((".*?(?<!\\)"), \[(.*)\], 0x')
_CHILD = re.compile(r"^(?:clone3?|v?fork)\(.*=\s*(\d+)(?:<.*>)?$")
_CHDIR = re.compile(r'^chdir\("(.*)"\)\s*=\s*0')
_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')


def _unquote(text: str) -> str:
    return ast.literal_eval("b" + text).decode("utf-8", "replace")


def _joined(lines: Iterable[str]) -> Iterator[tuple[int, float, str]]:
    """Stitch "<unfinished ...>" and "<... resumed>" halves together."""
    pending: dict[int, tuple[float, str]] = {}
    for line in lines:
        m = _LINE.match(line.rstrip("\n"))
        if not m:
            continue
        pid, ts, body = int(m[1]), float(m[2]), m[3]
        if body.endswith("<unfinished ...>"):
            pending[pid] = (ts, body[: -len("<unfinished ...>")].rstrip())
            continue
        if body.startswith("<... "):
            if pid not in pending:
                continue
            started, head = pending.pop(pid)
            body = head + body.split("resumed>", 1)[1]
            ts = started
        yield pid, ts, body


def as_kernel_reports(path: str, argv: list[str], files: dict) -> tuple[str, list[str]]:
    """(exe, argv) after the kernel resolved links and any "#!" line."""
    if path not in files:  # deleted before it could be examined
        return path, argv
    resolved, bang, interpreter = files[path]
    if not bang:
        return resolved, argv
    return interpreter, bang.split(None, 1) + [path] + argv[1:]


def convert(lines: Iterable[str], hostname: str) -> list[dict]:
    files = {}
    trace = []
    for line in lines:
        if line.startswith("file\t"):
            _, path, resolved, bang, interpreter = line.rstrip("\n").split("\t")
            files[path] = (resolved, bang.strip(), interpreter)
        else:
            trace.append(line)
    lines = trace
    records = sorted(_joined(lines), key=lambda r: r[1])
    parent: dict[int, int] = {}
    cwd: dict[int, str] = {}
    events = []
    for pid, ts, body in records:
        if m := _CHILD.match(body):
            child = int(m[1])
            # A thread shares its creator's identity in audit records.
            parent[child] = parent.get(pid, 0) if "CLONE_THREAD" in body else pid
            cwd.setdefault(child, cwd.get(pid, "/"))
        elif m := _CHDIR.match(body):
            cwd[pid] = m[1] if m[1].startswith("/") else f"{cwd.get(pid, '/')}/{m[1]}"
        elif body.startswith("execve(") and re.search(r"\)\s*=\s*0$", body):
            m = _EXEC.match(body)
            if m is None:
                # Dropping it would quietly break lineage for its children.
                raise ValueError(f"cannot read exec by pid {pid}: {body[:120]}")
            path = _unquote(m[1])
            argv = [_unquote(a) for a in _STRING.findall(m[2])]
            exe, argv = as_kernel_reports(path, argv, files)
            events.append(
                {
                    "event_type": "execve",
                    "timestamp": datetime.fromtimestamp(ts, timezone.utc).isoformat(),
                    "pid": pid,
                    "ppid": parent.get(pid, 0),
                    "uid": 0,
                    "comm": path.rsplit("/", 1)[-1][:15],
                    "exe": exe,
                    "args": argv,
                    "hostname": hostname,
                    "cwd": cwd.get(pid, "/"),
                    "success": True,
                }
            )
    return events


if __name__ == "__main__":
    for event in convert(sys.stdin, sys.argv[1]):
        print(json.dumps(event, separators=(",", ":")))
