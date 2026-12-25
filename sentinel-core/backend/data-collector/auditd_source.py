"""Pure auditd-record parsing for the offline node path. No I/O."""

from __future__ import annotations

import re
import socket
from datetime import datetime, timezone

_KV_RE = re.compile(r'(\w+)=("([^"]*)"|\S+)')
_MSG_TS_RE = re.compile(r"audit\((\d+)\.(\d+):(\d+)\)")
# a0="ls", a1=6C73, and a2[0]="..." for one piece of a long argument.
_ARG_RE = re.compile(r'(?:^|\s)a(\d+)(?:\[(\d+)\])?=(?:"([^"]*)"|(\S+))')
_ARGC_RE = re.compile(r"\sargc=(\d+)")
_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2})+$")
# The numbers of execve and execveat differ by architecture, and a 64-bit kernel
# also runs 32-bit programs, which use theirs. Without ``arch``: from exec-tap.
_EXECVE_SYSCALLS = {
    "": {"59", "322"},
    "c000003e": {"59", "322"},  # x86-64
    "40000003": {"11", "358"},  # 32-bit x86
    "c00000b7": {"221", "281"},  # 64-bit ARM
    "40000028": {"11", "387"},  # 32-bit ARM
}
_EXECVE_NAMES = {"execve", "execveat"}  # as auditd may write them
_RULE_KEY = "sentinel_exec"  # of deploy/audit/sentinel.rules
_MAX_RAW = 16384  # for reading by people; args are always kept whole
_UNSET_SESSION = 4294967295
_HOSTNAME = socket.gethostname()


def _parse_kv_with_quote_info(line: str) -> dict[str, tuple[str, bool]]:
    """Return {key: (value, was_quoted)} for each kv pair in line."""
    out: dict[str, tuple[str, bool]] = {}
    for m in _KV_RE.finditer(line):
        key = m.group(1)
        was_quoted = m.group(3) is not None
        val = m.group(3) if was_quoted else m.group(2)
        out[key] = (val, was_quoted)
    return out


def _parse_kv(line: str) -> dict[str, str]:
    return {k: v for k, (v, _) in _parse_kv_with_quote_info(line).items()}


def _maybe_hex_decode(v: str, was_quoted: bool) -> str:
    """Decode bare even-length hex runs to UTF-8; quoted values are always literal."""
    if was_quoted or not _HEX_RE.match(v):
        return v
    try:
        return bytes.fromhex(v).decode("utf-8", errors="replace")
    except ValueError:
        return v


def _parse_msg_ts(msg: str) -> str:
    m = _MSG_TS_RE.search(msg)
    if not m:
        return ""
    epoch = int(m.group(1)) + int(m.group(2)) / 1000.0
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def _to_int(v: object, default: int = 0) -> int:
    try:
        return int(v)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        return default


def _to_optional_int(v: object) -> int | None:
    try:
        return int(v)  # type: ignore[call-overload]
    except (ValueError, TypeError):
        return None


def _session_id(v: object) -> int | None:
    """Audit session id, or None for daemons (auditd renders "unset" as -1)."""
    ses = _to_optional_int(v)
    return None if ses in (None, _UNSET_SESSION, -1) else ses


def _decode_args(execve_lines: list[str]) -> tuple[list[str], bool]:
    """The command's arguments, and whether some of them are missing.

    The kernel spreads a long command line over several records, and a long
    argument over several numbered pieces, possibly in different records. Pieces
    are joined as bytes, since a character can be cut in two.
    """
    pieces: dict[int, dict[int, bytes]] = {}
    argc = None
    for line in execve_lines:
        if argc is None and (m := _ARGC_RE.search(line)):
            argc = int(m[1])
        for m in _ARG_RE.finditer(line):
            value = m[3] if m[3] is not None else m[4]
            pieces.setdefault(int(m[1]), {})[int(m[2] or 0)] = (
                bytes.fromhex(value)
                if m[3] is None and _HEX_RE.match(value)
                else value.encode("utf-8", "surrogateescape")
            )
    # What did arrive is still worth judging, so gaps are closed, not fatal.
    args = [
        b"".join(pieces[i][k] for k in sorted(pieces[i])).decode("utf-8", "replace")
        for i in sorted(pieces)
    ]
    whole = len(args) == argc and all(len(p) == max(p) + 1 for p in pieces.values())
    return args, argc is not None and not whole


def _is_exec(record: dict[str, tuple[str, bool]]) -> bool:
    def value(name: str) -> str:
        return record.get(name, ("", False))[0]

    # Our rule records nothing else. The numbers are for hosts with a rule of
    # their own that comes first.
    return (
        value("key") == _RULE_KEY
        or value("syscall") in _EXECVE_NAMES
        or value("syscall") in _EXECVE_SYSCALLS.get(value("arch").lower(), set())
    )


def parse_event(lines: list[str]) -> dict | None:
    syscall_kv_info: dict[str, tuple[str, bool]] = {}
    execve_lines: list[str] = []
    cwd = None
    for line in lines:
        if line.startswith("type=SYSCALL"):
            syscall_kv_info = _parse_kv_with_quote_info(line)
        elif line.startswith("type=EXECVE"):
            execve_lines.append(line)
        elif line.startswith("type=CWD"):
            cwd_val, cwd_quoted = _parse_kv_with_quote_info(line).get("cwd", ("", True))
            cwd = _maybe_hex_decode(cwd_val, cwd_quoted) or None
    if not _is_exec(syscall_kv_info):
        return None
    msg = next((ln for ln in lines if "msg=audit(" in ln), "")
    comm_val, comm_quoted = syscall_kv_info.get("comm", ("", True))
    exe_val, exe_quoted = syscall_kv_info.get("exe", ("", True))
    launched, launched_quoted = syscall_kv_info.get("launched", ("", True))
    pid_val, _ = syscall_kv_info.get("pid", ("0", False))
    uid_val, _ = syscall_kv_info.get("uid", ("0", False))
    args, args_missing = _decode_args(execve_lines)
    return {
        "event_type": "execve",
        "timestamp": _parse_msg_ts(msg),
        "pid": _to_int(pid_val),
        "uid": _to_int(uid_val),
        "comm": _maybe_hex_decode(comm_val, comm_quoted),
        "exe": _maybe_hex_decode(exe_val, exe_quoted),
        # From exec-tap only. A program can have replaced itself before ``exe`` was
        # looked up. auditd reports the two as one.
        "launched": _maybe_hex_decode(launched, launched_quoted) or None,
        "args": args,
        "hostname": _HOSTNAME,
        # Lineage context for attack chains (ai-engine/chains). None means the
        # sensor did not report the field, never a guessed value.
        "ppid": _to_optional_int(syscall_kv_info.get("ppid", (None, False))[0]),
        "ses": _session_id(syscall_kv_info.get("ses", (None, False))[0]),
        "cwd": cwd,
        # Part of the command line is missing, or exec-tap could not verify it.
        "args_partial": args_missing
        or (not execve_lines and syscall_kv_info.get("success", ("",))[0] == "yes")
        or syscall_kv_info.get("args_partial", ("", False))[0] == "1",
        "success": syscall_kv_info.get("success", ("yes", False))[0] != "no",
        "raw": "\n".join(lines)[:_MAX_RAW],
    }
