"""Deterministic host-event scorer for the node path.

This is the Month-1 spine scorer: explicit rules, fully deterministic, easy to
test. It implements the HostEventScorer seam so the Month-2 trained ML detector
can be dropped in without touching the consumer.
"""

from __future__ import annotations

import re
from typing import Protocol

THREAT_COMMS = {"nc", "ncat", "socat", "msfconsole", "mimikatz"}
SHELL_COMMS = {"sh", "bash", "zsh", "dash", "ksh"}
WORLD_WRITABLE_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/")
# Binaries whose mere execution is a strong privilege-escalation signal on a
# self-protecting single host (GTFOBins-style setuid/polkit vectors).
PRIVESC_COMMS = {"pkexec", "setcap", "getcap"}
# Groups that grant root-equivalent or container-escape power.
PRIVILEGED_GROUPS = {"sudo", "admin", "wheel", "root", "docker", "lxd", "adm"}
# Reading these is credential theft (hashes) regardless of the process.
CREDENTIAL_FILES = ("/etc/shadow", "/etc/gshadow")
DOWNLOADERS = ("curl", "wget", "fetch")
THRESHOLD = 0.5

# One clause of a symbolic mode, such as "ug+s" or "u=rwxs".
_SYMBOLIC_MODE_RE = re.compile(r"([ugoa]*)([-+=][rwxXst]*)+")
_PIPE_TO_SHELL_RE = re.compile(r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python\d?)\b")


def _pipes_to_shell(args: str) -> bool:
    return bool(_PIPE_TO_SHELL_RE.search(args))


def score_event(event: dict) -> dict:
    comm = (event.get("comm") or "").lower()
    exe = (event.get("exe") or "").lower()
    args = " ".join(event.get("args") or []).lower()
    score = 0.0
    reasons: list[str] = []

    if "/dev/tcp/" in args or "/dev/udp/" in args:
        score = max(score, 0.95)
        reasons.append("shell redirect to /dev/tcp (reverse shell)")
    if comm in THREAT_COMMS:
        score = max(score, 0.9)
        reasons.append(f"offensive tool '{comm}'")
    launched = exe
    if not exe.startswith(WORLD_WRITABLE_PREFIXES):
        launched = script_path(event).lower()
    if launched.startswith(WORLD_WRITABLE_PREFIXES):
        score = max(score, 0.7)
        reasons.append(f"exec from world-writable path '{launched}'")
    if comm in SHELL_COMMS and _is_interactive(event.get("args") or []):
        score = max(score, 0.6)
        reasons.append("interactive shell")

    # --- privilege escalation -------------------------------------------
    if "/etc/sudoers" in args and _writes(args):
        score = max(score, 0.95)
        reasons.append("write to /etc/sudoers (privilege escalation)")
    if sets_special_bits(event)[0]:
        score = max(score, 0.75)
        reasons.append("setuid bit added (privilege escalation)")
    if comm == "setcap" and "cap_" in args:
        score = max(score, 0.75)
        reasons.append("privilege-escalation: file capabilities granted (setcap)")
    elif comm in PRIVESC_COMMS:
        score = max(score, 0.75)
        reasons.append(f"privilege-escalation binary '{comm}'")
    if comm in ("usermod", "gpasswd", "adduser") and _adds_privileged_group(args):
        score = max(score, 0.75)
        reasons.append("user added to privileged group (privilege escalation)")
    if any(f in args for f in CREDENTIAL_FILES) and comm != "chmod":
        score = max(score, 0.7)
        reasons.append("credential store access (/etc/shadow)")

    # --- suspicious execution -------------------------------------------
    if any(d in args for d in DOWNLOADERS) and _pipes_to_shell(args):
        score = max(score, 0.9)
        reasons.append("remote download piped to a shell")
    if (
        "base64" in args
        and ("-d" in args or "--decode" in args)
        and _pipes_to_shell(args)
    ):
        score = max(score, 0.85)
        reasons.append("base64-decoded payload piped to a shell")
    if (
        comm == "chmod"
        and ("+x" in args or _exec_numeric(args))
        and _targets_world_writable(args)
    ):
        score = max(score, 0.65)
        reasons.append("made a world-writable file executable")

    is_threat = score >= THRESHOLD
    if score >= 0.9:
        severity = "critical"
    elif score >= 0.7:
        severity = "high"
    elif score >= THRESHOLD:
        severity = "medium"
    else:
        severity = "info"

    return {
        "is_threat": is_threat,
        "score": round(score, 4),
        "severity": severity,
        "summary": "; ".join(reasons) or "no suspicious indicators",
    }


# Shell options that take the next word as their value.
_SHELL_VALUE_OPTIONS = {"--rcfile", "--init-file"}


def _is_interactive(argv: list[str]) -> bool:
    """True when the shell itself was given -i, alone or bundled (-li, -ic).

    Only the shell's own options count. Searching the whole command line would
    also match programs it runs, such as ``sh -c "grep -i error log"``.
    """
    words = iter(argv[1:])
    for word in words:
        if word in _SHELL_VALUE_OPTIONS:
            next(words, None)
        elif word.startswith("--") and len(word) > 2:
            continue
        elif word[:1] in ("-", "+") and len(word) > 1 and word != "--":
            if word[0] == "-" and "i" in word:
                return True
            if "o" in word.lower():  # -o pipefail, +O extglob, -eo pipefail
                next(words, None)
        else:
            return False  # a script, or the string after -c: options are over
    return False


def script_path(event: dict) -> str:
    """Path of a ``#!`` script that was launched directly, or "".

    The kernel then reports the interpreter as ``exe`` and puts it in argv[0],
    but names the process after the script. ``sh /tmp/x`` is not a match: there
    the process is named after the shell.
    """
    argv = [str(a) for a in event.get("args") or []]
    comm = event.get("comm") or ""
    if len(argv) < 2 or not comm or _basename(argv[0]).startswith(comm):
        return ""
    # "#!/bin/sh -e" adds one argument before the script.
    for word in argv[1:3]:
        if "/" in word and _basename(word).startswith(comm):
            return word
    return ""


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _writes(args: str) -> bool:
    """True when the command line redirects/appends into a file (>, >>, tee)."""
    return ">>" in args or ">" in args or "tee " in args


def sets_special_bits(event: dict) -> tuple[bool, bool]:
    """(setuid, setgid) as requested by a chmod or ``install -m`` command.

    Only setuid is an alert. A setgid *directory* is how packages share a log or
    config directory with a group, and argv cannot tell a directory from a file.
    """
    argv = [str(a) for a in event.get("args") or []]
    comm = (event.get("comm") or "").lower()
    if comm == "chmod":
        # The mode is the first word that is not an option. A leading "-" may
        # also begin a mode that removes bits, which grants nothing.
        modes = [a for a in argv[1:] if not a.startswith("-")][:1]
    elif comm == "install":
        modes = [b for a, b in zip(argv, argv[1:]) if a in ("-m", "--mode")]
        modes += [a.removeprefix("--mode=") for a in argv if a.startswith("--mode=")]
        modes += [a[2:] for a in argv if re.fullmatch(r"-m[0-7ugoa+=].*", a)]
    else:
        return False, False
    uid = gid = False
    for mode in modes:
        if re.fullmatch(r"[0-7]+", mode):
            bits = int(mode, 8)
            uid, gid = uid or bool(bits & 0o4000), gid or bool(bits & 0o2000)
            continue
        for clause in mode.split(","):
            if not _SYMBOLIC_MODE_RE.fullmatch(clause):
                continue
            who = re.match(r"[ugoa]*", clause).group()
            if not re.search(r"[+=][rwxXt]*s", clause):
                continue
            uid = uid or not who or "u" in who or "a" in who
            gid = gid or not who or "g" in who or "a" in who
    return uid, gid


def _exec_numeric(args: str) -> bool:
    """A numeric chmod mode granting execute beyond the owner (modes are octal).

    Owner-only modes such as 700 are how programs make private temp
    *directories* (apt does it on every update), and argv cannot tell a
    directory from a file. Launching the file afterwards still alerts.
    """
    for token in args.split():
        if re.fullmatch(r"[0-7]{3,4}", token) and int(token[-3:], 8) & 0o011:
            return True
    return False


def _targets_world_writable(args: str) -> bool:
    prefixes = tuple(p.rstrip("/") for p in WORLD_WRITABLE_PREFIXES)
    return any(
        token.startswith(WORLD_WRITABLE_PREFIXES) or token in prefixes
        for token in args.split()
    )


def _adds_privileged_group(args: str) -> bool:
    tokens = args.split()
    return any(g in tokens for g in PRIVILEGED_GROUPS)


class HostEventScorer(Protocol):
    def score(self, event: dict) -> dict: ...


class RuleScorer:
    """Default Month-1 scorer. Swap for the ML detector in Month-2."""

    def score(self, event: dict) -> dict:
        return score_event(event)
