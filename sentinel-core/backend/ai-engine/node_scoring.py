"""Deterministic host-event scorer for the node path.

This is the Month-1 spine scorer: explicit rules, fully deterministic, easy to
test. It implements the HostEventScorer seam so the Month-2 trained ML detector
can be dropped in without touching the consumer.
"""

from __future__ import annotations

import os
import re
from typing import Callable, Protocol

from takeover_rules import findings, hiding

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

_PIPE_TO_SHELL_RE = re.compile(r"\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|python\d?)\b")


def _pipes_to_shell(args: str) -> bool:
    return bool(_PIPE_TO_SHELL_RE.search(args))


def started_from(event: dict) -> list[str]:
    """The world-writable paths this ran from: the program, its script, or both."""
    paths = (event.get("exe"), script_path(event), event.get("launched"))
    return [
        str(path)
        for path in paths
        if path and str(path).lower().startswith(WORLD_WRITABLE_PREFIXES)
    ]


_MANY_IN_ONE = ("busybox", "toybox")


def unwrapped(event: dict) -> dict:
    """``busybox rm x`` read as ``rm x``, which is what it does."""
    argv = event.get("args") or []
    if (
        len(argv) < 2
        or not (event.get("comm") or "").startswith(_MANY_IN_ONE)
        or not re.fullmatch(r"[\w\[][\w.-]*", str(argv[1]))
    ):
        return event
    return {**event, "comm": str(argv[1])[:15], "args": argv[1:]}


def _hiding(event: dict) -> str | None:
    argv, script = [str(a) for a in event.get("args") or []], script_path(event)
    if not script and (event.get("comm") or "") in SHELL_COMMS:
        script = next(iter(argv[1:2]), "")

    def whole(path: object) -> str:
        path = os.path.join(event.get("cwd") or "", str(path or ""))
        return os.path.normpath(path) if path.startswith("/") else ""

    # Of a script, "exe" is the shell and "launched" the script itself.
    programs = [event.get("exe"), None if script else event.get("launched")]
    found = [hiding(whole(p), whole(script) if script else "") for p in programs if p]
    return next(filter(None, found), None)


def _start_is_expected(event: dict, expected: Callable[[str], bool]) -> bool:
    script = script_path(event)
    if script and (not script.startswith("/") or ".." in script.split("/")):
        return False  # it cannot be told which file that is
    return all([expected(path) for path in started_from(event)])


def _never(_path: str) -> bool:
    return False


def score_event(event: dict, expected: Callable[[str], bool] = _never) -> dict:
    """``expected`` says of a path in a world-writable directory whether programs
    there are normal. It cannot excuse any other finding."""
    event = unwrapped(event)
    comm = (event.get("comm") or "").lower()
    args = " ".join(event.get("args") or []).lower()
    score = 0.0
    reasons: list[str] = []

    if "/dev/tcp/" in args or "/dev/udp/" in args:
        score = max(score, 0.95)
        reasons.append("shell redirect to /dev/tcp (reverse shell)")
    if comm in THREAT_COMMS:
        score = max(score, 0.9)
        reasons.append(f"offensive tool '{comm}'")
    launched = started_from(event)
    if launched and not _start_is_expected(event, expected):
        score = max(score, 0.7)
        reasons.append(f"exec from world-writable path '{launched[0].lower()}'")
    if comm in SHELL_COMMS and _is_interactive(event.get("args") or []):
        score = max(score, 0.6)
        reasons.append("interactive shell")

    # --- privilege escalation -------------------------------------------
    if "/etc/sudoers" in args and _writes(args):
        score = max(score, 0.95)
        reasons.append("write to /etc/sudoers (privilege escalation)")
    setuid, setgid = sets_special_bits(event)
    if setuid or (setgid and _setgid_program(event)):
        score = max(score, 0.75)
        reasons.append(
            f"{'setuid' if setuid else 'setgid'} bit added (privilege escalation)"
        )
    if comm == "setcap" and "cap_" in args:
        score = max(score, 0.75)
        reasons.append("privilege-escalation: file capabilities granted (setcap)")
    elif comm in PRIVESC_COMMS:
        score = max(score, 0.75)
        reasons.append(f"privilege-escalation binary '{comm}'")
    if (
        comm in ("usermod", "gpasswd", "adduser")
        and _adds_privileged_group(args)
        and not _is_update_routine(event)
    ):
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
        and _makes_executable_elsewhere(event.get("args") or [], expected)
        and not _is_update_routine(event)
    ):
        score = max(score, 0.65)
        reasons.append("made a world-writable file executable")

    if hidden := _hiding(event):
        score = max(score, 0.7)
        reasons.append(hidden)

    for weight, reason in findings(comm, event.get("args") or [], event.get("cwd")):
        score = max(score, weight)
        reasons.append(reason)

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


_LONGEST_MODE = 64
_MODE_CHARACTERS = r"[-+=,ugoarwxXst0-7]*"
_CLAUSE_RE = re.compile(r"([ugoa]*)((?:[-+=](?:[rwxXst]*|[ugo]|[0-7]+))+)")
_OPERATION_RE = re.compile(r"([-+=])([rwxXst]*|[ugo]|[0-7]+)(?=[-+=]|$)")
# Where a setgid file is a program that runs with its group's rights, rather
# than a directory shared with one.
_PROGRAM_DIRS = {"bin", "sbin", "lib", "lib64", "libexec", "games"}
_USER_PATHS = ("/home/", "/root/", *WORLD_WRITABLE_PREFIXES)


def sets_special_bits(event: dict) -> tuple[bool, bool]:
    """(setuid, setgid) as a chmod or install command could be requesting.

    Every word that might be a mode is taken as one, wherever it stands. Working
    out which word the program itself would use means copying all its option
    rules, and each one missed is a way past. The price is an alert for a file
    that is itself named like a setuid mode.
    """
    comm = (event.get("comm") or "").lower()
    if comm not in ("chmod", "install"):
        return False, False
    if _is_boot_log_rotation(event):
        return False, False
    uid = gid = False
    for word in (str(a) for a in (event.get("args") or [])[1:]):
        if comm == "chmod" and word.startswith("--ref"):
            uid = True  # copies a mode we cannot see
        candidates = [word]
        if word.startswith("--"):
            # A long option's value, unless the word is itself a mode ("--x,u+s").
            if not re.fullmatch(_MODE_CHARACTERS, word):
                candidates = [word.partition("=")[2]]
        elif comm == "install" and word.startswith("-"):
            # "-Dm4755": the first "m" in a bundle takes all that follows it.
            candidates.append(word.partition("m")[2])
        for candidate in candidates:
            if not candidate or "/" in candidate:
                continue
            if len(candidate) > _LONGEST_MODE:
                # No real mode is this long, but chmod accepts a padded one. Made
                # only of what modes are made of, it is no file name either.
                uid = uid or bool(re.fullmatch(_MODE_CHARACTERS, candidate))
                continue
            sets_uid, sets_gid = _special_bits(candidate)
            uid, gid = uid or sets_uid, gid or sets_gid
    return uid, gid


def _is_boot_log_rotation(event: dict) -> bool:
    """Whether this is Ubuntu's dmesg.service, which has savelog give the new boot
    log the mode of the old one at every boot.

    Only that one command, by root and outside any login, because argv does not
    show whether a name is a link to a setuid program.
    """
    return (
        event.get("exe") == "/usr/bin/chmod"
        and event.get("args")
        == ["chmod", "--reference=/var/log/dmesg", "--", "/var/log/dmesg.new"]
        and not event.get("args_partial")
        and event.get("cwd") == "/"
        and event.get("uid") == 0
        and event.get("ses") is None
    )


_UPDATE_ROUTINE = (
    # mkinitramfs opens the directory it works in, at every kernel update. Running
    # anything from there is still reported.
    (r"/usr/bin/chmod", r"chmod 755 /var/tmp/mkinitramfs_\w{6}"),
    # The rsyslog package, so that its own user can write the logs.
    (r"/usr/bin/perl", r"/usr/bin/perl /usr/sbin/adduser syslog adm"),
)


def _is_update_routine(event: dict) -> bool:
    """Whether root runs a command that updates of Debian and Ubuntu run too. The
    whole command has to match."""
    args = [str(a) for a in event.get("args") or []]
    return (
        event.get("uid") == 0
        and not event.get("args_partial")
        and not any(" " in a for a in args)
        and any(
            event.get("exe") == exe and re.fullmatch(command, " ".join(args))
            for exe, command in _UPDATE_ROUTINE
        )
    )


def _special_bits(mode: str) -> tuple[bool, bool]:
    if re.fullmatch(r"[=+]?[0-7]+", mode):
        bits = int(mode.lstrip("=+"), 8)
        return bool(bits & 0o4000), bool(bits & 0o2000)
    uid = gid = False
    for clause in mode.split(","):
        parsed = _CLAUSE_RE.fullmatch(clause)
        if parsed is None:
            # Not understood. Assume the worst of anything that adds an "s".
            added = re.split(r"[+=]", clause)[1:]
            unclear = bool(re.match(r"[ugoa]*[-+=]", clause)) and any(
                "s" in part.split("-")[0] for part in added
            )
            uid, gid = uid or unclear, gid or unclear
            continue
        who, operations = parsed.groups()
        for sign, what in _OPERATION_RE.findall(operations):
            if sign == "-":
                continue
            if what.isdigit():
                uid, gid = (
                    uid or bool(int(what, 8) & 0o4000),
                    gid or bool(int(what, 8) & 0o2000),
                )
            elif "s" in what:
                uid = uid or not who or "u" in who or "a" in who
                gid = gid or not who or "g" in who or "a" in who
    return uid, gid


def _setgid_program(event: dict) -> bool:
    """Whether a setgid bit went on a program. A setgid directory is how packages
    share logs and settings with a group, and argv cannot tell the two apart
    except by where they are."""
    argv = [str(a) for a in event.get("args") or []]
    if (event.get("comm") or "").lower() == "install":
        # Only when it comes first, where it cannot be some option's value.
        return len(argv) < 2 or not re.fullmatch(
            r"-[vCDp]*d[vCDp]*|--directory", argv[1]
        )
    return any(
        a.startswith(_USER_PATHS) or _PROGRAM_DIRS & set(a.split("/")[:-1])
        for a in argv[1:]
    )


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


def _makes_executable_elsewhere(
    argv: list[str], expected: Callable[[str], bool]
) -> bool:
    """Whether a world-writable file is named that is not expected.

    A word may hold spaces, and any part of it that looks like such a path counts.
    Only the whole word can be expected, because that is the file's name.
    """
    prefixes = tuple(p.rstrip("/") for p in WORLD_WRITABLE_PREFIXES)
    named = [
        word
        for word in map(str, argv)
        if any(
            part.startswith(WORLD_WRITABLE_PREFIXES) or part in prefixes
            for part in word.lower().split()
        )
    ]
    return any([not expected(word) for word in named])


def _adds_privileged_group(args: str) -> bool:
    tokens = args.split()
    return any(g in tokens for g in PRIVILEGED_GROUPS)


class HostEventScorer(Protocol):
    def score(self, event: dict, expected: Callable[[str], bool]) -> dict: ...


class RuleScorer:
    """Default Month-1 scorer. Swap for the ML detector in Month-2."""

    def score(self, event: dict, expected: Callable[[str], bool] = _never) -> dict:
        return score_event(event, expected)
