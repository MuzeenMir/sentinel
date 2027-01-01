"""Map one exec event to weighted MITRE ATT&CK techniques.

Two sources. Alert-level signals (weight >= the detector threshold) come from
``node_scoring`` so this module can never disagree with the detector about what
is an alert. Everything defined here is *weak*: ordinary commands that mean
little alone and are capped below the threshold.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from typing import Callable

from node_scoring import (
    THRESHOLD,
    score_event,
    script_path,
    sets_special_bits,
    started_from,
    unwrapped,
)

WEAK_CAP = 0.45

TACTIC_LABELS = {
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege escalation",
    "defense-evasion": "Defense evasion",
    "credential-access": "Credential access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral movement",
    "collection": "Collection",
    "command-and-control": "Command and control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash"}
INTERPRETERS = SHELLS | {"python", "perl", "ruby", "php", "node", "lua"}
_VERSIONED = re.compile(r"(python|perl|ruby|php|lua)[\d.]+")
_COMM_MAX = 15
WORLD_WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/")
_READERS = {
    "cat", "less", "more", "head", "tail", "cp", "mv", "tar", "zip", "base64",
    "xxd", "strings", "grep", "scp", "rsync", "dd", "nano", "vim", "vi",
}  # fmt: skip


@dataclass(frozen=True)
class Signal:
    technique: str
    name: str
    tactic: str
    weight: float
    reason: str

    @property
    def is_alert(self) -> bool:
        return self.weight >= THRESHOLD


def base_name(path: str) -> str:
    """File name in lower case, without a login dash or interpreter version."""
    name = os.path.basename(path).lstrip("-").lower()
    versioned = _VERSIONED.fullmatch(name)
    return versioned.group(1) if versioned else name


def program_name(event: dict) -> str:
    """Name of the program that was run.

    ``comm`` is set by the kernel from the file that was executed, so it holds
    for scripts and cannot be disguised with ``exec -a``. argv[0] is chosen by
    the caller, so it only completes a name the kernel cut to 15 characters.
    """
    argv = event.get("args") or []
    given = str(argv[0]) if argv else ""
    comm = event.get("comm") or ""
    truncated = len(comm.encode()) >= _COMM_MAX
    if not comm or (truncated and os.path.basename(given).startswith(comm)):
        return base_name(given)
    return base_name(comm)


# --- alert-level: detector verdict -> technique ------------------------------

_DETECTOR_TECHNIQUES: tuple[tuple[str, str, str, str], ...] = (
    # (substring of the detector's reason, technique, name, tactic)
    ("/dev/tcp", "T1095", "Reverse shell", "command-and-control"),
    ("'mimikatz'", "T1003", "Credential dumping", "credential-access"),
    ("offensive tool", "T1095", "Network relay tool", "command-and-control"),
    ("world-writable path", "T1059", "Run from world-writable path", "execution"),
    ("interactive shell", "T1059.004", "Interactive shell", "execution"),
    ("sudoers", "T1548.003", "Sudoers modification", "privilege-escalation"),
    ("bit added (priv", "T1548.001", "Setuid bit added", "privilege-escalation"),
    ("setcap", "T1548.001", "File capability granted", "privilege-escalation"),
    ("escalation binary", "T1548", "Elevation helper", "privilege-escalation"),
    ("privileged group", "T1098", "Privileged group change", "persistence"),
    ("credential store", "T1003.008", "Shadow file access", "credential-access"),
    ("download piped", "T1059.004", "Download piped to shell", "execution"),
    ("base64-decoded", "T1140", "Decoded payload executed", "defense-evasion"),
    ("file executable", "T1222.002", "Made a dropped file executable", "defense-evasion"),
    ("root shell through", "T1548.003", "Root shell through sudo", "privilege-escalation"),
    ("disk destroyed", "T1485", "Data destruction", "impact"),
    ("kernel module", "T1547.006", "Kernel module loaded", "persistence"),
    ("login rules", "T1556.003", "Login rules changed", "persistence"),
    ("audit rules", "T1562", "Audit rules changed", "defense-evasion"),
    ("monitoring of", "T1562", "Monitoring stopped", "defense-evasion"),
    ("sudo without a", "T1548.003", "Password-free sudo", "privilege-escalation"),
    ("library", "T1574.006", "Library preloaded", "persistence"),
    ("user id of root", "T1098", "Second root account", "persistence"),
    ("root logged in", "T1078", "Remote root login", "privilege-escalation"),
    ("whole disk", "T1611", "Host disk in a container", "privilege-escalation"),
    ("firewall", "T1562", "Firewall taken down", "defense-evasion"),
    ("a hidden place", "T1564.001", "Program in a hidden place", "defense-evasion"),
    ("system service", "T1036.005", "Named like a service", "defense-evasion"),
    ("program hidden", "T1027", "Program hidden in text", "defense-evasion"),
)  # fmt: skip


def _alert_signals(event: dict, expected: Callable[[str], bool]) -> list[Signal]:
    verdict = score_event(event, expected)
    if not verdict["is_threat"]:
        return []
    out = []
    for reason in verdict["summary"].split("; "):
        for needle, technique, name, tactic in _DETECTOR_TECHNIQUES:
            if needle in reason:
                out.append(Signal(technique, name, tactic, verdict["score"], reason))
                break
    # A detector rule added later without a mapping must still seed a chain.
    return out or [
        Signal(
            "T1059",
            "Suspicious execution",
            "execution",
            verdict["score"],
            verdict["summary"],
        )
    ]


# --- weak signals ------------------------------------------------------------


@dataclass(frozen=True)
class _Cmd:
    name: str
    args: list[str]  # the user's arguments
    text: str  # args joined, lower case

    def has(self, *flags: str) -> bool:
        return any(a in flags for a in self.args)


_CREDENTIAL_PATH = re.compile(
    r"(/\.ssh/id_\w+(?!\.pub)\b(?!\.pub)|/\.aws/credentials|/\.netrc|/\.git-credentials"
    r"|/\.kube/config|/\.docker/config\.json|/\.pgpass|/\.gnupg/)"
)
_SUID_SEARCH = re.compile(r"-perm\s+[-/]?(u=s|g=s|\+s|[2-7]000)")
_SECRET_GREP = re.compile(r"(passw|secret|api.?key|token|credential)")
_CRON_PATH = re.compile(r"(/etc/cron|/var/spool/cron)")
_UNIT_PATH = re.compile(r"(/etc/systemd/system/|/lib/systemd/system/|/etc/init\.d/)")
_SHELL_RC = re.compile(r"(\.bashrc|\.profile|\.bash_profile|\.zshrc|/etc/profile)")
_HISTORY = re.compile(r"(\.\w*history\b|histfile=)")
_SENSITIVE_DIR = re.compile(r"(^|\s)(/home|/root|/etc|/var/www|/var/lib)(/|\s|$)")
_INLINE_NETWORK = re.compile(r"(socket|pty\.spawn|b64decode|urllib|fsockopen)")
_REMOTE_PATH = re.compile(r"^[\w.@-]+:(?!//)")
_WRITE = re.compile(r"(>|\btee\b)")


def _writes_to(c: _Cmd, path: re.Pattern[str]) -> bool:
    if not path.search(c.text):
        return False
    if c.name in {"tee", "install", "ln"}:
        return True
    if c.name in {"cp", "mv"}:
        return bool(c.args) and bool(path.search(c.args[-1].lower()))
    # A redirect is only visible in the shell's own argv, before the path.
    m = path.search(c.text)
    return (
        c.name in SHELLS
        and m is not None
        and bool(_WRITE.search(c.text[: m.start() + 1]))
    )


def _uploads(c: _Cmd) -> bool:
    if c.name == "curl":
        return c.has("-T", "--upload-file") or bool(
            re.search(r"(^|\s)(-f|-d|--form|--data\S*)\s+\S*@", c.text)
        )
    if c.name == "wget":
        return "--post-file" in c.text or "--body-file" in c.text
    return False


def _downloads(c: _Cmd) -> bool:
    if _uploads(c):
        return False
    if c.name == "wget":
        return "http" in c.text or "ftp" in c.text
    return c.name == "curl" and any(
        a in ("--output", "--remote-name") or re.fullmatch(r"-[A-Za-z]*[oO]", a)
        for a in c.args
    )


def _copies_to_remote(c: _Cmd) -> bool:
    return (
        c.name in {"scp", "rsync"}
        and bool(c.args)
        and bool(_REMOTE_PATH.match(c.args[-1]))
    )


_PROGRAM_DIRS = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/local/",
    "/dev/",
    "/etc/",
)


def one_name(path: str) -> str:
    """/bin, /sbin and /lib are links into /usr on every system a node supports."""
    return f"/usr{path}" if path.startswith(("/bin/", "/sbin/", "/lib/")) else path


def in_program_dir(path: str) -> bool:
    return one_name(path).startswith(_PROGRAM_DIRS)


def _receives(c: _Cmd) -> bool:
    """The far end of an scp in the old protocol. The new one is sftp, which does not
    say what it copies: see FILES_OVER_SFTP."""
    return c.name == "scp" and c.has("-t") and len(c.args) > 1


# Seen only by looking at several commands, so the engine adds these.
RAN_RECEIVED = Signal(
    "T1059", "Ran a program received over SSH", "execution", 0.35,
    "Ran a program received over SSH",
)  # fmt: skip
BARE_ADDRESS = "Download from a bare address"
RAN_DOWNLOADED = Signal(
    "T1059", "Ran a file from a bare address", "execution", 0.35,
    "Ran a file from a bare address",
)  # fmt: skip
# Means something only for a program that was run and deleted in the same login.
FILES_OVER_SFTP = Signal(
    "T1105", "Files copied over SSH in this login", "command-and-control", 0.35,
    "Files copied over SSH in this login",
)  # fmt: skip
RAN_THEN_DELETED = Signal(
    "T1070.004", "Program deleted after it ran", "defense-evasion", 0.45,
    "Program deleted after it ran",
)  # fmt: skip


def _creates_archive(c: _Cmd) -> bool:
    if c.name in {"zip", "7z", "7za"}:
        return True
    if c.name != "tar" or not c.args:
        return False
    return c.has("--create") or bool(re.match(r"-?[A-Za-z]*c", c.args[0]))


def _script_arg(c: _Cmd) -> str:
    """The script an interpreter was pointed at, or ''."""
    if c.name not in INTERPRETERS or c.has("-c", "-e", "-r", "-m"):
        return ""
    return next((a for a in c.args if not a.startswith("-")), "")


# Programs are published under a name. A bare address is where a bot's own server is,
# unless it is an internal one.
_ADDRESS = re.compile(
    r"(?:^|\s)(?:\w+://)?(?:[^/@\s]{0,200}@)?(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:.]+\])"
    r"(?=[:/\s]|$)"
)
_INTERNAL = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 "
        "192.168.0.0/16 ::1/128 fc00::/7 fe80::/10"
    ).split()
]


def _is_outside(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address.strip("[]"))
    except ValueError:
        return False
    return not any(ip in network for network in _INTERNAL)


def _from_bare_address(c: _Cmd) -> bool:
    if c.name == "curl":
        fetches = _downloads(c)
    elif c.name == "tftp":
        fetches = any(re.fullmatch(r"-[a-z]*g[a-z]*|get", a) for a in c.args)
    else:
        fetches = c.name in {"wget", "ftpget"} and not _uploads(c)
    return fetches and any(map(_is_outside, _ADDRESS.findall(c.text)))


# (technique, name, tactic, weight, predicate)
_Rule = tuple[str, str, str, float, Callable[[_Cmd], bool]]
_WEAK_RULES: tuple[_Rule, ...] = (
    # Discovery
    ("T1033", "Account discovery", "discovery", 0.15,
     lambda c: c.name in {"whoami", "id", "w", "who", "last"}),
    ("T1082", "System information", "discovery", 0.12,
     lambda c: c.name in {"uname", "hostname", "lscpu", "hostnamectl", "lsb_release"}),
    ("T1057", "Process listing", "discovery", 0.12,
     lambda c: c.name in {"ps", "pstree"}),
    ("T1049", "Network connections", "discovery", 0.15,
     lambda c: c.name in {"ss", "netstat"}),
    ("T1016", "Network configuration", "discovery", 0.12,
     lambda c: c.name in {"ip", "ifconfig", "arp", "route"}),
    ("T1087.001", "Local account listing", "discovery", 0.2,
     lambda c: c.name in {"cat", "less", "getent", "grep", "cut", "awk"}
     and "passwd" in c.text.split("/")[-1]),
    ("T1083", "Setuid binary search", "discovery", 0.45,
     lambda c: c.name == "find" and bool(_SUID_SEARCH.search(c.text))),
    ("T1069", "Sudo rights listing", "discovery", 0.3,
     lambda c: c.name == "sudo" and c.has("-l", "--list")),
    ("T1046", "Network scan", "discovery", 0.45,
     lambda c: c.name in {"nmap", "masscan", "zmap"}),
    # Credential access
    ("T1552.004", "Credential file read", "credential-access", 0.4,
     lambda c: c.name in _READERS and bool(_CREDENTIAL_PATH.search(c.text))),
    ("T1552.001", "Search for secrets", "credential-access", 0.3,
     lambda c: c.name in {"grep", "rg"}
     and bool(re.search(r"(^|\s)(-\w*r\w*|--recursive)\b", c.text))
     and bool(_SECRET_GREP.search(c.text))),
    # Command and control
    ("T1105", "Download from a bare address", "command-and-control", 0.35,
     _from_bare_address),
    ("T1105", "Tool download to temp path", "command-and-control", 0.35,
     lambda c: _downloads(c) and any(p in c.text for p in WORLD_WRITABLE)),
    ("T1105", "File download", "command-and-control", 0.2, _downloads),
    ("T1105", "Program received over SSH", "command-and-control", 0.35,
     lambda c: _receives(c) and in_program_dir(c.args[-1])),
    ("T1105", "File received over SSH", "command-and-control", 0.2,
     lambda c: _receives(c)),
    # Execution
    ("T1059", "Script run from temp path", "execution", 0.35,
     lambda c: _script_arg(c).startswith(WORLD_WRITABLE)),
    ("T1059.006", "Inline networked script", "execution", 0.4,
     lambda c: c.name in INTERPRETERS - SHELLS and c.has("-c", "-e", "-r")
     and bool(_INLINE_NETWORK.search(c.text))),
    # Persistence
    ("T1053.003", "Cron job change", "persistence", 0.4,
     lambda c: (c.name == "crontab" and bool(c.args) and not c.has("-l"))
     or _writes_to(c, _CRON_PATH)),
    ("T1543.002", "Service unit written", "persistence", 0.35,
     lambda c: _writes_to(c, _UNIT_PATH)),
    ("T1543.002", "Service enabled", "persistence", 0.2,
     lambda c: c.name == "systemctl" and c.has("enable")),
    ("T1098.004", "SSH authorized key change", "persistence", 0.45,
     lambda c: _writes_to(c, re.compile(r"authorized_keys"))),
    ("T1546.004", "Shell startup file change", "persistence", 0.35,
     lambda c: _writes_to(c, _SHELL_RC)),
    ("T1574.006", "Preload library change", "persistence", 0.45,
     lambda c: _writes_to(c, re.compile(r"/etc/ld\.so\.preload"))),
    ("T1136.001", "Local account created", "persistence", 0.35,
     lambda c: c.name in {"useradd", "adduser"}),
    # Defense evasion
    ("T1070.003", "Shell history cleared", "defense-evasion", 0.45,
     lambda c: (c.name in {"rm", "shred", "truncate", "ln"} | SHELLS)
     and bool(_HISTORY.search(c.text))),
    ("T1070.002", "Log file removed", "defense-evasion", 0.45,
     lambda c: c.name in {"rm", "shred", "truncate"} and "/var/log/" in c.text),
    ("T1070.006", "File time copied", "defense-evasion", 0.35,
     lambda c: c.name == "touch" and c.has("-r", "--reference")),
    ("T1562", "Security control disabled", "defense-evasion", 0.45,
     lambda c: (c.name == "auditctl" and c.has("-D", "-e"))
     or (c.name == "setenforce" and c.has("0", "permissive"))
     or (c.name == "ufw" and c.has("disable"))
     or (c.name in {"iptables", "nft"} and (c.has("-F") or "flush" in c.text))
     or (c.name == "systemctl" and c.has("stop", "disable", "mask")
         and bool(re.search(r"(auditd|apparmor|falco|firewalld|sentinel)", c.text)))),
    # Lateral movement
    ("T1021.004", "SSH without host verification", "lateral-movement", 0.3,
     lambda c: c.name in {"ssh", "scp", "sshpass"}
     and (c.name == "sshpass" or "stricthostkeychecking=no" in c.text)),
    # Collection
    ("T1560.001", "Sensitive data archived", "collection", 0.3,
     lambda c: _creates_archive(c) and (bool(_SENSITIVE_DIR.search(c.text))
     or any(p in c.text for p in WORLD_WRITABLE))),
    # Exfiltration
    ("T1048", "File upload", "exfiltration", 0.4, _uploads),
    ("T1048", "Copy to remote host", "exfiltration", 0.2, _copies_to_remote),
    # Impact
    ("T1496", "Cryptominer", "impact", 0.45,
     lambda c: "stratum+" in c.text or c.name in {"xmrig", "minerd"}),
)  # fmt: skip


# Package maintainer scripts create service accounts, enable units and purge
# logs. That is their job, so these techniques say nothing when dpkg or rpm is
# what started them. The cost: a malicious package can hide the same steps.
# Alerts and every other technique still count.
# Matched on the resolved executable, which only root can replace. A name is not
# enough: a script called "dpkg" is named dpkg but runs as /usr/bin/bash.
PACKAGE_MANAGERS = frozenset({"/usr/bin/dpkg", "/bin/dpkg", "/usr/bin/rpm", "/bin/rpm"})
ROUTINE_FOR_PACKAGES = frozenset(
    {"T1033", "T1082", "T1057", "T1049", "T1016", "T1087.001"}  # discovery
    | {"T1136.001", "T1543.002", "T1053.003"}  # accounts, units, cron
    | {"T1070.002", "T1548.001"}  # log purge, shared setgid directories
)


def tag_event(
    event: dict, expected: Callable[[str], bool] = lambda _path: False
) -> list[Signal]:
    """Every technique this command suggests, at most one signal per technique."""
    event = unwrapped(event)
    argv = [str(a) for a in event.get("args") or []]
    args = argv[1:]
    if script := script_path(event):
        args = argv[argv.index(script) + 1 :]
    cmd = _Cmd(program_name(event), args, " ".join(args).lower())

    best: dict[str, Signal] = {s.technique: s for s in _alert_signals(event, expected)}
    for technique, name, tactic, weight, matches in _WEAK_RULES:
        if technique in best or not matches(cmd):
            continue
        best[technique] = Signal(technique, name, tactic, min(weight, WEAK_CAP), name)
    if started_from(event):
        # Normal on its own, but still a step if other things happen around it.
        name = "Run from an expected directory"
        best.setdefault("T1059", Signal("T1059", name, "execution", 0.2, name))
    if sets_special_bits(event) == (False, True):
        name = "Setgid bit added"
        best.setdefault(
            "T1548.001",
            Signal("T1548.001", name, "privilege-escalation", 0.25, name),
        )
    if event.get("args_partial"):
        name = "Command line partly hidden"
        best.setdefault("T1027", Signal("T1027", name, "defense-evasion", 0.2, name))
    return list(best.values())
