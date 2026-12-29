"""Commands that take over a host or destroy it, told apart from daily work.

Each rule returns what it found in words, or None. They read only the command
itself, so what a program does after it has started stays unseen.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Callable, Iterable, Optional

logger = logging.getLogger("takeover_rules")

_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash"}
_SH = r"(?:ba|da|z|k|a)?sh"
_SH_PATH = rf"(?:/usr)?(?:/local)?/bin/{_SH}"
# Nothing for the shell to run follows, so it is there to be typed into.
_BARE = r"(?=\s{0,8}(?:$|[\"'),;\]}]|-[ip]\b))"
_CALLS_SHELL = re.compile(
    rf"\b(?:system|exec\w{{0,8}}|spawn\w{{0,8}}|popen|shell)[\s(\"'\[=]{{1,8}}"
    rf"(?:{_SH_PATH}|{_SH}){_BARE}"
)
_BANG_SHELL = re.compile(rf"!\s{{0,8}}(?:{_SH_PATH}|{_SH}){_BARE}")
_VALUE_IS_SHELL = re.compile(rf"(?:^|=){_SH_PATH}(?:$|[,;]|\s{{1,8}}-c\s{{1,8}}\S*sh$)")

# Programs for which a shell is a file or a setting, or whose job is to start what
# they are given. Being allowed to run the latter as root is being root already.
_MAY_NAME_A_SHELL = _SHELLS | set(
    "useradd usermod adduser chsh su runuser login passwd "
    "docker podman nerdctl kubectl crictl ctr lxc incus machinectl systemd-nspawn "
    "chroot nsenter unshare env nice ionice nohup setsid stdbuf time timeout xargs "
    "watch strace ltrace systemd-run script screen tmux ansible ansible-playbook "
    "ls stat file readlink realpath ln cp mv rm chmod chown chattr cat which dpkg rpm "
    "update-alternatives grep sed tee test strings objdump readelf ldd nm md5sum "
    "sha1sum sha256sum sha512sum install rsync scp tail head diff cmp".split()
)
_SUDO_VALUES = set("-u -g -h -p -C -T -U -D -R -r -t".split()) | set(
    "--user --group --host --prompt --close-from --command-timeout --other-user "
    "--chdir --chroot --role --type".split()
)


def _under_sudo(argv: list[str]) -> list[str]:
    """The command that sudo was asked to run."""
    i = 1
    while i < len(argv):
        word = argv[i]
        if word == "--":
            return argv[i + 1 :]
        if word in _SUDO_VALUES:
            i += 2
        elif word.startswith("-") or re.match(r"\w+=", word):
            i += 1
        else:
            return argv[i:]
    return []


def _root_shell(name: str, argv: list[str], cwd: str) -> Optional[str]:
    """A shell out of a program that sudo allows, as listed on GTFOBins."""
    if name not in ("sudo", "doas"):
        return None
    command = _under_sudo(argv)
    if not command:
        return None
    program, rest = os.path.basename(command[0]), command[1:]
    if program in _MAY_NAME_A_SHELL:
        return None
    found = program == "busybox" and bool(rest) and rest[0] in _SHELLS
    found = found or bool(_CALLS_SHELL.search(" ".join(rest)))
    for i, word in enumerate(rest):
        if found:
            break
        option = word.startswith("-") or (i > 0 and rest[i - 1].startswith("-"))
        runs_something = rest[i + 1 : i + 2] == ["-c"]
        found = bool(_BANG_SHELL.search(word)) or (
            (option or ";" in word)
            and not runs_something
            and bool(_VALUE_IS_SHELL.search(word))
        )
    return f"root shell through '{program[:40]}'" if found else None


_SYSTEM_DIRS = set(
    "/ /bin /boot /dev /etc /home /lib /lib64 /root /sbin /usr /usr/bin /usr/lib "
    "/usr/sbin /var /var/lib".split()
)
_SYSTEM_FILES = ("/boot/", "/etc/", "/bin/", "/sbin/", "/lib/", "/usr/")
_DISK = re.compile(
    r"/dev/(?:(?:sd|vd|xvd|hd)[a-z]{1,3}\d{0,3}|(?:nvme\d+n|mmcblk)\d+(?:p\d+)?)"
)
_ERASERS = ("/dev/zero", "/dev/urandom", "/dev/random", "/dev/full", "")


def _path(word: str, cwd: str = "") -> str:
    """The one name of a file, whichever way it was written: /etc/, //etc, /etc/*
    and /usr/../etc are /etc. Links are not followed: the file may be gone."""
    path = os.path.join(cwd, word.removesuffix("*"))
    if not path.startswith("/"):
        return word
    return "/" + os.path.normpath(path).lstrip("/")


def _destruction(name: str, argv: list[str], cwd: str) -> Optional[str]:
    words = argv[1:]
    targets = [_path(w, cwd) for w in words if not w.startswith("-")]
    found = False
    if name == "rm":
        recursive = any(
            re.fullmatch(r"-\w*[rR]\w*|--r\w*", w) for w in words if len(w) < 64
        )
        found = any(w.startswith("--no-p") for w in words) or (
            recursive and any(t in _SYSTEM_DIRS for t in targets)
        )
    elif name == "shred":
        found = any(
            t in _SYSTEM_DIRS or t.startswith(_SYSTEM_FILES) or _DISK.fullmatch(t)
            for t in targets
        )
    elif name == "dd":
        given = dict(w.split("=", 1) for w in words if "=" in w)
        found = bool(_DISK.fullmatch(_path(given.get("of", ""), cwd))) and (
            given.get("if", "") in _ERASERS
        )
    return "system files or a disk destroyed" if found else None


_OWN_MODULES = ("/lib/modules/", "/usr/lib/modules/")


def _kernel_module(name: str, argv: list[str], cwd: str) -> Optional[str]:
    if name != "insmod":
        return None
    module = next((_path(w, cwd) for w in argv[1:] if w and w[0] != "-"), "")
    if not module or module.startswith(_OWN_MODULES):
        return None
    return "kernel module loaded from outside the system's own"


# In a directory, or the file itself.
_GUARDED = (
    (("/etc/pam.d/", "/etc/pam.conf/", "/etc/doas.conf/"), "login rules changed"),
    (("/etc/audit/",), "audit rules changed"),
    (("/etc/ld.so.preload/",), "library forced into every program"),
)
_REDIRECTED = re.compile(r">{1,2}\|?\s{0,8}[\"']?([^\s\"';&|<>()]+)")


def _is_routine(argv: list[str]) -> bool:
    """Sentinel putting its own rules in place, from a directory that only root can
    change, and auditd keeping the last rules. The whole command has to match: with
    one more word it could write something else."""
    ours = "/deploy/audit/sentinel.rules /etc/audit/rules.d/sentinel.rules"
    return argv in (
        f"install -D -m 0640 /opt/sentinel{ours}".split(),
        "cp /etc/audit/audit.rules /etc/audit/audit.rules.prev".split(),
    )


_INTO = re.compile(r"(?:--t[a-z-]{0,20}|-[a-zA-Z]{0,8}t)(?:=|(?=[/.])|$)")


def _placed(name: str, words: list[str], cwd: str) -> list[str]:
    """Where cp, mv, install and ln put things: the last name, or what -t says, and
    each source by its name in there, in case that is a directory."""
    into, sources, given = [], [], False
    for word, following in zip(words, [*words[1:], ""]):
        if given:
            given = False
        elif m := _INTO.match(word):
            given = m.end() == len(word)
            into.append(following if given else word[m.end() :])
        elif word and not word.startswith("-"):
            sources.append(word)
    if not into:
        into, sources = sources[-1:], sources[:-1]
    places = [_path(d, cwd) for d in into if d]
    placed = places + [
        os.path.join(d, os.path.basename(_path(s, cwd)))
        for d in places
        for s in sources
    ]
    if name == "mv":
        placed += [p for s in sources if _in(p := _path(s, cwd), "/etc/audit")]
    return placed


def _in(path: str, directory: str) -> bool:
    return f"{path}/".startswith(f"{directory}/")


def _written(name: str, words: list[str], cwd: str) -> list[str]:
    """The files that a command changes, as far as the rules below ask."""
    named = [_path(w, cwd) for w in words if w and not w.startswith("-")]
    if name == "tee":
        return named
    if name == "sed":
        in_place = any(re.match(r"-[nErsuz]{0,8}i|--in-place", w) for w in words)
        return named if in_place else []
    if name in ("cp", "mv", "install", "ln"):
        return _placed(name, words, cwd)
    if name in ("rm", "shred", "truncate"):
        return [p for p in named if _in(p, "/etc/audit")]
    if name in _SHELLS:
        return [_path(w, cwd) for text in words for w in _REDIRECTED.findall(text)]
    return []


def _guarded_file(name: str, argv: list[str], cwd: str) -> Optional[str]:
    if _is_routine(argv):
        return None
    for path in _written(name, argv[1:], cwd):
        for places, what in _GUARDED:
            if f"{path}/".startswith(places):
                return what
    return None


_WATCHERS = re.compile(r"(?:auditd|sentinel)(?:\.service)?")


def _monitoring_stopped(name: str, argv: list[str], cwd: str) -> Optional[str]:
    words = argv[1:]
    if name == "auditctl":
        off = "-D" in words or "-e0" in words or ("-e", "0") in zip(words, words[1:])
    elif name == "systemctl":
        off = any(w in ("stop", "disable", "mask", "kill") for w in words) and any(
            _WATCHERS.fullmatch(w) for w in words
        )
    else:
        off = False
    return "monitoring of this host stopped" if off else None


def _firewall_down(name: str, argv: list[str], cwd: str) -> Optional[str]:
    """All rules of the packet filter removed. Naming one chain, or another table, is
    how programs look after rules of their own."""
    words = argv[1:]
    if name == "nft":
        off = re.search(r"\bflush\s+ruleset\b", " ".join(words)) and not (
            {"-c", "--check"} & set(words)
        )
    elif re.fullmatch(r"ip6?tables(?:-legacy|-nft)?", name):
        off, table = False, "filter"
        for before, word, after in zip(["", *words], words, [*words[1:], ""]):
            if before == "--comment":
                continue
            if m := re.fullmatch(r"(?:-t|--table=?)(\w*)", word):
                table = m.group(1) or after
            elif word in ("-F", "--flush"):
                off = not after or after.startswith("-")
        off = off and table == "filter"
    else:
        off = False
    return "firewall rules all removed" if off else None


_PROGRAM_PLACES = tuple(
    "/usr/ /bin/ /sbin/ /lib/ /lib64/ /opt/ /snap/ /nix/ /gnu/ /var/lib/".split()
)
_SERVICES = re.compile(
    r"(?:sshd|crond?|auditd|rsyslogd|dbus-daemon|agetty|systemd(?:-\w+)?|kthreadd"
    r"|(?:kworker|ksoftirqd|kswapd|migration)[\w/:.-]*)"
)
# Where nothing hidden is started from: ".local" and the like are in home directories.
_NO_HIDING = ("/bin/", "/sbin/", "/boot/", "/dev/", "/etc/", "/usr/bin/", "/usr/sbin/")
_NO_HIDING_IN = set("/ /home /media /mnt /opt /root /run /srv /usr /var".split())
# "..." or ". " look like nothing in a listing, and a long number is no one's choice.
_NO_NAME = re.compile(r"\.(?:\d{5,}|[. ]+)")


def _is_hidden(part: str) -> bool:
    return part.startswith(".") and part not in (".", "..")


def _in_plain_place(path: str) -> bool:
    return path.startswith(_NO_HIDING) or os.path.dirname(path) in _NO_HIDING_IN


def hiding(program: str, script: str) -> Optional[str]:
    """What is wrong with where a program is, from its path. A script has to be in a
    system directory: many programs keep hidden ones in home directories."""
    *folders, name = program.split("/")
    if program.startswith("/") and (
        (_is_hidden(name) and not program.startswith("/nix/"))
        or any(_NO_NAME.fullmatch(f) and f != ".." for f in folders)
        or (program.startswith(_NO_HIDING) and any(map(_is_hidden, folders)))
    ):
        return "started from a hidden place"
    if _in_plain_place(script) and any(map(_is_hidden, script.split("/"))):
        return "started from a hidden place"
    if (
        program.startswith("/")
        and not program.startswith(_PROGRAM_PLACES)
        and _SERVICES.fullmatch(name)
    ):
        return "named like a system service but not where one is"
    return None


_FREE_SUDO = re.compile(r"\ball\s{0,8}=[^\n]{0,60}?nopasswd:", re.IGNORECASE)


def _free_sudo(name: str, argv: list[str], cwd: str) -> Optional[str]:
    if name not in _SHELLS | {"echo", "printf", "sed", "sudo"}:
        return None
    found = _FREE_SUDO.search(" ".join(argv[1:]))
    return "right to use sudo without a password written" if found else None


_PRELOAD = re.compile(r"(?:^|[\s;\"'&|(])LD_PRELOAD=[\"']?([^\s\"';&|]+)")
_LIBRARIES = tuple("/usr/ /lib/ /lib32/ /lib64/ /libx32/ /opt/ /snap/".split())


def _is_system_library(name: str, cwd: str) -> bool:
    if "/" not in name:
        return True  # looked up among the system's own
    if name.startswith(("$", "~")):
        return False  # it could be anywhere
    return _path(name, cwd).startswith(_LIBRARIES)


def _preload(name: str, argv: list[str], cwd: str) -> Optional[str]:
    if name not in _SHELLS | {"env", "sudo"}:
        return None
    for word in argv[1:]:
        for value in _PRELOAD.findall(word):
            if not all(_is_system_library(v, cwd) for v in value.split(":")):
                return "library of unusual origin forced into a program"
    return None


def _second_root(name: str, argv: list[str], cwd: str) -> Optional[str]:
    if name not in ("useradd", "usermod", "adduser"):
        return None
    for i, word in enumerate(argv[1:], 1):
        value = None
        if word == "--uid" or re.fullmatch(r"-[a-zA-Z]{0,8}u", word):
            value = argv[i + 1] if i + 1 < len(argv) else None
        elif m := re.fullmatch(r"(?:--uid=|-[a-zA-Z]{0,8}u)(\d{1,10})", word):
            value = m.group(1)
        if value is not None and re.fullmatch(r"0{1,10}", value):
            return "account given the user id of root"
    return None


def _remote_root_login(name: str, argv: list[str], cwd: str) -> Optional[str]:
    if name != "login" or "-h" not in argv:
        return None
    if "-froot" in argv or ("-f", "root") in zip(argv, argv[1:]):
        return "root logged in from the network without a password"
    return None


_VOLUME = re.compile(r"(?:--volume|-[a-zA-Z]{0,8}v)(?:=|(?=/)|$)")


def _whole_disk_in_container(name: str, argv: list[str], cwd: str) -> Optional[str]:
    if name not in ("docker", "podman", "nerdctl"):
        return None
    for word, following in zip(argv[1:], [*argv[2:], ""]):
        if m := _VOLUME.match(word):
            volume = word[m.end() :] or following
            source, _, rest = volume.partition(":")
            sources, read_only = [source], "ro" in rest.rpartition(":")[2].split(",")
        elif word == "--mount" or word.startswith("--mount="):
            fields = [
                field.strip('"').partition("=")
                for field in (word.partition("=")[2] or following).split(",")
            ]
            sources = [v for k, _, v in fields if k.lower() in ("source", "src")]
            told = [v.lower() for k, _, v in fields if k.lower() in ("readonly", "ro")]
            # Said twice, it may be taken back.
            read_only = told in ([""], ["true"], ["1"])
        else:
            continue
        # Any other word is the name of a volume, not a place on the disk.
        places = [_path(s, cwd) for s in sources if s.startswith(("/", "."))]
        if "/" in places and not read_only:
            return "container given the whole disk"
    return None


def _program_in_text(name: str, argv: list[str], cwd: str) -> Optional[str]:
    """Every Linux program starts with these characters in base64."""
    if name in ("grep", "rg"):
        return None
    found = any("f0VMR" in word for word in argv[1:])
    return "program hidden in a command line" if found else None


_Rule = Callable[[str, list[str], str], Optional[str]]
_RULES: tuple[tuple[float, _Rule], ...] = (
    (0.8, _root_shell),
    (0.95, _destruction),
    (0.85, _kernel_module),
    (0.8, _guarded_file),
    (0.8, _monitoring_stopped),
    (0.6, _firewall_down),
    (0.8, _free_sudo),
    (0.75, _preload),
    (0.9, _second_root),
    (0.95, _remote_root_login),
    (0.75, _whole_disk_in_container),
    (0.9, _program_in_text),
)


def findings(
    name: str, argv: Iterable[object], cwd: Optional[str] = None
) -> list[tuple[float, str]]:
    words, found = [str(a) for a in argv], []
    for score, rule in _RULES:
        try:
            said = rule(name, words, cwd or "")
        except Exception:  # noqa: BLE001 - the others must still be heard
            logger.exception("rule %s failed", rule.__name__)
            continue
        if said:
            found.append((score, said))
    return found
