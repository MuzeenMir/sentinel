"""Replay what bots typed into a Cowrie decoy, one login at a time.

    python evals/external/cowrie.py DIR [--json]

DIR holds cowrie.json files. Nothing recorded is run: each line is read as the
programs it would have started, all children of one login shell. Logins that typed
the same count once. Logins from a private address are left out: nobody on the
internet has one, so they are our own tests of the decoy.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from atomic import programs, with_children  # noqa: E402
from chains import ChainEngine  # noqa: E402
from node_scoring import score_event  # noqa: E402

_SHELL = 1000  # the pid of the login shell
_OURS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
]


def _is_ours(address: str) -> bool:
    try:
        return any(ipaddress.ip_address(address) in network for network in _OURS)
    except ValueError:
        return False


def logins(folder: Path) -> tuple[list[list[tuple[str, str]]], Counter]:
    """What each login typed, as (time, line), and how often things happened."""
    typed: dict[str, list[tuple[str, str]]] = defaultdict(list)
    seen: Counter = Counter()
    addresses = set()
    for path in sorted(folder.rglob("cowrie.json*")):
        for line in path.read_text("utf-8", "replace").splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue  # cut off while it was copied
            kind = event.get("eventid", "")
            if "src_ip" not in event or _is_ours(event["src_ip"]):
                continue
            seen[kind] += 1
            addresses.add(event["src_ip"])
            if kind == "cowrie.command.input":
                typed[event["session"]].append((event["timestamp"], event["input"]))
    seen["addresses"] = len(addresses)
    return [sorted(lines) for lines in typed.values()], seen


# "cd /tmp || cd /var/run || cd /": the first one works.
_FIRST_CD = re.compile(r"(\bcd\s+[^\s;|&]+)(?:\s*\|\|\s*cd\s+[^\s;|&]+)+")


def _given_to_shell(argv: list[str]) -> str:
    """The script in ``sh -c script``, which the shell runs in its turn."""
    if argv[0].endswith("busybox"):
        argv = argv[1:]
    if argv and re.fullmatch(r"(?:.*/)?(?:ba|da|a)?sh", argv[0]) and "-c" in argv[:-1]:
        return argv[argv.index("-c") + 1]
    return ""


def events(lines: list[tuple[str, str]]) -> list[dict]:
    found: list[dict] = []
    pid = _SHELL

    def run(line: str, when: str, shell: int, cwd: str) -> str:
        """Start what ``line`` says, and return where that leaves the shell."""
        nonlocal pid
        for argv in programs(_FIRST_CD.sub(r"\1", line), frozenset({"cd"})):
            if argv[0] == "cd":
                to = argv[1] if len(argv) > 1 else "~"
                cwd = "/root" if to == "~" else os.path.normpath(os.path.join(cwd, to))
                continue
            parent = shell
            for started in with_children(argv):
                pid += 1
                # The kernel reports the whole path of what it started.
                there = os.path.normpath(os.path.join(cwd, started[0]))
                exe = there if "/" in started[0] else f"/usr/bin/{started[0]}"
                found.append(
                    {
                        "event_type": "execve",
                        "timestamp": when.replace("Z", "+00:00"),
                        "pid": pid,
                        "ppid": parent,
                        "uid": 0,
                        "ses": 1,
                        "comm": exe.rsplit("/", 1)[-1][:15],
                        "exe": exe,
                        "cwd": cwd,
                        "args": started,
                        "hostname": "decoy",
                        "success": True,
                    }
                )
                parent = pid
                if script := _given_to_shell(started):
                    run(script, when, pid, cwd)
        return cwd

    cwd = "/root"
    for when, line in lines:
        cwd = run(line, when, _SHELL, cwd)
    return found


def judge(lines: list[tuple[str, str]]) -> dict:
    engine, alerts = ChainEngine(), []
    started = events(lines)
    for i, event in enumerate(started):
        verdict = score_event(event)
        if verdict["is_threat"]:
            alerts.append(verdict["summary"])
        engine.ingest(f"{i}-0", event)
    chains = engine.chains()
    return {
        "typed": [line for _, line in lines],
        "programs": len(started),
        "alerts": alerts,
        "chains": [f"{c.severity}: {c.title}" for c in chains],
    }


def main() -> None:
    sessions, seen = logins(Path(sys.argv[1]))
    alike = Counter(tuple(line for _, line in lines) for lines in sessions)
    first = {tuple(line for _, line in lines): lines for lines in reversed(sessions)}
    rows = [{**judge(first[k]), "logins": n} for k, n in alike.most_common()]
    if "--json" in sys.argv:
        print(json.dumps({"seen": seen, "attacks": rows}, indent=1))
        return
    for r in rows:
        said = "chain" if r["chains"] else "ALERT" if r["alerts"] else "-"
        print(f"{said:<6}{r['logins']:>5} x {' ; '.join(r['typed'])[:140]!r}")
    print(f"\n{seen['addresses']} addresses, {seen['cowrie.login.success']} logins")
    ran = [r for r in rows if r["programs"]]
    for what in ("alerts", "chains"):
        hit = [r for r in ran if r[what]]
        print(
            f"{what}: {len(hit)} of {len(ran)} different attacks, "
            f"{sum(r['logins'] for r in hit)} of {sum(r['logins'] for r in ran)} logins"
        )


if __name__ == "__main__":
    main()
