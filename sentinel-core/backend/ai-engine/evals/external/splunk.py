"""Run the detector, unchanged, over Splunk's public recordings of Linux attacks.

    python evals/external/splunk.py DIR            # table and totals
    python evals/external/splunk.py DIR --json     # everything, with what fired

DIR is a copy of https://github.com/splunk/attack_data (Apache-2.0), which is not
in this repository. One folder of it is one attack. Only starts of programs are
used, because that is all a node sees.
"""

from __future__ import annotations

import html
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from chains import ChainEngine  # noqa: E402
from chains.signals import tag_event  # noqa: E402
from node_scoring import score_event  # noqa: E402

_EVENT = re.compile(r"<Event(?: [^>]*)?>.*?</Event>", re.S)
_DATA = re.compile(r'<Data Name="(\w+)">(.*?)</Data>', re.S)
_AUDIT = re.compile(r"^type=(\w+) msg=audit\(([^)]*):(\d+)\)\s*:\s?(.*)$", re.M)
_ARG = re.compile(r'\ba(\d+)=("(?:[^"]*)"|.*?)(?=\s+a\d+=|\s*$)', re.S)
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh"}
_UNSET = {"", "-", "4294967295", "-1", "unset"}


def split(line: str) -> list[str]:
    """argv from a command line that was joined with spaces. What follows a shell's
    -c is one argument; elsewhere a space in an argument cannot be told apart."""
    words = line.split()
    if words and words[0].rsplit("/", 1)[-1] in _SHELLS and "-c" in words[1:3]:
        at = words.index("-c")
        return [*words[: at + 1], line.split("-c", 1)[1].strip()]
    return words


def is_sysmon(text: str) -> bool:
    return bool(re.search(r"<Event[ >]", text))


def from_sysmon(text: str) -> list[dict]:
    found = []
    for raw in _EVENT.findall(text):
        if "<EventID>1</EventID>" not in raw:
            continue
        data = {k: html.unescape(v) for k, v in _DATA.findall(raw)}
        exe, session = data.get("Image", ""), data.get("TerminalSessionId", "")
        found.append(
            {
                "event_type": "execve",
                "timestamp": data.get("UtcTime", "").replace(" ", "T") + "+00:00",
                "pid": int(data.get("ProcessId") or 0),
                "ppid": int(data.get("ParentProcessId") or 0),
                "uid": 0 if data.get("User") == "root" else 1000,
                "ses": None if session in _UNSET else int(session),
                "comm": exe.rsplit("/", 1)[-1][:15],
                "exe": exe,
                "cwd": data.get("CurrentDirectory"),
                "args": split(data.get("CommandLine", "")),
                "hostname": "recorded",
                "success": True,
            }
        )
    return sorted(found, key=lambda e: e["timestamp"])


def _unquoted(value: str) -> str:
    value = value.strip()
    if value.startswith('"'):
        return value.strip('"')
    if re.fullmatch(r"(?:[0-9A-F]{2}){2,}", value):
        return bytes.fromhex(value).decode("utf-8", "replace").replace("\0", " ")
    return value


def from_audit(text: str) -> list[dict]:
    """Most of these files hold only the command lines, so no parents."""
    records: dict[str, dict[str, str]] = defaultdict(dict)
    for kind, when, serial, rest in _AUDIT.findall(text):
        records[f"{when}:{serial}"].setdefault(kind, rest)
    found = []
    for kinds in records.values():
        if "EXECVE" in kinds:
            args = [_unquoted(v) for _, v in _ARG.findall(kinds["EXECVE"])]
        elif "PROCTITLE" in kinds:
            title = kinds["PROCTITLE"].partition("proctitle=")[2]
            args = split(_unquoted(title))
        else:
            continue
        if not args:
            continue
        called = re.search(r'\bexe="?([^"\s]+)', kinds.get("SYSCALL", ""))
        exe = called.group(1) if called else args[0]
        found.append(
            {
                "event_type": "execve",
                "comm": exe.rsplit("/", 1)[-1][:15],
                "exe": exe if exe.startswith("/") else "",
                "args": args,
                "success": True,
            }
        )
    return found


def judge(folder: Path) -> dict | None:
    alerts, hints, chains, count = Counter(), Counter(), [], 0
    for path in sorted(folder.glob("*.log")):
        text = path.read_text("utf-8", "replace")
        linked = is_sysmon(text)
        events = from_sysmon(text) if linked else from_audit(text)
        count += len(events)
        engine = ChainEngine()
        for i, event in enumerate(events):
            verdict = score_event(event)
            line = " ".join(event["args"])[:160]
            if verdict["is_threat"]:
                alerts[f"{verdict['summary']} <- {line}"] += 1
            else:
                for signal in tag_event(event):
                    hints[f"{signal.name} <- {line}"] += 1
            if linked:
                engine.ingest(f"{i}-0", event)
        chains += [f"{c.severity}: {c.title}" for c in engine.chains()]
    if not count:
        return None
    return {
        "attack": "/".join(folder.parts[-2:]),
        "programs": count,
        "alerts": dict(alerts.most_common()),
        "hints": dict(hints.most_common()),
        "chains": chains,
    }


def main() -> None:
    root = Path(sys.argv[1])
    folders = sorted({p.parent for p in root.rglob("*.log")})
    rows = [row for folder in folders if (row := judge(folder))]
    if "--json" in sys.argv:
        print(json.dumps(rows, indent=1))
        return
    for r in rows:
        said = "ALERT" if r["alerts"] else "chain" if r["chains"] else "-"
        print(f"{said:<6}{r['programs']:>7}  {r['attack']}")
    hit = sum(bool(r["alerts"] or r["chains"]) for r in rows)
    print(f"\n{hit} of {len(rows)} attacks reported")
    print(f"{len(folders) - len(rows)} folders without any start of a program")


if __name__ == "__main__":
    main()
