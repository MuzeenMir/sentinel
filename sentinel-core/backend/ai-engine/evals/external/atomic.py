"""Run the detector over the Linux tests of Atomic Red Team.

    python evals/external/atomic.py linux-index.yaml [--json]

The file is atomics/Indexes/linux-index.yaml of
https://github.com/redcanaryco/atomic-red-team (MIT), which is not in this
repository. Nothing in it is run. Each script is read as if someone typed it: one
start of a program per command. What a shell does by itself, such as echo and
redirects, is left out, because a node does not see it either.
"""

from __future__ import annotations

import json
import re
import shlex
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from node_scoring import score_event  # noqa: E402

_BUILTIN = set(
    "echo printf cd export set unset alias source . : test [ [[ history eval "
    "exec read local return exit trap ulimit umask wait type declare shift "
    "if then else elif fi for while until do done case esac in function { } ( ) !".split()
)
_LEADING = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "("}


def programs(script: str, keep: frozenset[str] = frozenset()) -> list[list[str]]:
    """``keep`` names builtins to return as well."""
    script = re.sub(r"\\\r?\n", " ", script)
    # Commands within text are run as well. Outside of it, parentheses end one below.
    inner = re.findall(r"`([^`]+)`", script)
    inner += re.findall(r'"[^"\n]*?\$\(([^()]+)\)', script)
    script = "\n".join([script, *inner])
    found = []
    for line in script.splitlines():
        lexer = shlex.shlex(line, posix=True, punctuation_chars=";|&<>()")
        lexer.whitespace_split, lexer.commenters = True, "#"
        try:
            tokens = list(lexer)
        except ValueError:
            tokens = line.split()
        command: list[str] = []
        skip = False
        for token in [*tokens, ";"]:
            if skip:
                skip = False
            elif token and set(token) <= set("<>&") and set(token) & set("<>"):
                skip = True  # a redirect and its file
                if command and command[-1] in ("1", "2"):
                    command.pop()  # as in 2>file
            elif token and set(token) <= set(";|&()"):
                while command and (
                    command[0] in _LEADING or re.match(r"\w+=", command[0])
                ):
                    command = command[1:]
                if command and command[0] not in _BUILTIN - keep:
                    found.append(command)
                command = []
            else:
                command.append(token)
    return found


def with_children(argv: list[str]) -> list[list[str]]:
    """sudo and nohup start the command they were given, which a node sees too."""
    if argv[0] in ("nohup", "setsid") and len(argv) > 1 and argv[1][0] != "-":
        return [argv, *with_children(argv[1:])]
    if argv[0] == "sudo":
        rest = argv[1:]
        while rest and (rest[0].startswith("-") or re.match(r"\w+=", rest[0])):
            rest = rest[2:] if rest[0] in ("-u", "-g") else rest[1:]
        if rest:
            return [argv, *with_children(rest)]
    return [argv]


def tests(index: Path) -> list[dict]:
    found = {}
    for techniques in yaml.safe_load(index.read_text()).values():
        for technique, about in techniques.items():
            for test in about.get("atomic_tests") or []:
                executor = test.get("executor") or {}
                if "linux" not in test["supported_platforms"]:
                    continue
                if executor.get("name") not in ("sh", "bash"):
                    continue
                script = executor.get("command") or ""
                for name, value in (test.get("input_arguments") or {}).items():
                    script = script.replace(f"#{{{name}}}", str(value.get("default")))
                script = script.replace("PathToAtomicsFolder", "/opt/atomics")
                found[test.get("auto_generated_guid") or test["name"]] = {
                    "attack": f"{technique} {test['name']}",
                    "script": script,
                }
    return list(found.values())


def judge(test: dict) -> dict:
    alerts = []
    started = [c for argv in programs(test["script"]) for c in with_children(argv)]
    for argv in started:
        verdict = score_event(
            {"comm": argv[0].rsplit("/", 1)[-1][:15], "exe": argv[0], "args": argv}
        )
        if verdict["is_threat"]:
            alerts.append(f"{verdict['summary']} <- {' '.join(argv)[:140]}")
    return {"attack": test["attack"], "programs": len(started), "alerts": alerts}


def main() -> None:
    rows = [judge(t) for t in tests(Path(sys.argv[1]))]
    rows = [r for r in rows if r["programs"]]
    if "--json" in sys.argv:
        print(json.dumps(rows, indent=1))
        return
    for r in rows:
        print("ALERT" if r["alerts"] else "-    ", r["attack"])
    print(f"\n{sum(bool(r['alerts']) for r in rows)} of {len(rows)} attacks reported")


if __name__ == "__main__":
    main()
