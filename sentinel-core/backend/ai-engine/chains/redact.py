"""Mask common secret shapes in argv before a chain snapshot is stored.

Best effort: it catches conventional flags and well-known token formats. It is
not a guarantee that no secret reaches the database.
"""

from __future__ import annotations

import re

MASK = "[redacted]"
_MAX_ARG = 400
# Cut before matching. argv can be megabytes chosen by an attacker, and several
# patterns below take quadratic time on input built for it.
_MAX_SCAN = 600
_MAX_TOTAL = 4000
_MAX_ARGS = 40
_WORD = (
    r"(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|credential)"
)

_SECRET_FLAG = re.compile(rf"--?[\w-]*{_WORD}[\w-]*", re.IGNORECASE)
# A whole argument, whose value may itself contain spaces or quotes.
_ASSIGNMENT = re.compile(
    rf"((?:--?)?[\w-]*{_WORD}[\w-]*=).+", re.IGNORECASE | re.DOTALL
)
_INLINE = (
    # The same flags inside one string, as in sh -c "mysql --password x"
    (
        re.compile(rf"(--?[\w-]*{_WORD}[\w-]*\s+)[^\s\"'&;|-][^\s\"'&;|]*", re.I),
        rf"\1{MASK}",
    ),
    # Tools whose password flag does not say so. Their user name is kept.
    (re.compile(r"(\bsshpass\s+-p\s*)[^\s\"';&|]+"), rf"\1{MASK}"),
    (
        re.compile(
            r"(\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^;&|]*?\s-p)[^\s\"';&|]+"
        ),
        rf"\1{MASK}",
    ),
    (
        re.compile(
            r"(\b(?:curl|wget)\b[^;&|]*?\s(?:-u|--user|-U|--proxy-user)[\s=]*[^\s:\"';&|]+:)[^\s\"';&|]+"
        ),
        rf"\1{MASK}",
    ),
    # name=value, name: value, --name=value
    (
        re.compile(rf"({_WORD}[\w-]*[\"']?\s*[=:]\s*[\"']?)[^\s\"'&;]+", re.IGNORECASE),
        rf"\1{MASK}",
    ),
    # scheme://user:password@host
    (re.compile(r"(\w+://[^\s/:@]+:)[^\s@/]+(@)"), rf"\1{MASK}\2"),
    (
        re.compile(r"((?:authorization|cookie)\s*:\s*)[^\"'\r\n]+", re.IGNORECASE),
        rf"\1{MASK}",
    ),
    (re.compile(r"((?:bearer|basic)\s+)[\w.~+/=-]{8,}", re.IGNORECASE), rf"\1{MASK}"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), MASK),
    (re.compile(r"\b(?:gh[pousr]_|github_pat_|xox[abpr]-|sk-)[\w-]{16,}"), MASK),
    (re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+"), MASK),
)


def _redact_tool_flags(args: list[str]) -> list[str]:
    """Apply the per-tool rules to a command given as separate arguments."""
    program = args[0].rsplit("/", 1)[-1] if args else ""
    out = list(args)
    for i, arg in enumerate(args[1:], start=1):
        after = args[i - 1]
        if program == "sshpass" and (
            after == "-p" or arg.startswith("-p") and arg != "-p"
        ):
            out[i] = MASK if after == "-p" else f"-p{MASK}"
            break  # what follows is the command sshpass runs
        if program.startswith(("mysql", "mariadb")) and re.match(r"-p.", arg):
            out[i] = f"-p{MASK}"
        if program in {"curl", "wget"} and ":" in arg:
            joined = re.match(r"(-u|-U|--user=|--proxy-user=)([^:]+:)", arg)
            if after in {"-u", "--user", "-U", "--proxy-user"}:
                out[i] = arg.split(":", 1)[0] + f":{MASK}"
            elif joined:
                out[i] = joined.group(0) + MASK
    return out


def redact_args(args: list[str]) -> list[str]:
    """A bounded copy of ``args`` with secrets masked."""
    kept: list[str] = []
    budget = _MAX_TOTAL
    for arg in args[:_MAX_ARGS]:
        if budget <= 0:
            break
        kept.append(arg[: min(_MAX_SCAN, budget)])
        budget -= len(kept[-1])

    runs_string = "-c" in kept[1:3]
    out: list[str] = []
    mask_next = False
    for arg in _redact_tool_flags(kept):
        if mask_next and not arg.startswith("--"):
            out.append(MASK)
            mask_next = False
            continue
        mask_next = bool(_SECRET_FLAG.fullmatch(arg))
        if not runs_string:
            # Not for sh -c, where the rest of the string is the command.
            arg = _ASSIGNMENT.sub(rf"\1{MASK}", arg) if _ASSIGNMENT.match(arg) else arg
        for pattern, replacement in _INLINE:
            arg = pattern.sub(replacement, arg)
        out.append(arg if len(arg) <= _MAX_ARG else arg[:_MAX_ARG] + "…")
    if len(args) > len(kept):
        out.append(f"… {len(args) - len(kept)} more")
    return out
