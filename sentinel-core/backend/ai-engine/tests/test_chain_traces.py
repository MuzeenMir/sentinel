"""Hold the chain engine to its measured behaviour on recorded real processes.

See evals/chains/README.md for how traces are made and what they do not show.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "evals", "chains"))

from run import evaluate

_ROWS = {(r["kind"], r["name"], r["session"]): r for r in evaluate()}

# Behaviour we know is wrong. Listed so that it stays visible and so that a fix
# or a regression changes this file.
KNOWN_MISSES = {
    # Every parent is an unreported fork and there is no session to infer from.
    ("attack", "subshell_exfil", False),
}
# Correct, but not an attack: MariaDB's package installs a program that runs as
# root for everyone (auth_pam_tool), which an admin may well want to know.
KNOWN_FALSE_POSITIVES = {
    ("benign", "holdout_apt_mail_db", True),
    ("benign", "holdout_apt_mail_db", False),
}


@pytest.mark.parametrize("key", sorted(_ROWS), ids=str)
def test_trace(key):
    expected = key[0] == "attack"
    if key in KNOWN_MISSES | KNOWN_FALSE_POSITIVES:
        expected = not expected
    assert bool(_ROWS[key]["chains"]) is expected, _ROWS[key]


def test_most_attack_traces_raise_no_per_event_alert():
    """The reason chains exist. If this drops, the comparison is stale."""
    attacks = [r for k, r in _ROWS.items() if k[0] == "attack" and k[2]]
    silent = [r["name"] for r in attacks if r["alerts"] == 0]
    assert len(attacks) == 7 and len(silent) == 6
