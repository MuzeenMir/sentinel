"""One process serves all sign-ins and token checks, so hashing may not stop it."""

import ast
import subprocess
import sys
import textwrap
from pathlib import Path

_SOURCE = Path(__file__).parents[1] / "auth-service" / "app.py"


def _aside() -> str:
    """The function alone: the module needs a database to be imported."""
    tree = ast.parse(_SOURCE.read_text())
    (found,) = (n for n in tree.body if getattr(n, "name", "") == "_aside")
    return ast.unparse(found)


def test_others_are_answered_while_a_password_is_hashed():
    script = (
        textwrap.dedent("""
        from gevent import monkey; monkey.patch_all()
        import sys, gevent, bcrypt
        from typing import Any, Callable
        """)
        + _aside()
        + textwrap.dedent("""
        salt = bcrypt.gensalt(12)
        hashing = gevent.spawn(_aside, bcrypt.hashpw, b"x", salt)
        turns = 0
        while not hashing.ready():
            gevent.sleep(0.005)
            turns += 1
        assert bcrypt.checkpw(b"x", hashing.get())
        print(turns)
        """)
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=30
    )
    assert done.returncode == 0, done.stderr
    assert int(done.stdout) > 3


def test_every_password_is_hashed_aside():
    calls = [
        ast.unparse(node)
        for node in ast.walk(ast.parse(_SOURCE.read_text()))
        if isinstance(node, ast.Call)
        and ast.unparse(node.func) in ("bcrypt.hashpw", "bcrypt.checkpw")
    ]
    assert len(calls) == 1 and "dummy-password" in calls[0]
