"""One process serves everyone, so nothing in it may wait on the event loop."""

import ast
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

_SOURCE = Path(__file__).parents[1] / "asgi_app.py"
_WAITS = (
    "requests.",
    "core.redis_client.",
    "core.record_request",
    "time.sleep",
    "require_current_user",
    "require_role",
    "_require_chain_reader",
    "_count",
    "_add_to",
)


def _calls(node, in_async=False):
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.AsyncFunctionDef):
            yield from _calls(child, True)
        elif isinstance(child, (ast.FunctionDef, ast.Lambda)):
            yield from _calls(child, False)
        else:
            if in_async and isinstance(child, ast.Call):
                yield child
            yield from _calls(child, in_async)


def test_async_code_calls_nothing_that_waits():
    found = [
        f"line {call.lineno}: {ast.unparse(call.func)}"
        for call in _calls(ast.parse(_SOURCE.read_text()))
        if ast.unparse(call.func).startswith(_WAITS)
    ]
    assert found == []


def test_a_slow_answer_for_one_does_not_hold_up_another():
    import asgi_app

    asked = threading.Event()

    def slow(*_args, **_kwargs):
        asked.set()
        time.sleep(1.5)
        return SimpleNamespace(status_code=200, content=b"{}", json=dict)

    user = {"id": 1, "tenant_id": 1, "role": "admin"}
    with (
        patch.object(asgi_app, "require_current_user", lambda _request: user),
        patch.object(asgi_app.core, "get_internal_service_token", lambda: "t"),
        patch.object(asgi_app.requests, "post", slow),
        TestClient(asgi_app.asgi) as client,
    ):
        ask = threading.Thread(
            target=client.post, args=("/api/v1/copilot/ask",), kwargs={"json": {}}
        )
        ask.start()
        assert asked.wait(5)
        started = time.monotonic()
        assert client.get("/no-such-page").status_code == 404
        took = time.monotonic() - started
        ask.join()
    assert took < 1
