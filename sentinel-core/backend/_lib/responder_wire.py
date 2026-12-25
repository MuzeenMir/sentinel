"""Wire format between the policy orchestrator and the node responder.

One request and one reply per connection, each a line of JSON. Requests are
signed: the socket is only mounted into the services that need it, and the
signature means a mistake in that wiring is not enough to control the host.

Standard library only, because the responder image installs nothing else.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import socket
import time
from typing import Any, Optional

KEY_ENV = "NODE_RESPONDER_KEY"
SOCKET_ENV = "NODE_RESPONDER_SOCKET"
DEFAULT_SOCKET = "/run/sentinel/responder.sock"
MAX_MESSAGE = 1_000_000
# Shorter than a caller waits, so a request is never started after its caller
# has given up on it.
MAX_AGE_SECONDS = 10
_MIN_KEY = 32


class ResponderError(RuntimeError):
    """The responder could not be reached or refused the request."""


class NotDone(ResponderError):
    """The host is certainly unchanged: the request was refused or never sent."""


class Declined(NotDone):
    """The responder understood the request and will not carry it out."""


def load_key() -> bytes:
    """The shared key. Raises rather than run with a missing or weak one."""
    key = os.environ.get(KEY_ENV, "")
    if len(key) < _MIN_KEY or key.startswith("replace-with"):
        raise NotDone(f"{KEY_ENV} must be a random value of 32+ characters")
    return key.encode()


def _mac(key: bytes, body: str) -> str:
    return hmac.new(key, body.encode(), hashlib.sha256).hexdigest()


def seal(key: bytes, operation: str, arguments: dict[str, Any]) -> bytes:
    body = json.dumps(
        {
            "op": operation,
            "args": arguments,
            "at": time.time(),
            "nonce": secrets.token_hex(16),
        }
    )
    return json.dumps({"body": body, "mac": _mac(key, body)}).encode() + b"\n"


class Opener:
    """Verifies requests, each at most once."""

    def __init__(self, key: bytes):
        self._key = key
        self._seen: dict[str, float] = {}

    def open(self, raw: bytes, now: Optional[float] = None) -> tuple[str, dict]:
        now = time.time() if now is None else now
        try:
            envelope = json.loads(raw)
            body, mac = envelope["body"], envelope["mac"]
            genuine = hmac.compare_digest(_mac(self._key, body), mac)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise ResponderError("malformed request") from exc
        if not genuine:
            raise ResponderError("bad signature")
        request = json.loads(body)
        if abs(now - request["at"]) > MAX_AGE_SECONDS:
            raise ResponderError("stale request")
        self._seen = {
            n: at for n, at in self._seen.items() if now - at <= 2 * MAX_AGE_SECONDS
        }
        if request["nonce"] in self._seen:
            raise ResponderError("repeated request")
        self._seen[request["nonce"]] = now
        return request["op"], request["args"]


def read_line(connection: socket.socket) -> bytes:
    data = b""
    while not data.endswith(b"\n"):
        chunk = connection.recv(65536)
        if not chunk:
            break
        data += chunk
        if len(data) > MAX_MESSAGE:
            raise ResponderError("message too large")
    return data


def call(operation: str, timeout: float = 15.0, **arguments: Any) -> dict[str, Any]:
    """Ask the responder to do something.

    Raises ``NotDone`` if it did not, and ``ResponderError`` if it may have.
    """
    path = os.environ.get(SOCKET_ENV, DEFAULT_SOCKET)
    request = seal(load_key(), operation, arguments)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            try:
                connection.connect(path)
            except OSError as exc:
                raise NotDone(f"node responder unavailable: {exc}") from exc
            connection.sendall(request)
            reply = json.loads(read_line(connection) or b"null")
    except (OSError, ValueError) as exc:
        raise ResponderError(f"node responder unavailable: {exc}") from exc
    if not isinstance(reply, dict):
        raise ResponderError("node responder closed the connection")
    if not reply.get("ok"):
        kind = ResponderError
        if reply.get("refused"):
            kind = Declined if reply.get("declined") else NotDone
        raise kind(str(reply.get("error", "refused")))
    return reply["result"]
