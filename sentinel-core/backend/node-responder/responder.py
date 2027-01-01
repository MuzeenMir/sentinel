"""Node responder: the only part of Sentinel that can change the host.

It listens on a unix socket, never on the network, and offers a closed set of
reversible operations. It decides nothing. Who may ask, for how long, and what
gets recorded is settled by the policy orchestrator before a request is signed.
The kernel holds the effect, and the orchestrator's database holds what is needed
to undo it. All it remembers is which processes each freeze stopped, so that one
can be undone when the answer was lost, or without ending another.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import socketserver
import sys
from typing import Any, Callable

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from _lib.responder_wire import (  # noqa: E402
    DEFAULT_SOCKET,
    SOCKET_ENV,
    Opener,
    ResponderError,
    load_key,
    read_line,
)
import firewall  # noqa: E402
import processes  # noqa: E402
import reach  # noqa: E402

logger = logging.getLogger("node_responder")


class Responder:
    def __init__(self, control=None, fw=None):
        self.control = control or processes.ProcessControl()
        self.firewall = fw or firewall.Firewall()
        self.operations: dict[str, Callable[..., dict]] = {
            "status": self.status,
            "freeze": lambda pid, seen_at, freeze_id: self.control.freeze(
                int(pid), float(seen_at), str(freeze_id)
            ),
            "thaw": lambda processes=None, boot_id="", freeze_id="": (
                self.control.thaw(processes, str(boot_id), str(freeze_id))
            ),
            # These two only look.
            "reach_process": lambda pid, seen_at: reach.of_process(
                self.control, int(pid), float(seen_at)
            ),
            "reach_address": lambda address: reach.of_address(
                self.control.table, self.firewall.check(str(address))
            ),
            "block": lambda address: self.firewall.add(str(address), "blocked"),
            "unblock": lambda address: self.firewall.remove(str(address), "blocked"),
            "limit": lambda address: self.firewall.add(str(address), "limited"),
            "unlimit": lambda address: self.firewall.remove(str(address), "limited"),
        }

    def status(self) -> dict[str, Any]:
        self.firewall.ensure()
        return {"boot_id": self.control.table.boot_id(), "firewall": True}

    def undo(self, operation: str, result: dict) -> None:
        """Take back something whose caller never heard that it was done."""
        if operation == "freeze":
            self.control.thaw(freeze_id=result["freeze_id"])
        elif operation == "block":
            self.firewall.remove(result["address"], "blocked")
        elif operation == "limit":
            self.firewall.remove(result["address"], "limited")

    def handle(self, operation: str, arguments: dict) -> dict[str, Any]:
        run = self.operations.get(operation)
        if run is None:
            return _refusal("unknown operation")
        try:
            result = run(**arguments)
        except (processes.Refused, firewall.Refused) as exc:
            logger.warning("refused %s: %s", operation, exc)
            return {**_refusal(str(exc)), "declined": True}
        except TypeError as exc:
            return {"ok": False, "error": f"bad arguments: {exc}"}
        except Exception:  # noqa: BLE001 - one failure must not end the service
            logger.exception("%s failed", operation)
            return {"ok": False, "error": f"{operation} failed; see the log here"}
        logger.info("%s %s", operation, json.dumps(arguments)[:300])
        return {"ok": True, "result": result}


def _refusal(error: str) -> dict[str, Any]:
    """The host was not changed, so there is nothing for the caller to undo."""
    return {"ok": False, "error": error, "refused": True}


def make_server(path: str, key: bytes, responder: Responder):
    opener = Opener(key)

    class Handler(socketserver.StreamRequestHandler):
        timeout = 10

        def handle(self) -> None:
            operation = ""
            try:
                operation, arguments = opener.open(read_line(self.connection))
                reply = responder.handle(operation, arguments)
            except ResponderError as exc:
                logger.warning("rejected: %s", exc)
                reply = _refusal(str(exc))
            except OSError:
                return
            try:
                self.wfile.write(json.dumps(reply).encode() + b"\n")
            except OSError:
                # The caller gave up and will report failure. Make that true.
                logger.warning("%s: caller has gone; undoing", operation)
                if reply["ok"]:
                    responder.undo(operation, reply["result"])

    # One request at a time: overlapping freezes of one tree would each record
    # only part of it.
    return socketserver.UnixStreamServer(path, Handler)


def main() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    key = load_key()
    path = os.environ.get(SOCKET_ENV, DEFAULT_SOCKET)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if os.path.exists(path):
        os.unlink(path)
    responder = Responder()
    responder.status()  # fail now if the firewall is unusable, not at an incident
    # For root and the group compose gives the two services that may ask.
    os.umask(0o117)
    with make_server(path, key, responder) as server:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        logger.info("listening on %s", path)
        server.serve_forever()


if __name__ == "__main__":
    main()
