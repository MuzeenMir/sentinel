#!/usr/bin/env python3
"""Check on an installed node that an approved action really takes effect.

    sudo python3 deploy/node/containment_check.py

Starts a small script from a temporary directory. It only writes the time to a
file, but running a program from there is something the detector reports. The
check then does what an operator would: finds it in the console's API, freezes
it, releases it, and lets a second freeze expire. It also blocks and releases an
address that nobody uses. It touches no other data.
Exits non-zero at the first thing that is not as it should be.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

CORE = Path(__file__).resolve().parents[2]
API = "http://127.0.0.1:3000"
SCRIPT = """#!/bin/bash
while :; do date +%s%N > "$1"; sleep 0.2; done
"""
session: dict[str, str] = {}


def setting(name: str) -> str:
    for line in (CORE / ".env").read_text().splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1]
    raise SystemExit(f"{name} is not set")


def call(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    request = urllib.request.Request(
        API + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Content-Type": "application/json", **session},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:
            return reply.status, json.loads(reply.read() or b"{}")
    except urllib.error.HTTPError as error:
        text = error.read()
        try:
            return error.code, json.loads(text or b"{}")
        except ValueError:  # from the console's web server, not from the API
            return error.code, {"error": f"{error.code} {text[:200]!r}"}


def expect(what: str, condition: object, detail: object = "") -> None:
    print(f"  {'ok  ' if condition else 'FAIL'}  {what}", flush=True)
    if not condition:
        raise SystemExit(f"{what}: {detail}")


def wait_for(find, seconds: float):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if found := find():
            return found
        time.sleep(1)
    return None


def main() -> None:
    status, body = call(
        "POST",
        "/api/v1/auth/login",
        {"username": setting("ADMIN_USERNAME"), "password": setting("ADMIN_PASSWORD")},
    )
    expect("the admin can sign in", status == 200, body.get("error"))
    session["Authorization"] = f"Bearer {body['access_token']}"

    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        script, clock = Path(directory, "ticker"), Path(directory, "clock")
        script.write_text(SCRIPT)
        script.chmod(0o755)
        ticker = subprocess.Popen([script, clock], start_new_session=True)
        try:
            check(ticker.pid, clock)
        finally:
            for name in ("-CONT", "-KILL"):
                subprocess.run(["kill", name, "--", f"-{ticker.pid}"], check=False)
            ticker.wait()


def check(pid: int, clock: Path) -> None:
    def working() -> bool:
        before = clock.read_text()
        time.sleep(1)
        return clock.read_text() != before

    def find():
        for summary in call("GET", "/api/v1/chains")[1].get("chains", []):
            _, chain = call("GET", f"/api/v1/chains/{summary['chain_id']}")
            for node in chain.get("graph", {}).get("nodes", []):
                if node["pid"] == pid:
                    return {"chain_id": chain["chain_id"], "node_id": node["id"]}
        return None

    found = wait_for(find, 60)
    expect("the process was reported", found)
    expect("it is running", working())

    target = {**found, "ttl_seconds": 60}
    status, body = call("POST", "/api/v1/containment/process", target)
    expect("an admin can freeze it", status == 201, body)
    expect("it stops working", not working())

    action = body["enforcement_action"]["action_id"]
    status, body = call("POST", f"/api/v1/containment/{action}/release")
    expect("it can be released", status == 200, body)
    expect("it resumes", working())

    status, body = call("POST", "/api/v1/containment/process", target)
    expect("it can be frozen again", status == 201 and not working(), body)
    expect("the freeze ends by itself", wait_for(working, 120))

    # An address set aside for documentation, so nothing real is cut off.
    status, body = call(
        "POST",
        "/api/v1/containment/address",
        {"address": "203.0.113.9", "reason": "containment check", "ttl_seconds": 60},
    )
    expect("an admin can block an address", status == 201, body)
    action = body["enforcement_action"]["action_id"]
    status, body = call("POST", f"/api/v1/containment/{action}/release")
    expect("the block can be lifted", status == 200, body)

    _, log = call("GET", "/api/v1/audit/events?limit=50")
    actions = {event["action"] for event in log.get("events", [])}
    needed = {"enforcement_authorized", "enforcement_applied", "enforcement_reverted"}
    expect("every step is in the audit log", needed <= actions, actions)


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("run this with sudo: it signs in with the password in .env")
    main()
