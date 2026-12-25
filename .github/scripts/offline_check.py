#!/usr/bin/env python3
"""Check on an installed node that alerts are explained and acted on offline.

Raises an alert by running a harmless script from a temporary directory, waits
for the model on this host to explain it, approves the proposed action the way
an admin does, and takes it back.
"""

import runpy
import subprocess
import tempfile
import time
from pathlib import Path

node = runpy.run_path("/opt/sentinel/deploy/node/containment_check.py")
call, expect, setting = node["call"], node["expect"], node["setting"]


def explained(directory: str):
    """The proposal for our script, once the model has explained the alert."""
    _, body = call("GET", "/api/v1/copilot/proposals?limit=200")
    for item in body.get("proposals", []):
        # A script's program is its interpreter, so look in the summary.
        if directory in (item.get("summary") or "") and item.get("triage_text"):
            return item
    return None


def main() -> None:
    status, body = call(
        "POST",
        "/api/v1/auth/login",
        {"username": setting("ADMIN_USERNAME"), "password": setting("ADMIN_PASSWORD")},
    )
    expect("the admin can sign in", status == 200, body)
    node["session"]["Authorization"] = f"Bearer {body['access_token']}"

    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        script, clock = Path(directory, "ticker"), Path(directory, "clock")
        script.write_text(node["SCRIPT"])
        script.chmod(0o755)
        ticker = subprocess.Popen([script, clock], start_new_session=True)

        def working() -> bool:
            before = clock.read_text()
            time.sleep(1)
            return clock.read_text() != before

        try:
            started, item = time.monotonic(), None
            while not item and time.monotonic() - started < 900:
                time.sleep(20)
                item = explained(directory)
            expect("the model explained the alert", item)
            print(f"\nAfter {time.monotonic() - started:.0f} s, on this host's CPU:")
            print(item["triage_text"], end="\n\n")
            cited = f"node_alert:{item['alert_id']}"
            expect("it cites the alert", cited in item["citations"], item["citations"])
            expect("nothing happened without approval", working())

            status, body = call(
                "POST", "/api/v1/enforcement", {"proposal": item["proposal"]}
            )
            expect("an admin can approve", status in (200, 201), body)
            expect("the process stops working", not working())
            action = body["enforcement_action"]["action_id"]
            status, body = call("POST", f"/api/v1/containment/{action}/release")
            expect("it can be released", status == 200 and working(), body)
        finally:
            for name in ("-CONT", "-KILL"):
                subprocess.run(["kill", name, "--", f"-{ticker.pid}"], check=False)
            ticker.wait()


if __name__ == "__main__":
    main()
