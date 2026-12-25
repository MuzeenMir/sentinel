"""Notices when this host has stopped being watched.

A stopped sensor looks exactly like a quiet host, except that no host is ever
quiet: the health checks of Sentinel's own containers run a command every 30
seconds. So when nothing at all has arrived for some minutes, nobody is looking.

Progress is judged by whether something changes while we watch, by our own clock,
not by comparing times. A host that was suspended, or whose clock was set, is not
mistaken for one that went blind.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, NamedTuple, Optional

PROBLEMS = {
    "sensor": "This host is NOT being watched. Its sensor has reported nothing",
    "detector": "New alerts are NOT being raised. The detector has not moved on",
    "database": "Alerts are NOT being raised or sent. The database has been away",
}
_AGAIN = {
    "sensor": "This host is being watched again. Its sensor was silent",
    "detector": "Alerts are being raised again. The detector had stopped",
    "database": "Alerts are being raised and sent again. The database was away",
}
_WHAT_TO_DO = "On the host, run: sudo sentinel-node doctor"


class State(NamedTuple):
    bad: Optional[bool]  # None while it cannot be told yet
    since: datetime


class NodeWatch:
    def __init__(
        self,
        redis_client: Any,
        after: float,
        clock: Callable[[], float],
        stream: str = "node:events",
        group: str = "node-detector",
    ):
        self.redis = redis_client
        self.after = after
        self.clock = clock
        self.stream = stream
        self.group = group
        self.hostname: Optional[str] = None
        # What -> (what it looked like, when it came to look so, seen changing)
        self._last: dict[str, tuple[Any, float, bool]] = {}

    def look(self, database_answers: bool) -> dict[str, State]:
        newest, event = self._newest()
        if event:
            self.hostname = event.get("hostname") or self.hostname
        return {
            "sensor": self._still("sensor", newest or "nothing yet", _time_of(newest)),
            "detector": self._still("detector", self._waiting(newest)),
            "database": self._still("database", None if database_answers else "away"),
        }

    def _still(self, what: str, looks: Any, since: Optional[datetime] = None) -> State:
        """Bad if it has looked the same for too long. ``None`` is never bad."""
        now = self.clock()
        before, changed_at, moved = self._last.get(what, (looks, now, False))
        if looks != before:
            changed_at, moved = now, True
        self._last[what] = (looks, changed_at, moved)
        age = now - changed_at
        started = datetime.now(timezone.utc) - timedelta(seconds=age)
        if looks is None:
            return State(False, started)
        bad = True if age >= self.after else False if moved else None
        return State(bad, since or started)

    def _newest(self) -> tuple[Optional[str], dict[str, Any]]:
        for event_id, fields in self.redis.xrevrange(self.stream, count=1):
            try:
                event = json.loads(fields.get(b"event") or fields.get("event"))
            except (ValueError, TypeError):
                event = {}
            return _text(event_id), event if isinstance(event, dict) else {}
        return None, {}

    def _waiting(self, newest: Optional[str]) -> Any:
        """Where the detector is, or None if it has nothing left to do."""
        if newest is None:
            return None
        for group in self.redis.xinfo_groups(self.stream):
            if _text(group["name"]) == self.group:
                # Not how much it has taken: one that fails and starts over takes
                # new events each time and finishes none.
                if group["pending"]:
                    oldest = self.redis.xpending(self.stream, self.group)["min"]
                    return _text(oldest)
                at = _text(group["last-delivered-id"])
                return None if at == newest else at
        return "never started"


def _text(value: Any) -> str:
    return value.decode() if isinstance(value, bytes) else str(value)


def _time_of(event_id: Optional[str]) -> Optional[datetime]:
    """Stream ids start with the arrival time in milliseconds."""
    if event_id is None:
        return None
    return datetime.fromtimestamp(int(event_id.split("-")[0]) / 1000, timezone.utc)


def event(what: str, since: str, over: bool, hostname: Optional[str]) -> dict[str, Any]:
    """The message for a problem that began at ``since``, or that it is over."""
    began = f"since {datetime.fromisoformat(since):%Y-%m-%d %H:%M} UTC"
    if over:
        text = f"{_AGAIN[what]} {began}. Check what happened on it meanwhile."
    else:
        text = f"{PROBLEMS[what]} {began}. {_WHAT_TO_DO}"
    name = f"{what}-{since}{'-over' if over else ''}"
    return {
        "type": "node_health",
        "id": name,
        "alert_id": name,
        "severity": "medium" if over else "critical",
        "description": text,
        "timestamp": datetime.now(timezone.utc).isoformat() if over else since,
        **({"hostname": hostname} if hostname else {}),
    }


LOST_KEY = "node:events:lost"
_NOT_AGAIN_FOR = timedelta(hours=1)


def lost_events(redis_client: Any) -> Optional[tuple[str, str]]:
    """(when, why) the collector last had to give up on events, or None."""
    found = {_text(k): _text(v) for k, v in redis_client.hgetall(LOST_KEY).items()}
    return (found["at"], found.get("why", "unknown")) if "at" in found else None


def is_news(at: str, told: dict[str, str]) -> bool:
    """Losing goes on for a while, so it is told once an hour. What happens in
    between is told when the hour is over, not never."""
    if at == told.get("lost"):
        return False
    sent = told.get("lost_sent")
    now = datetime.now(timezone.utc)
    return not sent or now - datetime.fromisoformat(sent) >= _NOT_AGAIN_FOR


def lost_event(at: str, why: str, hostname: Optional[str]) -> dict[str, Any]:
    return {
        "type": "node_health",
        "id": f"lost-{at}",
        "alert_id": f"lost-{at}",
        "severity": "critical",
        "description": "Some commands run on this host were NOT checked, because "
        f"{why}. Someone may have caused that to hide another. Look at what ran "
        f"up to {datetime.fromisoformat(at):%Y-%m-%d %H:%M} UTC.",
        "timestamp": at,
        **({"hostname": hostname} if hostname else {}),
    }
