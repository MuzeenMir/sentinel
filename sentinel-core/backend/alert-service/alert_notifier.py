"""Sends this node's alerts and attack chains to the configured integrations.

Runs as its own compose service (alert-service image) and only reads the
database. Each integration has a cursor in Redis, the id of the last alert it
was sent, which moves only once a send succeeded. A receiver that was down gets
what it missed, and may get an alert twice; the alert id tells.

An alert the receiver refuses for good must not hold up the ones behind it, or a
crafted file name could silence them all. It is sent again without any text that
came from the host, and if that is refused too, skipped and reported. Likewise
when one alert keeps being answered with an error that could be temporary, but
then it is never skipped.

An attack chain is sent when it is worse than every alert in it, so always if it
was found without one, from steps that are each too ordinary to report. It is sent
again only if it gets worse.

Every integration is also told, whatever severity it asked for, when this host has
stopped being watched and when that is over. See node_watch.py.
"""

from __future__ import annotations

import logging
import os
import sys
import time
from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import redis

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import node_alerts  # noqa: E402
import node_watch  # noqa: E402
from _lib.db import connect  # noqa: E402
from integrations import store  # noqa: E402
from integrations.dispatcher import (  # noqa: E402
    DeliveryError,
    Rejected,
    build_adapter,
)
from integrations.settings import SEVERITIES, levels, worse  # noqa: E402

logger = logging.getLogger(__name__)

# These are built to take everything. Whatever people read, or work through as
# tickets, gets a few single messages and then one summary per cycle.
TAKES_EVERYTHING = {"syslog", "siem_splunk", "siem_elastic"}
SINGLES = 10
EXAMPLES = 5
BATCH = 100
BATCHES = 10  # per delivery, so that a removal takes effect soon
RETRY_FIRST = 10
RETRY_LONGEST = 600
TRIES = 5  # of one alert, before trying it without its details


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _bare(event: dict[str, Any]) -> dict[str, Any]:
    """The same event with nothing in it that a process on the host chose."""
    kept = ("type", "id", "alert_id", "severity", "timestamp", "by_severity")
    # A digest's text is only counts, and ours.
    digest = event["type"] == "digest"
    text = event["description"] if digest else "Details are in the Sentinel console."
    return {**{k: event[k] for k in kept if k in event}, "description": text}


def _news(chains: list[dict], told: dict[str, str], wanted: list[str]) -> list[dict]:
    """The chains that are new, or worse than when they were sent."""
    return [
        chain
        for chain in chains
        if chain["severity"] in wanted
        and all(
            worse(chain["severity"], told.get(known))
            for known in (chain["id"], *chain["merged"])
        )
    ]


def _chain_event(chain: dict[str, Any]) -> dict[str, Any]:
    event = {k: v for k, v in chain.items() if k != "merged"}
    # The same for a repeat, and another one once it is worse.
    return {**event, "alert_id": f"{chain['id']}-{chain['severity']}"}


def _chain_digest(chains: list[dict[str, Any]]) -> dict[str, Any]:
    """One event for the chains beyond the first few, worst first."""
    counts = Counter(chain["severity"] for chain in chains)
    parts = ", ".join(f"{n} {severity}" for severity, n in counts.items())
    return {
        "type": "digest",
        "id": f"chains-{chains[0]['id']}",
        "timestamp": max(chain["timestamp"] for chain in chains),
        "severity": chains[0]["severity"],
        "description": f"{len(chains)} more attack chain"
        f"{'' if len(chains) == 1 else 's'}: {parts}",
        "hostname": chains[0]["hostname"],
        "by_severity": dict(counts),
        "examples": [_chain_event(chain) for chain in chains[:EXAMPLES]],
    }


class Delivery:
    """One pass for one integration."""

    def __init__(
        self, config: dict[str, Any], status: dict[str, Any], stuck: tuple[Any, int]
    ):
        self.name = config["id"]
        self.adapter = build_adapter(config)
        self.status = status
        self.stuck = stuck  # the event that keeps failing, and how often it has
        self.progress = False

    def _accepted(self, event: dict[str, Any]) -> bool:
        try:
            self.adapter.deliver(event)
        except Rejected as exc:
            reason = str(exc)
        except DeliveryError:
            raise
        except Exception as exc:  # noqa: BLE001 - this content cannot be put in a message
            reason = type(exc).__name__
        else:
            self.status["last_success"] = _now()
            self.progress = True
            return True
        logger.warning("Integration %s refused %s: %s", self.name, event["id"], reason)
        return False

    def _note(self, what: str, event: dict[str, Any]) -> None:
        self.status[what] = self.status.get(what, 0) + 1
        self.status[f"last_{what}"] = str(event["id"])

    def send(self, event: dict[str, Any]) -> None:
        try:
            if self._accepted(event):
                return
        except DeliveryError as exc:
            if not exc.answered or not self._goes_through_bare(event):
                raise
            self._note("reduced", event)
            return
        if self._accepted(_bare(event)):
            self._note("reduced", event)
        else:
            logger.error("Integration %s: %s NOT SENT", self.name, event["id"])
            self._note("refused", event)
        # Whichever example was the problem, the others still arrive.
        for example in event.get("examples", ()):
            self.send(example)

    def _goes_through_bare(self, event: dict[str, Any]) -> bool:
        """For a receiver, or a filter in front of it, that stumbles over one
        alert every time without saying that it always will."""
        which, tries = self.stuck
        self.stuck = (event["id"], tries + 1 if which == event["id"] else 1)
        if self.stuck[1] <= TRIES:
            return False
        try:
            return self._accepted(_bare(event))
        except DeliveryError:
            return False  # an outage after all


class AlertNotifier:
    def __init__(
        self,
        redis_client,
        db_connect: Callable[[], Any] = connect,
        clock: Callable[[], float] = time.monotonic,
        heartbeat_path: str = "/tmp/notifier-heartbeat",
        silent_after: float = 300.0,
    ):
        self.redis = redis_client
        self.db_connect = db_connect
        self.clock = clock
        self.heartbeat_path = heartbeat_path
        # One thread each, so that a slow receiver holds up only itself.
        self.pool = ThreadPoolExecutor(max_workers=2 * store.MAX_INTEGRATIONS)
        self.running: dict[str, Future] = {}
        self.failures: dict[str, tuple[int, float]] = {}  # how many, retry when
        self.stuck: dict[str, tuple[Any, int]] = {}
        self.watch = node_watch.NodeWatch(
            redis_client,
            silent_after,
            clock,
            stream=os.environ.get("NODE_EVENT_STREAM", "node:events"),
        )

    def poll_once(self) -> None:
        # Before reading the cursors: a delivery that ends in between would
        # otherwise be repeated from its old one.
        self.running = {i: f for i, f in self.running.items() if not f.done()}
        seen = store.snapshot(self.redis)
        store.forget_removed(self.redis, seen)
        if not seen.configs:
            return
        failed: Exception | None = None
        try:
            with closing(self.db_connect()) as conn:
                newest = node_alerts.newest_id(conn)
                chains = node_alerts.open_chains(conn)
        except Exception as exc:  # noqa: BLE001 - which is itself worth telling
            failed = exc
        self._tell_health(seen, self.watch.look(database_answers=failed is None))
        if failed is not None:
            raise failed
        for config in seen.configs:
            key = config["id"]
            cursor = seen.cursors.get(key)
            if key in self.running:
                continue
            if cursor is None or cursor > newest:
                # Stored before there were cursors, or the database was restored
                # from a backup. Never send history.
                store.set_cursor(self.redis, key, newest)
                cursor = newest
            told = seen.chains.get(key)
            if told is None:
                told = {chain["id"]: chain["severity"] for chain in chains}
                store.set_chains(self.redis, key, told)
            news = _news(chains, told, levels(config["min_severity"]))
            if (cursor < newest or news) and self._due(key):
                self.running[key] = self.pool.submit(
                    self._run,
                    config,
                    (cursor, newest),
                    (chains, news, told),
                    seen.statuses.get(key, {}),
                )

    def _tell_health(self, seen: store.Snapshot, states: dict) -> None:
        lost = node_watch.lost_events(self.redis)
        for config in seen.configs:
            told = seen.health.get(config["id"], {})
            if "lost" not in told:  # what was before it was added is not news
                told = {**told, "lost": lost[0] if lost else ""}
                store.set_health(self.redis, config["id"], told)
            news = [
                (what, told.get(what) or state.since.isoformat(), what in told)
                for what, state in states.items()
                if state.bad is (what not in told)
            ]
            if lost and node_watch.is_news(lost[0], told):
                news.append(("lost", *lost))
            key = f"health:{config['id']}"
            if news and key not in self.running and self._due(key):
                self.running[key] = self.pool.submit(
                    self._send_health, key, config, news, dict(told)
                )

    def _send_health(self, key: str, config: dict, news: list, told: dict) -> None:
        """Apart from the alerts, so that neither waits for the other."""
        try:
            adapter = build_adapter(config)
            for what, since, over in news:
                if what == "lost":
                    event = node_watch.lost_event(since, over, self.watch.hostname)
                    adapter.deliver(event)
                    told["lost"] = since
                    told["lost_sent"] = datetime.now(timezone.utc).isoformat()
                    store.set_health(self.redis, config["id"], told)
                    continue
                adapter.deliver(
                    node_watch.event(what, since, over, self.watch.hostname)
                )
                if over:
                    del told[what]
                else:
                    told[what] = since
                store.set_health(self.redis, config["id"], told)
            self.failures.pop(key, None)
        except Exception as exc:  # noqa: BLE001 - its text may hold an address
            problem = getattr(exc, "problem", type(exc).__name__)
            self._try_later(key, problem)

    def _try_later(self, key: str, problem: str) -> None:
        count = self.failures.get(key, (0, 0.0))[0] + 1
        wait = min(RETRY_LONGEST, RETRY_FIRST * 2 ** min(count - 1, 10))
        self.failures[key] = (count, self.clock() + wait)
        logger.warning(
            "Integration %s failed: %s. Trying again in %ds", key, problem, wait
        )

    def _due(self, key: str) -> bool:
        return self.clock() >= self.failures.get(key, (0, float("-inf")))[1]

    def _run(self, config: dict, alerts: tuple, chains: tuple, status: dict) -> None:
        key = config["id"]
        before = dict(status)
        problem = None
        delivery = None
        try:
            delivery = Delivery(config, status, self.stuck.get(key, (None, 0)))
            everything = config["type"] in TAKES_EVERYTHING
            deliver = self._deliver_all if everything else self._deliver_few
            deliver(delivery, config, *alerts)
            self._deliver_chains(delivery, config, *chains)
        except DeliveryError as exc:
            problem = exc.problem
        except Exception as exc:  # noqa: BLE001 - its text may hold an address
            problem = "Sentinel could not read its alerts or save its progress"
            logger.error("Integration %s: %s", key, type(exc).__name__)

        if delivery:
            self.stuck[key] = delivery.stuck
        if problem:
            if delivery and delivery.progress:
                self.failures.pop(key, None)  # it is there, so ask again soon
            self._try_later(key, problem)
            status.update(last_error=problem, last_error_at=_now())
        else:
            self.failures.pop(key, None)
            status.pop("last_error", None)
            status.pop("last_error_at", None)
        if status != before:
            store.set_status(self.redis, key, status)

    def _deliver_few(self, delivery, config, cursor, newest) -> None:
        wanted = levels(config["min_severity"])
        with closing(self.db_connect()) as conn:
            alerts = node_alerts.fetch(conn, cursor, newest, wanted, SINGLES)
            rest = None
            if len(alerts) == SINGLES:
                rest = node_alerts.digest(conn, alerts[-1]["id"], newest, wanted)
        for alert in alerts:
            delivery.send(alert)
            store.set_cursor(self.redis, config["id"], alert["id"])
        if rest:
            delivery.send(rest)
        # Past the ones it does not want, so that they are not read every time.
        store.set_cursor(self.redis, config["id"], newest)

    def _deliver_all(self, delivery, config, cursor, newest) -> None:
        wanted = levels(config["min_severity"])
        for _ in range(BATCHES):
            with closing(self.db_connect()) as conn:
                alerts = node_alerts.fetch(conn, cursor, newest, wanted, BATCH)
            for alert in alerts:
                delivery.send(alert)
                store.set_cursor(self.redis, config["id"], alert["id"])
            if len(alerts) < BATCH:
                store.set_cursor(self.redis, config["id"], newest)
                return
            cursor = alerts[-1]["id"]

    def _deliver_chains(self, delivery, config, chains, news, told) -> None:
        if not news:
            return
        with closing(self.db_connect()) as conn:
            alerted = node_alerts.alert_severities(conn, [c["id"] for c in news])
        # Ones that ended long ago need not be remembered.
        current = {i for chain in chains for i in (chain["id"], *chain["merged"])}
        told = {i: severity for i, severity in told.items() if i in current}
        silent, unsent = [], []
        for chain in news:
            covered = any(not worse(chain["severity"], s) for s in alerted[chain["id"]])
            (silent if covered else unsent).append(chain)
        told.update((chain["id"], chain["severity"]) for chain in silent)
        store.set_chains(self.redis, config["id"], told)

        unsent.sort(key=lambda chain: SEVERITIES.index(chain["severity"]))
        singles, rest = unsent, []
        if config["type"] not in TAKES_EVERYTHING and len(unsent) > SINGLES:
            singles, rest = unsent[:SINGLES], unsent[SINGLES:]
        for chain in singles:
            delivery.send(_chain_event(chain))
            told[chain["id"]] = chain["severity"]
            store.set_chains(self.redis, config["id"], told)
        if rest:
            delivery.send(_chain_digest(rest))
            told.update((chain["id"], chain["severity"]) for chain in rest)
            store.set_chains(self.redis, config["id"], told)

    def cycle(self) -> None:
        """One pass. Beats even when a store is away: the worker itself is fine."""
        try:
            self.poll_once()
        except Exception as exc:  # noqa: BLE001 - redis or postgres is away
            logger.warning("Could not check for alerts: %s", type(exc).__name__)
        Path(self.heartbeat_path).touch()

    def run(self, interval: float) -> None:  # pragma: no cover - endless loop
        while True:
            self.cycle()
            time.sleep(interval)


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    AlertNotifier(
        redis.from_url(
            os.environ.get("REDIS_URL", "redis://localhost:6379"),
            socket_timeout=10,
            socket_connect_timeout=5,
        ),
        silent_after=float(os.environ.get("NODE_SILENT_AFTER_SECONDS", "300")),
    ).run(float(os.environ.get("NOTIFIER_POLL_SECONDS", "10")))
