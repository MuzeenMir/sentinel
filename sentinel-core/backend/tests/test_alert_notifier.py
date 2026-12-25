"""When alerts are sent, repeated, summed up and given up on."""

import json
import logging
import os
import sys
from concurrent.futures import wait
from datetime import datetime, timezone

import fakeredis
import pytest

# Any 32 bytes; stored integrations are encrypted with it.
os.environ.setdefault(
    "SENTINEL_SECRET_KEK", "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s="
)

_BACKEND = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, _BACKEND)
sys.path.append(os.path.join(_BACKEND, "alert-service"))

import alert_notifier  # noqa: E402
from alert_notifier import AlertNotifier  # noqa: E402
from integrations import store  # noqa: E402
from integrations.dispatcher import DeliveryError, Rejected  # noqa: E402

IDS = [f"00000000-0000-4000-8000-00000000000{n}" for n in range(4)]


class Database:
    """Stands in for node_alerts.py; test_alert_notifier_pg.py has the real one."""

    def __init__(self):
        self.alerts = []
        self.chains = {}
        self.alerted = {}
        self.connections = 0

    def close(self):
        pass

    def connect(self):
        self.connections += 1
        return self

    def raise_alerts(self, *severities, **fields):
        for severity in severities:
            number = len(self.alerts) + 1
            self.alerts.append(
                {
                    "type": "node_alert",
                    "id": number,
                    "alert_id": f"uuid-{number}",
                    "timestamp": "2026-12-24T10:00:00+00:00",
                    "severity": severity,
                    "description": "from the host",
                    "program": "from the host",
                    "hostname": "from the host",
                    **fields,
                }
            )

    def chain(self, name, severity, *merged, alerts=()):
        """A new or changed chain, and how severe the alerts in it are."""
        for other in merged:
            del self.chains[other]
        self.alerted[name] = set(alerts)
        self.chains[name] = {
            "type": "attack_chain",
            "id": name,
            "severity": severity,
            "description": "Execution → Persistence",
            "hostname": "from the host",
            "timestamp": "2026-12-24T10:00:00+00:00",
            "steps": 3,
            "merged": list(merged),
        }

    def open_chains(self, _conn):
        return list(self.chains.values())

    def alert_severities(self, _conn, chain_ids):
        return {chain_id: self.alerted[chain_id] for chain_id in chain_ids}

    def newest_id(self, _conn):
        return self.alerts[-1]["id"] if self.alerts else 0

    def fetch(self, _conn, after, upto, wanted, limit):
        found = [a for a in self.alerts if after < a["id"] <= upto]
        return [a for a in found if a["severity"] in wanted][:limit]

    def digest(self, conn, after, upto, wanted):
        rest = self.fetch(conn, after, upto, wanted, None)
        return rest and {
            "type": "digest",
            "id": f"{after + 1}-{upto}",
            "severity": "critical",
            "timestamp": "2026-12-24T10:00:00+00:00",
            "hostname": "from the host",
            "description": f"{len(rest)} more alerts",
            "examples": rest[-2:],
        }


class Node:
    """A worker, its stores, and what each integration received."""

    def __init__(self, monkeypatch, tmp_path):
        self.redis = fakeredis.FakeRedis()
        self.database = Database()
        self.time = 0.0
        self.received = {}
        self.down = set()
        self.refuses = lambda event: False
        self.stumbles = lambda event: False
        for name in (
            "newest_id",
            "fetch",
            "digest",
            "open_chains",
            "alert_severities",
        ):
            monkeypatch.setattr(
                alert_notifier.node_alerts, name, getattr(self.database, name)
            )
        monkeypatch.setattr(alert_notifier, "build_adapter", self._adapter)
        self.start(tmp_path)

    def start(self, tmp_path, silent_after=float("inf")):
        self.worker = AlertNotifier(
            self.redis,
            self.database.connect,
            clock=lambda: self.time,
            heartbeat_path=str(tmp_path / "beat"),
            silent_after=silent_after,
        )

    def _adapter(self, config):
        node = self

        class Adapter:
            def deliver(self, event):
                if config["id"] in node.down:
                    raise DeliveryError("it could not be reached")
                if node.stumbles(event):
                    raise DeliveryError("it answered with status 500", answered=True)
                if node.refuses(event):
                    raise Rejected("it answered with status 400")
                node.received.setdefault(config["id"], []).append(event)

        return Adapter()

    def add(self, position=0, kind="slack", cursor=0, **fields):
        config = {"id": IDS[position], "type": kind, "name": "n", **fields}
        store.add(self.redis, config, cursor)
        return IDS[position]

    def cycle(self, seconds=10):
        self.time += seconds
        self.worker.cycle()
        wait(self.worker.running.values(), timeout=10)

    def ids(self, key=IDS[0]):
        return [event["id"] for event in self.received.get(key, [])]

    def cursor(self, key=IDS[0]):
        return store.snapshot(self.redis).cursors.get(key)

    def status(self, key=IDS[0]):
        return store.snapshot(self.redis).statuses.get(key, {})


@pytest.fixture
def node(monkeypatch, tmp_path):
    return Node(monkeypatch, tmp_path)


def test_each_alert_is_sent_once_and_only_from_its_severity_up(node):
    node.add()
    node.add(1, min_severity="low")
    node.database.raise_alerts("high", "medium", "critical")
    node.cycle()
    node.cycle()
    assert node.ids() == [1, 3]
    assert node.ids(IDS[1]) == [1, 2, 3]
    assert node.status()["last_success"]


def test_alerts_that_are_not_wanted_are_not_read_again(node):
    node.add()
    node.database.raise_alerts("medium", "medium")
    node.cycle()
    assert node.cursor() == 2
    assert node.status() == {}


def test_history_is_never_sent(node):
    """A stored integration from before there were ids, severities or cursors."""
    node.database.raise_alerts("critical")
    old = {"type": "webhook", "name": "old", "url": "https://example.com/"}
    node.redis.rpush(store.CONFIG_KEY, json.dumps(old), "not json")
    node.cycle()
    (config,) = store.snapshot(node.redis).configs
    assert config["min_severity"] == "high" and node.received == {}
    node.database.raise_alerts("high", "medium")
    node.cycle()
    assert node.ids(config["id"]) == [2]


def test_a_restored_database_does_not_silence_an_integration(node):
    node.add(cursor=500)
    node.database.raise_alerts("high")
    node.cycle()
    node.database.raise_alerts("high")
    node.cycle()
    assert node.ids() == [2]


def test_what_a_receiver_missed_arrives_when_it_is_back(node, tmp_path):
    key = node.add()
    node.down = {key}
    node.database.raise_alerts("high", "high")
    node.cycle()
    assert node.cursor() == 0
    assert node.status()["last_error"] == "it could not be reached"
    node.start(tmp_path)  # a restart in between loses nothing
    node.cycle()
    node.down = set()
    node.database.raise_alerts("high")
    node.cycle(600)
    assert node.ids() == [1, 2, 3]
    assert "last_error" not in node.status()


def test_retries_slow_down_to_ten_minutes(node):
    key = node.add()
    node.down = {key}
    node.database.raise_alerts("high")
    tried, waits = 0, []
    for _ in range(300):
        before = node.worker.failures.get(key, (0, 0))[0]
        node.cycle()
        if node.worker.failures[key][0] > before:
            waits.append(node.time - tried)
            tried = node.time
    assert waits[1:8] == [10, 20, 40, 80, 160, 320, 600]
    assert set(waits[8:]) == {600}


def test_a_failure_part_way_does_not_repeat_what_arrived(node):
    node.add()
    node.database.raise_alerts("high", "high", "high")
    received = node.received.setdefault(IDS[0], [])
    node.refuses = lambda event: len(received) == 1 and node.down.add(IDS[0])
    node.cycle()
    assert node.ids() == [1, 2] and node.cursor() == 2
    node.down = set()
    node.cycle(600)
    assert node.ids() == [1, 2, 3]


def test_a_slow_or_failing_one_does_not_delay_the_others(node):
    import threading

    slow, failing, fine = (node.add(n) for n in range(3))
    node.down = {failing}
    release = threading.Event()
    plain = node._adapter

    def adapter(config):
        made = plain(config)
        if config["id"] == slow:
            made.deliver = lambda event: release.wait(10)
        return made

    alert_notifier.build_adapter = adapter  # restored by the fixture
    node.database.raise_alerts("high")
    node.worker.cycle()
    wait([node.worker.running[fine]], timeout=10)
    node.database.raise_alerts("high")
    node.worker.cycle()
    assert not node.worker.running[slow].done()
    wait([node.worker.running[fine]], timeout=10)
    assert node.ids(fine) == [1, 2]
    release.set()


def test_people_get_ten_messages_and_then_one_summary(node):
    node.add()
    node.add(1, "syslog")
    node.database.raise_alerts(*["high"] * 250)
    node.cycle()
    assert node.ids() == [*range(1, 11), "11-250"]
    assert node.received[IDS[0]][-1]["description"] == "240 more alerts"
    assert node.ids(IDS[1]) == list(range(1, 251))
    node.cycle()
    assert len(node.ids()) == 11 and node.cursor() == 250


def test_exactly_ten_need_no_summary(node):
    node.add()
    node.database.raise_alerts(*["high"] * 10)
    node.cycle()
    assert node.ids() == list(range(1, 11))


@pytest.mark.parametrize("kind", ["slack", "syslog"])
def test_a_refused_alert_is_sent_without_text_from_the_host(node, kind):
    node.add(kind=kind)
    node.database.raise_alerts("high", "high", "high")
    node.refuses = lambda e: e["id"] == 2 and "from the host" in str(e)
    node.cycle()
    assert node.ids() == [1, 2, 3]
    bare = node.received[IDS[0]][1]
    assert bare["severity"] == "high" and bare["alert_id"] == "uuid-2"
    assert "console" in bare["description"] and "from the host" not in str(bare)
    status = node.status()
    assert (status["reduced"], status["last_reduced"]) == (1, "2")
    assert "refused" not in status and node.cursor() == 3


@pytest.mark.parametrize("kind", ["slack", "syslog"])
def test_an_alert_nobody_will_take_does_not_silence_the_next(node, kind, caplog):
    node.add(kind=kind)
    node.database.raise_alerts("high", "high", "high")
    node.refuses = lambda event: event["id"] == 2
    node.cycle()
    assert node.ids() == [1, 3] and node.cursor() == 3
    status = node.status()
    assert (status["refused"], status["last_refused"]) == (1, "2")
    assert "last_error" not in status
    assert any(r.levelno == logging.ERROR for r in caplog.records)
    node.database.raise_alerts("high")
    node.cycle()
    assert node.status()["refused"] == 1  # still shown after the next success


def test_a_refused_summary_gives_way_to_its_examples(node):
    node.add()
    node.database.raise_alerts(*["high"] * 20)
    node.refuses = lambda e: e["id"] == 20 or 20 in [
        example["id"] for example in e.get("examples", [])
    ]
    node.cycle()
    assert node.ids() == [*range(1, 11), "11-20", 19]
    summary = node.received[IDS[0]][-2]
    assert summary["description"] == "10 more alerts"
    assert "from the host" not in str(summary)
    assert node.status()["last_refused"] == "20" and node.cursor() == 20


def test_an_alert_that_keeps_failing_goes_through_without_its_text(node):
    """A filter in front of the receiver may object to a file name each time."""
    node.add()
    node.database.raise_alerts("high", "high", "high")
    node.stumbles = lambda e: e["id"] == 2 and "from the host" in str(e)
    for _ in range(5):
        node.cycle(600)
        assert node.ids() == [1] and node.cursor() == 1
    assert "status 500" in node.status()["last_error"]
    node.cycle(600)
    assert node.ids() == [1, 2, 3] and node.cursor() == 3
    assert "from the host" not in str(node.received[IDS[0]][1])
    assert node.status()["last_reduced"] == "2"
    assert "last_error" not in node.status()


def test_a_receiver_that_fails_for_everything_is_an_outage(node):
    node.add()
    node.database.raise_alerts("high", "high")
    node.stumbles = lambda event: True
    for _ in range(12):
        node.cycle(600)
    assert node.cursor() == 0 and node.received == {}
    assert "reduced" not in node.status() and "refused" not in node.status()
    node.stumbles = lambda event: False
    node.cycle(600)
    assert node.ids() == [1, 2]
    assert "from the host" in str(node.received[IDS[0]][0])


def test_being_unreachable_does_not_cost_an_alert_its_text(node):
    key = node.add()
    node.database.raise_alerts("high")
    node.down = {key}
    for _ in range(12):
        node.cycle(600)
    node.down, node.stumbles = set(), lambda event: "from the host" in str(event)
    node.cycle(600)
    assert node.received == {}


def test_a_receiver_that_takes_some_is_asked_again_soon(node):
    """Or one alert in the summary could hold back a flood for hours."""
    node.add()
    node.database.raise_alerts(*["high"] * 60)
    node.stumbles = lambda event: event["id"] == 45 or "examples" in event
    for _ in range(4):
        node.cycle(10)
    assert node.cursor() == 40


def test_content_that_breaks_an_adapter_does_not_hold_up_the_rest(node):
    node.add()
    node.database.raise_alerts("high", "high")

    def broken(event):
        if event.get("program") and event["id"] == 1:
            raise UnicodeError("crafted")

    node.refuses = broken
    node.cycle()
    assert node.ids() == [1, 2]


def test_a_removed_integration_leaves_nothing_behind(node):
    key = node.add()
    node.database.raise_alerts("high")
    node.cycle()
    store.remove(node.redis, key)
    store.set_cursor(node.redis, key, 1)  # by a delivery that was still running
    node.cycle()
    assert store.snapshot(node.redis) == store.Snapshot([], {}, {}, {}, {})


def test_an_unknown_type_is_reported(node, monkeypatch):
    from integrations.dispatcher import build_adapter

    monkeypatch.setattr(alert_notifier, "build_adapter", build_adapter)
    node.add(kind="gone")
    node.database.raise_alerts("high")
    node.cycle()
    assert "not supported" in node.status()["last_error"]


def test_the_worker_beats_while_the_stores_are_away(node, tmp_path):
    def away():
        raise RuntimeError("no database")

    node.add()
    node.worker.db_connect = away
    node.worker.cycle()
    assert (tmp_path / "beat").exists()


def test_the_database_is_left_alone_without_integrations(node):
    node.cycle()
    assert node.database.connections == 0


# --- attack chains --------------------------------------------------------------


def told(node, key=IDS[0]):
    return [(e["id"], e["severity"]) for e in node.received.get(key, [])]


@pytest.fixture
def watched(node):
    """A node with one integration that has seen what there is so far."""
    node.database.chain("old", "critical")
    node.add()
    node.cycle()
    assert told(node) == []
    return node


def test_a_chain_found_without_an_alert_is_sent_once(watched, tmp_path):
    watched.database.chain("a", "high")
    watched.cycle()
    watched.start(tmp_path)
    watched.cycle()
    assert told(watched) == [("a", "high")]
    (event,) = watched.received[IDS[0]]
    assert (event["type"], event["steps"]) == ("attack_chain", 3)
    assert "merged" not in event


def test_a_chain_is_sent_again_only_when_it_gets_worse(watched):
    for severity in ("medium", "high", "high", "critical", "high"):
        watched.database.chain("a", severity)
        watched.cycle()
    assert told(watched) == [("a", "high"), ("a", "critical")]
    first, second = watched.received[IDS[0]]
    assert first["alert_id"] != second["alert_id"]  # or mail would drop it


def test_a_chain_no_worse_than_its_alerts_is_not_sent_as_well(watched):
    watched.database.chain("a", "high", alerts=["high"])
    watched.cycle()
    assert told(watched) == []
    watched.database.chain("a", "critical", alerts=["high", "medium"])
    watched.cycle()
    assert told(watched) == [("a", "critical")]


def test_chains_that_turn_out_to_be_one_are_not_news(watched):
    watched.database.chain("a", "high")
    watched.cycle()
    watched.database.chain("b", "high", "a")
    watched.cycle()
    assert told(watched) == [("a", "high")]
    watched.database.chain("b", "critical")
    watched.cycle()
    assert told(watched)[1:] == [("b", "critical")]


def test_a_chain_waits_for_a_receiver_that_is_down(watched):
    watched.down.add(IDS[0])
    watched.database.chain("a", "high")
    watched.cycle()
    assert watched.status()["last_error"]
    watched.down.clear()
    watched.cycle(60)
    assert told(watched) == [("a", "high")]
    assert "last_error" not in watched.status()


def test_many_chains_become_ten_messages_and_a_summary(watched):
    watched.add(1, kind="syslog", cursor=0)
    watched.cycle()
    for number in range(13):
        watched.database.chain(f"h{number}", "high")
    watched.database.chain("worst", "critical")
    watched.cycle()
    watched.cycle()
    *singles, digest = watched.received[IDS[0]]
    assert len(singles) == 10 and singles[0]["id"] == "worst"
    assert digest["description"] == "4 more attack chains: 4 high"
    assert len(digest["examples"]) == 4
    assert len(watched.received[IDS[1]]) == 14


def test_a_refused_chain_is_sent_without_text_from_the_host(watched):
    watched.refuses = lambda event: "hostname" in event
    watched.database.chain("a", "high")
    watched.cycle()
    (event,) = watched.received[IDS[0]]
    assert event["id"] == "a" and "from the host" not in json.dumps(event)
    assert watched.status()["reduced"] == 1


def test_chains_that_ended_are_forgotten(watched):
    watched.database.chain("a", "high")
    watched.cycle()
    del watched.database.chains["old"]
    watched.database.chain("b", "high")
    watched.cycle()
    assert store.snapshot(watched.redis).chains[IDS[0]] == {"a": "high", "b": "high"}


# --- is this host being watched ------------------------------------------------


@pytest.fixture
def host(node, tmp_path):
    """A node whose sensor and detector are at work."""
    node.start(tmp_path, silent_after=300)
    node.redis.xgroup_create("node:events", "node-detector", mkstream=True)

    def live(cycles, sensor=True, detector=True, seconds=60):
        for _ in range(cycles):
            if sensor:
                node.redis.xadd("node:events", {"event": '{"hostname": "web-01"}'})
            if detector:
                for _stream, entries in node.redis.xreadgroup(
                    "node-detector", "d", {"node:events": ">"}
                ):
                    for event_id, _fields in entries:
                        node.redis.xack("node:events", "node-detector", event_id)
            node.cycle(seconds)

    node.live = live
    node.health = lambda key=IDS[0]: [
        e for e in node.received.get(key, []) if e["type"] == "node_health"
    ]
    return node


def test_a_silent_sensor_is_told_once_and_so_is_its_return(host):
    host.add(min_severity="critical")
    host.live(10)
    host.live(4, sensor=False)
    assert host.health() == []
    host.live(10, sensor=False)
    (told,) = host.health()
    assert told["description"].startswith("This host is NOT being watched.")
    assert (told["severity"], told["hostname"]) == ("critical", "web-01")
    host.live(5)
    _, over = host.health()  # medium, but whoever was alarmed has to hear it
    assert over["description"].startswith("This host is being watched again.")
    assert told["id"] != over["id"]


def test_a_sensor_that_never_reported_is_told(host):
    host.add()
    host.live(6, sensor=False)
    assert len(host.health()) == 1


def test_a_detector_that_stands_still_is_told_but_not_one_catching_up(host):
    host.add()
    host.live(10, detector=False, seconds=20)  # 200 seconds behind
    read = host.redis.xreadgroup("node-detector", "d", {"node:events": ">"}, count=1)
    host.redis.xack("node:events", "node-detector", read[0][1][0][0])
    host.live(3, detector=False)
    assert host.health() == []
    host.live(3, detector=False)
    (told,) = host.health()
    assert told["description"].startswith("New alerts are NOT being raised.")
    host.live(2)
    assert len(host.health()) == 2


def test_a_lost_database_is_told_although_no_alert_can_be_read(host):
    host.add()
    host.live(2)
    works = host.worker.db_connect

    def away():
        raise RuntimeError("no database")

    host.worker.db_connect = away
    host.live(7)
    (told,) = host.health()
    assert "The database has been away" in told["description"]
    host.worker.db_connect = works
    host.live(1)
    assert len(host.health()) == 2


def test_a_restart_during_silence_neither_repeats_nor_ends_it(host, tmp_path):
    host.add()
    host.live(2)
    host.live(7, sensor=False)
    host.start(tmp_path, silent_after=300)
    host.live(10, sensor=False)
    assert len(host.health()) == 1
    host.live(1)
    assert len(host.health()) == 2


def test_a_receiver_that_was_down_still_hears_of_it(host):
    host.add()
    host.live(2)
    host.down.add(IDS[0])
    host.live(8, sensor=False)
    assert host.health() == []
    host.down.clear()
    host.live(12, sensor=False)
    assert len(host.health()) == 1


def test_a_host_that_slept_was_not_blind(host):
    """Its clock stood still too, so only the times in the events are old."""
    host.redis.xadd("node:events", {"event": '{"hostname": "h"}'}, id="1000-0")
    host.add()
    host.live(2, sensor=False)
    host.live(10)
    assert host.health() == []


def test_an_unreadable_event_does_not_stop_the_watch(host):
    host.add()
    host.redis.xadd("node:events", {"event": "not json"})
    host.live(7, sensor=False, detector=False)
    assert len(host.health()) == 2  # the detector did not read it either
    assert "hostname" not in host.health()[0]


def test_lost_events_are_told_once_an_hour_and_none_is_forgotten(host, monkeypatch):
    now = [datetime(2026, 12, 26, 9, 0, tzinfo=timezone.utc)]

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now[0]

    for module in (alert_notifier, alert_notifier.node_watch):
        monkeypatch.setattr(module, "datetime", Clock)

    def at(hour, minute, lose=True):
        now[0] = datetime(2026, 12, 26, hour, minute, tzinfo=timezone.utc)
        if lose:
            loss = {"at": now[0].isoformat(), "why": "the detector did not keep up"}
            host.redis.hset("node:events:lost", mapping=loss)
        host.live(1)
        return [e["id"][5:21] for e in host.health()]

    at(8, 0)
    host.add()
    host.live(2)
    assert host.health() == []  # it was before
    assert at(9, 10) == ["2026-12-26T09:10"]
    # The one that matters may come right after a harmless one.
    assert at(9, 20) == at(9, 50) == ["2026-12-26T09:10"]
    assert at(10, 11, lose=False) == ["2026-12-26T09:10", "2026-12-26T09:50"]
    assert len(at(11, 30, lose=False)) == 2


def test_a_detector_that_fails_and_starts_over_is_told(host):
    """It takes new events each time, but finishes none."""
    host.add()
    host.live(2)
    for _ in range(8):
        host.redis.xreadgroup("node-detector", "d", {"node:events": ">"}, count=5)
        host.live(1, detector=False)
    (told,) = host.health()
    assert told["description"].startswith("New alerts are NOT being raised.")


def test_the_first_loss_after_adding_is_told(host):
    host.add()
    host.live(1)
    host.redis.hset("node:events:lost", mapping={"at": "2026-12-26T09:00:00+00:00"})
    host.live(1)
    assert len(host.health()) == 1
