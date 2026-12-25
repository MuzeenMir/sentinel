"""Correlate host exec events into attack chains and persist them.

Reads the same ``node:events`` stream as ``node_consumer`` but shares nothing
with it, so a fault here cannot delay alerting.

There is deliberately no consumer group and no checkpoint. Chains are a pure
function of the stream, so on start the worker replays what the stream retains
and rewrites the same rows. A crash at any point loses nothing.

Every event is read at once. Working out the chains takes much longer, so that is
done at most a tenth of the time, however busy the host is.
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any

import redis

from chains import Chain, ChainEngine
from chains.engine import iso
from expected import Expected
from node_consumer import storable

logger = logging.getLogger(__name__)

_REST = 9  # times as long as evaluating took

# A replay of a trimmed stream can see less of a chain than was seen live.
# Never let that shorter view overwrite the fuller one.
_UPSERT_SQL = """
    INSERT INTO node_chains
        (chain_id, anchor_event_id, hostname, origin, severity, score, title,
         tactics, techniques, event_ids, step_count, graph,
         first_seen, last_seen, detected_at, first_alert_at)
    VALUES
        (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s,
         %s::jsonb, %s, %s, %s, %s)
    ON CONFLICT (chain_id) DO UPDATE SET
        origin = EXCLUDED.origin,
        severity = EXCLUDED.severity,
        score = EXCLUDED.score,
        title = EXCLUDED.title,
        tactics = EXCLUDED.tactics,
        techniques = EXCLUDED.techniques,
        event_ids = EXCLUDED.event_ids,
        step_count = EXCLUDED.step_count,
        graph = EXCLUDED.graph,
        last_seen = EXCLUDED.last_seen,
        detected_at = EXCLUDED.detected_at,
        first_alert_at = EXCLUDED.first_alert_at,
        -- Activity after a merge that the combined chain never saw, because
        -- the events linking the two were trimmed before a restart.
        status = CASE WHEN EXCLUDED.last_seen > node_chains.last_seen
                 THEN 'open' ELSE node_chains.status END,
        merged_into = CASE WHEN EXCLUDED.last_seen > node_chains.last_seen
                      THEN NULL ELSE node_chains.merged_into END,
        updated_at = CURRENT_TIMESTAMP
    WHERE EXCLUDED.step_count >= node_chains.step_count
"""

# The tail of a chain whose beginning was trimmed away looks like a new chain.
# If a stored chain already covers it and nothing newer was seen, skip it.
_COVERED_SQL = """
    SELECT 1 FROM node_chains
    WHERE chain_id <> %s AND hostname = %s AND event_ids ? %s
      AND first_seen < %s AND last_seen >= %s
    LIMIT 1
"""

# Two chains become one when a link between them appears. The older row's first
# signal is then one of ours.
_ABSORB_SQL = """
    UPDATE node_chains
    SET status = 'merged', merged_into = %s, updated_at = CURRENT_TIMESTAMP
    WHERE status = 'open' AND chain_id <> %s AND hostname = %s
      AND anchor_event_id = ANY(%s)
"""


class ChainWorker:
    def __init__(
        self,
        redis_client: Any,
        engine: ChainEngine,
        stream: str = "node:events",
        heartbeat_path: str | None = None,
    ):
        self.redis = redis_client
        self.engine = engine
        self.stream = stream
        self.heartbeat_path = heartbeat_path
        self.expected = Expected()
        self.conn: Any = None  # to read those with
        self.position = "0-0"
        self._saved: dict[str, tuple] = {}
        self._behind = False  # events were read since the chains were evaluated
        self._not_before = 0.0

    # --- read --------------------------------------------------------------

    def poll(self, block_ms: int = 5000, count: int = 1000) -> int:
        """Ingest one batch. Returns how many stream entries were read."""
        try:
            reply = self.redis.xread(
                {self.stream: self.position}, count=count, block=block_ms
            )
        except redis.exceptions.TimeoutError:
            return 0  # redis-py reports an idle blocking read this way
        read = 0
        if reply and self.conn is not None:
            self.expected.refresh(self.conn)
        for _stream, entries in reply or []:
            for event_id, fields in entries:
                self.position = event_id
                read += 1
                self._ingest(event_id, fields)
        return read

    def _ingest(self, event_id: str, fields: dict) -> None:
        try:
            event = storable(json.loads(fields["event"]))
            self.engine.ingest(event_id, event, self.expected.match(event))
        except Exception as exc:  # noqa: BLE001 - one bad event must not stop the rest
            logger.warning("Skipping malformed event %s: %r", event_id, exc)

    # --- write -------------------------------------------------------------

    def persist(self, conn: Any) -> int:
        """Write every chain that changed since the last call."""
        chains = self.engine.chains()
        changed = [c for c in chains if self._saved.get(c.chain_id) != _version(c)]
        if changed:
            with conn.cursor() as cur:
                for chain in changed:
                    self._write(cur, chain)
            conn.commit()
        # Remember only live chains, so this map cannot outgrow the engine.
        self._saved = {c.chain_id: _version(c) for c in chains}
        for chain in changed:
            logger.info(
                "chain %s [%s/%s] %s steps=%d",
                chain.chain_id,
                chain.severity,
                chain.origin,
                chain.title,
                len(chain.steps),
            )
        return len(changed)

    @staticmethod
    def _write(cur: Any, chain: Chain) -> None:
        cur.execute(
            _COVERED_SQL,
            (
                chain.chain_id,
                chain.host,
                chain.anchor_event_id,
                iso(chain.first_seen),
                iso(chain.last_seen),
            ),
        )
        if cur.fetchone():
            return
        event_ids = chain.event_ids
        cur.execute(
            _UPSERT_SQL,
            (
                chain.chain_id,
                chain.anchor_event_id,
                chain.host,
                chain.origin,
                chain.severity,
                chain.score,
                chain.title,
                json.dumps(chain.tactics),
                json.dumps(chain.techniques),
                json.dumps(event_ids),
                len(chain.steps),
                json.dumps(chain.graph),
                iso(chain.first_seen),
                iso(chain.last_seen),
                iso(chain.detected_at),
                iso(chain.first_alert_at) if chain.first_alert_at else None,
            ),
        )
        cur.execute(
            _ABSORB_SQL, (chain.chain_id, chain.chain_id, chain.host, event_ids)
        )

    # --- loop --------------------------------------------------------------

    def catch_up(self) -> int:
        """Replay everything the stream already holds."""
        total = 0
        while read := self.poll(block_ms=1):
            total += read
            self.beat()
        return total

    def beat(self) -> None:
        if self.heartbeat_path:
            Path(self.heartbeat_path).touch()

    def run(self, conn: Any) -> None:  # pragma: no cover - long-running loop
        started = time.monotonic()
        self.conn = conn
        total = self.catch_up()
        self.persist(conn)
        logger.info("replayed %d events in %.1fs", total, time.monotonic() - started)
        while True:
            self.step(conn)
            self.beat()

    def step(self, conn: Any, block_ms: int = 5000) -> None:
        """Read what is new and, unless that was only just done, evaluate."""
        if self._behind:
            wait = 1000 * (self._not_before - time.monotonic())
            block_ms = max(1, min(block_ms, int(wait)))
        if self.poll(block_ms=block_ms):
            self._behind = True
        started = time.monotonic()
        if self._behind and started >= self._not_before:
            self.persist(conn)
            self._behind = False
            done = time.monotonic()
            self._not_before = done + _REST * (done - started)


def _version(chain: Chain) -> tuple:
    # The graph can change without a new step, for example when a parent is
    # identified late or an unrelated command changes a cut's collateral.
    return (len(chain.steps), chain.last_seen, json.dumps(chain.graph))


def main() -> None:  # pragma: no cover - process wiring; pieces unit-tested
    import psycopg2

    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    client = redis.from_url(
        os.environ.get("REDIS_URL", "redis://localhost:6379"), decode_responses=True
    )
    engine = ChainEngine(
        window=float(os.environ.get("CHAIN_WINDOW_SECONDS", "1800")),
        min_score=float(os.environ.get("CHAIN_MIN_SCORE", "0.6")),
        min_tactics=int(os.environ.get("CHAIN_MIN_TACTICS", "3")),
        max_processes=int(os.environ.get("CHAIN_MAX_PROCESSES", "50000")),
    )
    # Writes are owner-only (20261224_001), as for node_alerts. Any database
    # error ends the process: the restart replays the stream.
    conn = psycopg2.connect(os.environ["DATABASE_URL"])
    ChainWorker(
        client,
        engine,
        stream=os.environ.get("NODE_EVENT_STREAM", "node:events"),
        heartbeat_path=os.environ.get("CHAIN_HEARTBEAT_PATH", "/tmp/chain-heartbeat"),
    ).run(conn)


if __name__ == "__main__":
    main()
