"""Integrations and their delivery state, in Redis.

The settings are a list, as they always were. Next to it, one hash holds the id
of the last alert each integration was sent, and another how delivery is going.
"""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any, NamedTuple, Optional

from integrations.settings import DEFAULT_MIN_SEVERITY, SEVERITIES

logger = logging.getLogger(__name__)

CONFIG_KEY = "sentinel:integrations"
CURSOR_KEY = "sentinel:integrations:cursor"
STATUS_KEY = "sentinel:integrations:status"
MAX_INTEGRATIONS = 32


class Snapshot(NamedTuple):
    configs: list[dict[str, Any]]
    cursors: dict[str, int]
    statuses: dict[str, dict[str, Any]]


def _parse(raw: Any) -> Optional[dict[str, Any]]:
    try:
        config = json.loads(raw)
    except ValueError:
        return None
    return config if isinstance(config, dict) else None


def _has_id(config: dict[str, Any]) -> bool:
    try:
        return str(uuid.UUID(config["id"])) == config["id"]
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


def _str(value: Any) -> str:
    return value.decode() if isinstance(value, bytes) else str(value)


def _give_ids(pipe) -> None:
    raw = pipe.lrange(CONFIG_KEY, 0, -1)
    pipe.multi()
    for position, entry in enumerate(raw):
        config = _parse(entry)
        if config is not None and not _has_id(config):
            named = json.dumps({**config, "id": str(uuid.uuid4())})
            pipe.lset(CONFIG_KEY, position, named)


def snapshot(redis_client) -> Snapshot:
    """Settings and state as they were at one moment."""
    if any(
        config is not None and not _has_id(config)
        for config in map(_parse, redis_client.lrange(CONFIG_KEY, 0, -1))
    ):
        # Stored before integrations had ids. Watched, so that this service and
        # the notifier cannot each give out a different one.
        redis_client.transaction(_give_ids, CONFIG_KEY)

    pipe = redis_client.pipeline(transaction=True)
    pipe.lrange(CONFIG_KEY, 0, -1)
    pipe.hgetall(CURSOR_KEY)
    pipe.hgetall(STATUS_KEY)
    raw, cursors, statuses = pipe.execute()
    configs = []
    for config in map(_parse, raw):
        if config is None or not _has_id(config):
            logger.warning("Ignoring a stored integration that cannot be read")
            continue
        if config.get("min_severity") not in SEVERITIES:
            config["min_severity"] = DEFAULT_MIN_SEVERITY
        config["name"] = str(config.get("name") or "unnamed")
        config["type"] = str(config.get("type"))
        configs.append(config)
    return Snapshot(
        configs,
        {_str(key): int(value) for key, value in cursors.items()},
        {_str(key): _parse(value) or {} for key, value in statuses.items()},
    )


def add(redis_client, config: dict[str, Any], cursor: int) -> None:
    pipe = redis_client.pipeline(transaction=True)
    pipe.rpush(CONFIG_KEY, json.dumps(config))
    pipe.hset(CURSOR_KEY, config["id"], cursor)
    pipe.execute()


def remove(redis_client, integration_id: str) -> None:
    def drop(pipe) -> None:
        raw = pipe.lrange(CONFIG_KEY, 0, -1)
        pipe.multi()
        for entry in raw:
            if (_parse(entry) or {}).get("id") == integration_id:
                pipe.lrem(CONFIG_KEY, 0, entry)
        pipe.hdel(CURSOR_KEY, integration_id)
        pipe.hdel(STATUS_KEY, integration_id)

    redis_client.transaction(drop, CONFIG_KEY)


def forget_removed(redis_client, seen: Snapshot) -> None:
    """Drop state written by a delivery that was running during a removal."""
    known = {config["id"] for config in seen.configs}
    for key, held in ((CURSOR_KEY, seen.cursors), (STATUS_KEY, seen.statuses)):
        if gone := set(held) - known:
            redis_client.hdel(key, *gone)


def set_cursor(redis_client, integration_id: str, alert_id: int) -> None:
    redis_client.hset(CURSOR_KEY, integration_id, alert_id)


def set_status(redis_client, integration_id: str, status: dict[str, Any]) -> None:
    redis_client.hset(STATUS_KEY, integration_id, json.dumps(status))
