"""Integrations and their delivery state, in Redis.

The settings are a list, as they always were. Next to it, one hash holds the id
of the last alert each integration was sent, another the attack chains it was
told about, another the problems of the node itself, and another how delivery is
going.

Each entry of the list is encrypted as a whole, since even an address can be a
secret. Entries from before that are encrypted when they are first read.
"""

from __future__ import annotations

import json
import logging
import uuid
from typing import Any, NamedTuple, Optional

import redis

from integrations.settings import DEFAULT_MIN_SEVERITY, SEVERITIES
from secret_crypto import SecretCryptoError, decrypt, encrypt

logger = logging.getLogger(__name__)

CONFIG_KEY = "sentinel:integrations"
CURSOR_KEY = "sentinel:integrations:cursor"
STATUS_KEY = "sentinel:integrations:status"
CHAINS_KEY = "sentinel:integrations:chains"
HEALTH_KEY = "sentinel:integrations:health"
MAX_INTEGRATIONS = 32


class Snapshot(NamedTuple):
    configs: list[dict[str, Any]]
    cursors: dict[str, int]
    statuses: dict[str, dict[str, Any]]
    # integration -> chain -> the severity it had when it was sent
    chains: dict[str, dict[str, str]]
    # integration -> problem -> since when it was told of it
    health: dict[str, dict[str, str]]
    unreadable: int = 0  # entries, for example because the key was changed


def _parse(raw: Any) -> Optional[dict[str, Any]]:
    try:
        config = json.loads(raw)
    except ValueError:
        return None
    return config if isinstance(config, dict) else None


def _open(raw: Any) -> Optional[dict[str, Any]]:
    try:
        return _parse(decrypt(_str(raw)))
    except SecretCryptoError:
        return None


def _seal(config: dict[str, Any]) -> str:
    return encrypt(json.dumps(config))


def check_key() -> None:
    """Raises SecretCryptoError if nothing could be stored."""
    encrypt("")


def _is_sealed(raw: Any) -> bool:
    return _str(raw).startswith("v1:")


def _has_id(config: dict[str, Any]) -> bool:
    try:
        return str(uuid.UUID(config["id"])) == config["id"]
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


def _str(value: Any) -> str:
    return value.decode() if isinstance(value, bytes) else str(value)


def _upgrade(pipe) -> None:
    """Give an id to, and encrypt, what was stored before there were either."""
    raw = pipe.lrange(CONFIG_KEY, 0, -1)
    pipe.multi()
    for position, entry in enumerate(raw):
        config = _open(entry)
        if config is not None and not (_is_sealed(entry) and _has_id(config)):
            if not _has_id(config):
                config["id"] = str(uuid.uuid4())
            pipe.lset(CONFIG_KEY, position, _seal(config))


def snapshot(redis_client) -> Snapshot:
    """Settings and state as they were at one moment."""
    if any(
        not _is_sealed(entry) and _parse(entry) is not None
        for entry in redis_client.lrange(CONFIG_KEY, 0, -1)
    ):
        # Watched, so that this service and the notifier cannot each give the
        # same integration a different id.
        try:
            redis_client.transaction(_upgrade, CONFIG_KEY)
            # Otherwise the old entries stay readable in Redis's file.
            redis_client.bgrewriteaof()
        except SecretCryptoError as exc:
            # Alerts matter more: go on with them as they are.
            logger.error("Integration secrets are NOT encrypted: %s", exc)
        except redis.exceptions.ResponseError as exc:
            logger.warning("Could not rewrite the Redis file: %s", type(exc).__name__)

    pipe = redis_client.pipeline(transaction=True)
    pipe.lrange(CONFIG_KEY, 0, -1)
    pipe.hgetall(CURSOR_KEY)
    pipe.hgetall(STATUS_KEY)
    pipe.hgetall(CHAINS_KEY)
    pipe.hgetall(HEALTH_KEY)
    raw, cursors, statuses, chains, health = pipe.execute()
    configs = []
    for config in map(_open, raw):
        if config is None or not _has_id(config):
            logger.error(
                "A stored integration cannot be read, so it gets no alerts. Was "
                "SENTINEL_SECRET_KEK changed?"
            )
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
        {_str(key): _parse(value) or {} for key, value in chains.items()},
        {_str(key): _parse(value) or {} for key, value in health.items()},
        len(raw) - len(configs),
    )


def add(redis_client, config: dict[str, Any], cursor: int) -> None:
    pipe = redis_client.pipeline(transaction=True)
    pipe.rpush(CONFIG_KEY, _seal(config))
    pipe.hset(CURSOR_KEY, config["id"], cursor)
    pipe.execute()


def remove(redis_client, integration_id: str) -> None:
    def drop(pipe) -> None:
        raw = pipe.lrange(CONFIG_KEY, 0, -1)
        pipe.multi()
        for entry in raw:
            if (_open(entry) or {}).get("id") == integration_id:
                pipe.lrem(CONFIG_KEY, 0, entry)
        pipe.hdel(CURSOR_KEY, integration_id)
        pipe.hdel(STATUS_KEY, integration_id)
        pipe.hdel(CHAINS_KEY, integration_id)
        pipe.hdel(HEALTH_KEY, integration_id)

    redis_client.transaction(drop, CONFIG_KEY)


def forget_removed(redis_client, seen: Snapshot) -> None:
    """Drop state written by a delivery that was running during a removal."""
    if seen.unreadable:
        return  # it may belong to one of those, and be needed once the key is back
    known = {config["id"] for config in seen.configs}
    for key, held in (
        (CURSOR_KEY, seen.cursors),
        (STATUS_KEY, seen.statuses),
        (CHAINS_KEY, seen.chains),
        (HEALTH_KEY, seen.health),
    ):
        if gone := set(held) - known:
            redis_client.hdel(key, *gone)


def set_cursor(redis_client, integration_id: str, alert_id: int) -> None:
    redis_client.hset(CURSOR_KEY, integration_id, alert_id)


def set_status(redis_client, integration_id: str, status: dict[str, Any]) -> None:
    redis_client.hset(STATUS_KEY, integration_id, json.dumps(status))


def set_chains(redis_client, integration_id: str, told: dict[str, str]) -> None:
    redis_client.hset(CHAINS_KEY, integration_id, json.dumps(told))


def set_health(redis_client, integration_id: str, told: dict[str, str]) -> None:
    redis_client.hset(HEALTH_KEY, integration_id, json.dumps(told))
