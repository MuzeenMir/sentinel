"""Which optional services this installation has.

Only services behind a compose profile are listed. The rest always belong to a
node, so when one of them is down its page must show an error, not disappear.
"""

from __future__ import annotations

import json
import socket
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Any
from urllib.parse import urlsplit

_URL_KEYS = {
    "data-collector": "DATA_COLLECTOR_URL",
    "compliance-engine": "COMPLIANCE_ENGINE_URL",
    "hardening-service": "HARDENING_SERVICE_URL",
    "hids-agent": "HIDS_AGENT_URL",
}
_TIMEOUT = 1.0
_CACHE_KEY = "sentinel:gateway:optional_services"
_CACHE_TTL = 30


def _connects(address: tuple[str, int]) -> bool:
    try:
        socket.create_connection(address, timeout=_TIMEOUT).close()
        return True
    except OSError:
        return False


def _probe(config: dict[str, str]) -> dict[str, str]:
    """Docker resolves only the names of running containers, so an unknown name
    means the service was never started here. A name that resolves but does not
    answer is a fault, and is reported as one."""
    addresses = {}
    for name, key in _URL_KEYS.items():
        url = urlsplit(config[key])
        addresses[name] = (url.hostname or "", url.port or 80)
    # Off the request thread: without a network, resolving an unknown name can
    # block for far longer than any socket timeout. A new pool each time, so that
    # stuck lookups cannot starve the next probe and make a service look absent.
    pool = ThreadPoolExecutor(max_workers=len(addresses))
    lookups = {
        name: pool.submit(socket.getaddrinfo, *address)
        for name, address in addresses.items()
    }
    pool.shutdown(wait=False)
    wait(lookups.values(), timeout=_TIMEOUT)
    states = {}
    for name, lookup in lookups.items():
        if not lookup.done() or lookup.exception():
            states[name] = "not_installed"
        else:
            states[name] = "running" if _connects(addresses[name]) else "not_responding"
    return states


def states(redis_client: Any, config: dict[str, str]) -> dict[str, str]:
    cached = redis_client.get(_CACHE_KEY)
    if cached:
        return json.loads(cached)
    found = _probe(config)
    redis_client.set(_CACHE_KEY, json.dumps(found), ex=_CACHE_TTL)
    return found
