"""How integrations are kept in Redis: encrypted, and never lost for lack of a key."""

import base64
import json
import os
import sys

import fakeredis
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from integrations import store  # noqa: E402
from secret_crypto import SecretCryptoError  # noqa: E402

KEY = base64.b64encode(b"k" * 32).decode()
OTHER_KEY = base64.b64encode(b"o" * 32).decode()
HOOK = "https://hooks.example.com/services/T000/SECRET"
OLD = {"type": "slack", "name": "chat", "url": HOOK, "min_severity": "high"}
NEW = {**OLD, "id": "7c1a5b4e-6f0f-4a59-9d0b-0a4f5a0d1c11"}


@pytest.fixture(params=[False, True], ids=["bytes", "text"])
def redis(request, monkeypatch):
    monkeypatch.setenv("SENTINEL_SECRET_KEK", KEY)
    return fakeredis.FakeRedis(decode_responses=request.param)


def _raw(redis):
    return b"".join(
        e if isinstance(e, bytes) else e.encode()
        for e in redis.lrange(store.CONFIG_KEY, 0, -1)
    )


def test_nothing_about_an_integration_is_readable_in_redis(redis):
    store.add(redis, NEW, 5)
    for text in (b"SECRET", b"hooks.example.com", b"slack", b"chat"):
        assert text not in _raw(redis)
    (config,) = store.snapshot(redis).configs
    assert config == NEW


def test_old_entries_are_encrypted_once_and_keep_their_id(redis):
    redis.rpush(store.CONFIG_KEY, json.dumps(OLD), json.dumps(NEW))
    first = store.snapshot(redis)
    assert b"SECRET" not in _raw(redis)
    stored = _raw(redis)
    again = store.snapshot(redis)
    assert again.configs == first.configs
    assert again.configs[1]["id"] == NEW["id"]
    assert _raw(redis) == stored


def test_removing_finds_the_encrypted_entry(redis):
    store.add(redis, NEW, 5)
    store.remove(redis, NEW["id"])
    assert redis.llen(store.CONFIG_KEY) == 0
    assert store.snapshot(redis).cursors == {}


def test_a_changed_key_loses_nothing_once_it_is_back(redis, monkeypatch, caplog):
    store.add(redis, NEW, 5)
    monkeypatch.setenv("SENTINEL_SECRET_KEK", OTHER_KEY)
    seen = store.snapshot(redis)
    assert (seen.configs, seen.unreadable) == ([], 1)
    assert "SENTINEL_SECRET_KEK" in caplog.text
    store.forget_removed(redis, seen)
    monkeypatch.setenv("SENTINEL_SECRET_KEK", KEY)
    seen = store.snapshot(redis)
    assert seen.configs == [NEW] and seen.cursors == {NEW["id"]: 5}


def test_without_a_key_old_integrations_go_on_and_new_ones_are_refused(
    redis, monkeypatch, caplog
):
    redis.rpush(store.CONFIG_KEY, json.dumps(NEW))
    monkeypatch.delenv("SENTINEL_SECRET_KEK")
    assert store.snapshot(redis).configs == [NEW]
    assert "NOT encrypted" in caplog.text
    with pytest.raises(SecretCryptoError):
        store.check_key()
    with pytest.raises(SecretCryptoError):
        store.add(redis, NEW, 5)
