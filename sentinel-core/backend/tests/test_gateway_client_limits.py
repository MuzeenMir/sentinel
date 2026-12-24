"""One client's sign-in attempts must not use up another client's."""

import fnmatch
import os
import sys
from unittest.mock import patch

import fakeredis
import pytest
import yaml
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(__file__))
from test_api_gateway_asgi import _response, asgi, asgi_app  # noqa: E402

CONSOLE = "172.20.0.9"
BRIDGE = "172.20.0.1"
LOGIN = "/api/v1/auth/login"
_COMPOSE = os.path.join(os.path.dirname(__file__), "..", "..", "docker-compose.yml")


@pytest.fixture(autouse=True)
def _gateway(monkeypatch):
    """The console's nginx is trusted, and auth-service knows one password."""

    def auth_service(_url, json=None, **_kwargs):
        good = (json or {}).get("password") == "right"
        return _response(200 if good else 401, {"ok": good})

    naps = []

    async def nap(seconds):
        naps.append(seconds)

    monkeypatch.setattr(asgi_app.core, "redis_client", fakeredis.FakeStrictRedis())
    monkeypatch.setattr(asgi_app, "_trusted_proxies", lambda: {CONSOLE})
    monkeypatch.setattr(asgi_app, "_bridge_address", lambda: BRIDGE)
    monkeypatch.setattr(asgi_app.asyncio, "sleep", nap)
    monkeypatch.setattr(asgi_app.time, "time", lambda: 1_700_000_000.0)
    with patch("requests.post", side_effect=auth_service):
        yield naps


def _login(password, peer, forwarded=None, path=LOGIN):
    headers = {"X-Forwarded-For": forwarded} if forwarded else {}
    return TestClient(asgi, client=(peer, 5000)).post(
        path, json={"username": "u", "password": password}, headers=headers
    )


def _exhaust(peer, forwarded=None, path=LOGIN):
    codes = [_login("wrong", peer, forwarded, path).status_code for _ in range(61)]
    assert codes == [401] * 60 + [429]


def test_direct_clients_are_limited_separately():
    _exhaust("198.51.100.1")
    assert _login("right", "198.51.100.1").status_code == 429
    assert _login("right", "198.51.100.2").status_code == 200


def test_browsers_behind_the_console_are_limited_separately():
    _exhaust(CONSOLE, "198.51.100.1")
    assert _login("right", CONSOLE, "198.51.100.1").status_code == 429
    assert _login("right", CONSOLE, "198.51.100.2").status_code == 200


@pytest.mark.parametrize(
    "path", ["/api/v1/auth/mfa/challenge", "/api/v1/auth/sso/oidc/callback"]
)
def test_other_sign_in_steps_are_limited_separately(path):
    _exhaust(CONSOLE, "198.51.100.1", path)
    assert _login("right", CONSOLE, "198.51.100.2", path).status_code == 200


def test_a_forged_header_does_not_earn_a_fresh_limit():
    _exhaust("198.51.100.1")
    _exhaust(CONSOLE, "198.51.100.3")
    for n in range(5):
        # Sent to the gateway directly, so nothing vouches for the header.
        assert _login("right", "198.51.100.1", f"203.0.113.{n}").status_code == 429
        # Sent through the console, which appends the address it really saw.
        chain = f"203.0.113.{n}, 198.51.100.3"
        assert _login("right", CONSOLE, chain).status_code == 429


@pytest.mark.parametrize("forwarded", [BRIDGE, "junk", None])
def test_an_address_many_share_is_slowed_and_never_refused(_gateway, forwarded, caplog):
    """Docker shows everyone using this host's loopback as the bridge."""
    codes = {_login("wrong", CONSOLE, forwarded).status_code for _ in range(70)}
    assert codes == {401}
    assert _login("right", CONSOLE, forwarded).status_code == 200
    assert _gateway and "failed sign-ins" in caplog.text


def test_successful_logins_are_not_counted_as_failures(_gateway):
    codes = {_login("right", CONSOLE, "198.51.100.1").status_code for _ in range(100)}
    assert codes == {200} and not _gateway


def test_compose_names_the_console_as_the_trusted_proxy():
    with open(_COMPOSE, encoding="utf-8") as fh:
        services = yaml.safe_load(fh)["services"]
    trusted = fnmatch.filter(
        services["api-gateway"]["environment"], "GATEWAY_TRUSTED_PROXIES=*"
    )
    assert trusted == ["GATEWAY_TRUSTED_PROXIES=admin-console"]
    assert "admin-console" in services


def test_trusted_proxies_follow_names_and_ignore_unknown_ones(monkeypatch):
    monkeypatch.undo()
    monkeypatch.setenv("GATEWAY_TRUSTED_PROXIES", "localhost, no-such-host.invalid,")
    asgi_app._proxy_cache.clear()
    assert "127.0.0.1" in asgi_app._trusted_proxies()
    asgi_app._proxy_cache.clear()
    monkeypatch.delenv("GATEWAY_TRUSTED_PROXIES")
    assert asgi_app._trusted_proxies() == set()


def test_configured_proxy_names_are_not_logged(monkeypatch, caplog):
    monkeypatch.undo()
    monkeypatch.setenv("GATEWAY_TRUSTED_PROXIES", "localhost,no-such-host.invalid")
    asgi_app._proxy_cache.clear()
    asgi_app._trusted_proxies()
    asgi_app._proxy_cache.clear()
    assert "entry 2 of GATEWAY_TRUSTED_PROXIES" in caplog.text
    assert "no-such-host" not in caplog.text
