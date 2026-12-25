"""A stand-in OpenID provider for tests: signs real tokens, needs no network."""

import base64
import hashlib
import time
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

CLIENT_ID = "sentinel-client"
_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ABSENT = object()  # as a userinfo value: the provider does not send it
_LOGIN = "/api/v1/auth/sso/oidc/login"
_CALLBACK = "/api/v1/auth/sso/oidc/callback"


class Provider:
    def __init__(self, enterprise_auth, monkeypatch):
        metadata = {
            "issuer": "https://idp.test",
            "authorization_endpoint": "https://idp.test/authorize",
            "token_endpoint": "https://idp.test/token",
            "userinfo_endpoint": "https://idp.test/userinfo",
            "jwks_uri": "https://idp.test/jwks",
        }
        monkeypatch.setattr(enterprise_auth, "_oidc_metadata", metadata)
        monkeypatch.setattr(enterprise_auth, "OIDC_CLIENT_ID", CLIENT_ID)
        monkeypatch.setattr(
            enterprise_auth, "_signing_key", lambda *_: _KEY.public_key(), raising=False
        )
        self.exchanges = []

    def begin(self, client):
        """Start a login. Returns what the provider is sent."""
        reply = client.get(_LOGIN)
        assert reply.status_code == 200
        query = parse_qs(urlsplit(reply.json["redirect_url"]).query)
        return {name: values[0] for name, values in query.items()}

    def finish(self, client, asked, userinfo=None, key=_KEY, state=None, **claims):
        """Come back from the provider with a code, and answer the exchange."""
        userinfo = {"sub": "u-1", "email_verified": True, **(userinfo or {})}
        now = int(time.time())
        token = {
            "iss": "https://idp.test",
            "aud": CLIENT_ID,
            "sub": "u-1",
            "iat": now,
            "exp": now + 300,
            "nonce": asked.get("nonce"),
            **claims,
        }

        def exchange(_url, data, **_kwargs):
            self.exchanges.append(data)
            proof = hashlib.sha256(data.get("code_verifier", "").encode()).digest()
            given = base64.urlsafe_b64encode(proof).rstrip(b"=").decode()
            granted = MagicMock()
            if given != asked.get("code_challenge"):
                granted.raise_for_status.side_effect = ValueError("PKCE mismatch")
            granted.json.return_value = {
                "access_token": "x",
                "id_token": jwt.encode(token, key, algorithm="RS256"),
            }
            return granted

        userinfo = {k: v for k, v in userinfo.items() if v is not ABSENT}
        info = MagicMock()
        info.json.return_value = userinfo
        body = {"code": "c", "state": asked.get("state") if state is None else state}
        with (
            patch("requests.post", side_effect=exchange),
            patch("requests.get", return_value=info),
        ):
            return client.post(_CALLBACK, json=body)
