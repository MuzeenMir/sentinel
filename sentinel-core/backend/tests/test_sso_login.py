# ruff: noqa: F811 - the imported "client" fixture is used by parameter name
"""An SSO sign-in must end in the browser that began it, once, and soon."""

import base64
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

sys.path.insert(0, os.path.dirname(__file__))
from oidc_provider import Provider  # noqa: E402
from test_enterprise_auth import (  # noqa: E402
    _create_user,
    _mock_redis_store,
    _secret_kek,
    _stub_audit_log,
    app,
    auth_mod,
    client,
    enterprise_auth,
    setup_db,
)

# Fixtures taken over from test_enterprise_auth, which pytest finds by name.
__all__ = ["_secret_kek", "_stub_audit_log", "client", "setup_db"]


@pytest.fixture
def idp(monkeypatch):
    return Provider(enterprise_auth, monkeypatch)


@pytest.fixture
def info():
    return {"email": _create_user().email}


class TestOidc:
    def test_a_complete_login(self, client, idp, info):
        asked = idp.begin(client)
        assert asked["code_challenge_method"] == "S256"
        assert idp.finish(client, asked, info).status_code == 200

    def test_each_login_is_different(self, client, idp):
        first, second = idp.begin(client), idp.begin(client)
        for name in ("state", "nonce", "code_challenge"):
            assert len(first[name]) >= 32 and first[name] != second[name]

    @pytest.mark.parametrize("state", ["", "made-up", 7, ["x"], {"a": 1}])
    def test_unknown_state_stops_before_the_exchange(self, client, idp, info, state):
        asked = idp.begin(client)
        assert idp.finish(client, asked, info, state=state).status_code == 400
        assert idp.exchanges == []

    def test_another_browser_cannot_finish_it(self, client, idp, info):
        """Nor can it when that browser has a login of its own under way."""
        asked = idp.begin(client)
        other = app.test_client()
        assert idp.finish(other, asked, info).status_code == 400
        asked = idp.begin(client)
        idp.begin(other)
        assert idp.finish(other, asked, info).status_code == 400
        assert idp.exchanges == []

    def test_it_works_once(self, client, idp, info):
        asked = idp.begin(client)
        assert idp.finish(client, asked, info).status_code == 200
        assert idp.finish(client, asked, info).status_code == 400
        assert len(idp.exchanges) == 1

    def test_it_expires(self, client, idp, info):
        asked = idp.begin(client)
        stored = auth_mod.redis_client.setex.call_args.args
        assert stored[0].startswith("sso_login:") and stored[1] <= 600
        _mock_redis_store.clear()
        assert idp.finish(client, asked, info).status_code == 400

    def test_the_cookie_is_kept_from_scripts_and_other_sites(
        self, client, idp, monkeypatch
    ):
        monkeypatch.setattr(enterprise_auth, "OIDC_REDIRECT_URI", "https://s.test/cb")
        cookie = client.get("/api/v1/auth/sso/oidc/login").headers["Set-Cookie"]
        for part in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/api/v1/auth/sso"):
            assert part in cookie

    @pytest.mark.parametrize(
        "claims",
        [
            {"nonce": "from-another-login"},
            {"nonce": None},
            {"aud": "another-client"},
            {"iss": "https://elsewhere.test"},
            {"exp": int(time.time()) - 3600},
            {"sub": "someone-else"},
        ],
    )
    def test_an_id_token_from_elsewhere_is_refused(self, client, idp, info, claims):
        asked = idp.begin(client)
        assert idp.finish(client, asked, info, **claims).status_code == 401

    def test_an_id_token_signed_by_another_is_refused(self, client, idp, info):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        asked = idp.begin(client)
        assert idp.finish(client, asked, info, key=other).status_code == 401


# --- SAML --------------------------------------------------------------------

ENTITY, ACS = "https://sp.test", "https://sp.test/api/v1/auth/sso/saml/acs"
_ACS_PATH = "/api/v1/auth/sso/saml/acs"


def _stamp(seconds):
    moment = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


class SamlProvider:
    """Issues properly signed assertions."""

    def __init__(self, monkeypatch):
        self.utils = pytest.importorskip("onelogin.saml2.utils").OneLogin_Saml2_Utils
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        self.cert = cert.public_bytes(serialization.Encoding.PEM).decode()
        self.key = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        build = enterprise_auth._build_saml_settings

        def settings():
            made = build()
            made["idp"] = {
                "entityId": "https://idp.test",
                "singleSignOnService": {"url": "https://idp.test/sso"},
                "x509cert": self.cert,
            }
            return made

        monkeypatch.setattr(enterprise_auth, "SAML_SP_ENTITY_ID", ENTITY)
        monkeypatch.setattr(enterprise_auth, "SAML_SP_ACS_URL", ACS)
        monkeypatch.setattr(enterprise_auth, "_build_saml_settings", settings)
        monkeypatch.setattr(enterprise_auth, "SAML_IDP_METADATA_URL", "https://idp/m")
        parser = pytest.importorskip(
            "onelogin.saml2.idp_metadata_parser"
        ).OneLogin_Saml2_IdPMetadataParser
        monkeypatch.setattr(parser, "parse_remote", staticmethod(lambda _u: {}))
        monkeypatch.setattr(parser, "merge_settings", staticmethod(lambda a, _b: a))

    def begin(self, client):
        """Start a login. Returns the request's id and its RelayState."""
        reply = client.get("/api/v1/auth/sso/saml/login", base_url="https://sp.test")
        assert reply.status_code == 302
        query = parse_qs(urlsplit(reply.headers["Location"]).query)
        request = self.utils.decode_base64_and_inflate(query["SAMLRequest"][0])
        request_id = request.decode().split('ID="')[1].split('"')[0]
        return request_id, query["RelayState"][0]

    def assertion(self, email, answers, assertion_id="_a1"):
        irt = f'InResponseTo="{answers}"' if answers else ""
        xml = f"""<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
 ID="{assertion_id}" Version="2.0" IssueInstant="{_stamp(0)}">
<saml:Issuer>https://idp.test</saml:Issuer><saml:Subject><saml:NameID
 Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{email}</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
<saml:SubjectConfirmationData NotOnOrAfter="{_stamp(300)}" Recipient="{ACS}" {irt}/>
</saml:SubjectConfirmation></saml:Subject><saml:Conditions
 NotBefore="{_stamp(-60)}" NotOnOrAfter="{_stamp(300)}"><saml:AudienceRestriction>
<saml:Audience>{ENTITY}</saml:Audience></saml:AudienceRestriction></saml:Conditions>
<saml:AuthnStatement AuthnInstant="{_stamp(0)}" SessionIndex="_s"><saml:AuthnContext>
<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password
</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
<saml:AttributeStatement><saml:Attribute Name="email"
 NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic"><saml:AttributeValue>
{email}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
</saml:Assertion>"""
        signed = self.utils.add_sign(xml.replace("\n", ""), self.key, self.cert)
        return signed.decode() if isinstance(signed, bytes) else signed

    def post(self, client, assertion, answers, relay_state):
        """Deliver an assertion in a response, which itself is not signed."""
        irt = f'InResponseTo="{answers}"' if answers else ""
        xml = f"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
 xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0"
 IssueInstant="{_stamp(0)}" Destination="{ACS}" {irt}>
<saml:Issuer>https://idp.test</saml:Issuer><samlp:Status><samlp:StatusCode
 Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{assertion}
</samlp:Response>"""
        form = {"SAMLResponse": base64.b64encode(xml.encode()).decode()}
        if relay_state is not None:
            form["RelayState"] = relay_state
        return client.post(_ACS_PATH, data=form, base_url="https://sp.test")


@pytest.fixture
def saml(monkeypatch):
    return SamlProvider(monkeypatch)


class TestSaml:
    def test_a_complete_login(self, client, saml, info):
        request_id, relay = saml.begin(client)
        assertion = saml.assertion(info["email"], request_id)
        reply = saml.post(client, assertion, request_id, relay)
        assert reply.status_code == 200, reply.json

    def test_a_response_nobody_asked_for_is_refused(self, client, saml, info):
        assertion = saml.assertion(info["email"], None)
        assert saml.post(client, assertion, None, None).status_code == 400
        _, relay = saml.begin(client)
        assert saml.post(client, assertion, None, relay).status_code == 401

    def test_the_answer_to_another_login_is_refused(self, client, saml, info):
        theirs, _ = saml.begin(app.test_client())
        mine, relay = saml.begin(client)
        assertion = saml.assertion(info["email"], theirs)
        # The response around the assertion is not signed and can be rewritten.
        assert saml.post(client, assertion, mine, relay).status_code == 401

    def test_another_browser_cannot_finish_it(self, client, saml, info):
        request_id, relay = saml.begin(client)
        assertion = saml.assertion(info["email"], request_id)
        reply = saml.post(app.test_client(), assertion, request_id, relay)
        assert reply.status_code == 400

    def test_an_assertion_works_once(self, client, saml, info):
        request_id, relay = saml.begin(client)
        # An assertion need not say which login it answers.
        assertion = saml.assertion(info["email"], None)
        assert saml.post(client, assertion, request_id, relay).status_code == 200
        assert saml.post(client, assertion, request_id, relay).status_code == 400
        request_id, relay = saml.begin(client)
        assert saml.post(client, assertion, request_id, relay).status_code == 401
