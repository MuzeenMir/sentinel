# ruff: noqa: F811 - the imported "client" fixture is used by parameter name
"""A session must end when it should, and a second factor must stay one."""

import json
import os
import sys
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

import pyotp
import pytest
from flask_jwt_extended import decode_token
from limits.storage import MemoryStorage
from limits.strategies import FixedWindowRateLimiter

sys.path.insert(0, os.path.dirname(__file__))
from test_enterprise_auth import (  # noqa: E402
    User,
    UserRole,
    UserStatus,
    VALID_PASSWORD,
    _auth_header,
    _create_user,
    _login,
    _secret_kek,
    _stub_audit_log,
    auth_mod,
    client,
    enterprise_auth,
    db,
    setup_db,
)
from oidc_provider import ABSENT, Provider  # noqa: E402

# Fixtures taken over from test_enterprise_auth, which pytest finds by name.
__all__ = ["_secret_kek", "_stub_audit_log", "client", "setup_db"]

NEW_PASSWORD = "Other@5678"


def _set(user, **values):
    for name, value in values.items():
        setattr(user, name, value)
    db.session.commit()


def _token(user):
    return auth_mod.create_access_token(identity=str(user.id))


class TestAccountState:
    @pytest.mark.parametrize("status", [UserStatus.INACTIVE, UserStatus.SUSPENDED])
    def test_deactivated_admin_cannot_use_an_old_token(self, client, status):
        admin = _create_user(role=UserRole.ADMIN)
        headers = _auth_header(_token(admin))
        _set(admin, status=status)

        assert client.get("/api/v1/auth/users", headers=headers).status_code == 401
        assert client.get("/api/v1/tenants", headers=headers).status_code == 401
        resp = client.post("/api/v1/auth/mfa/enroll", headers=headers)
        assert resp.status_code == 401

    @pytest.mark.parametrize(
        "method, path",
        [
            ("get", "/api/v1/auth/users"),
            ("put", "/api/v1/auth/change-password"),
        ],
    )
    def test_token_of_a_missing_user_is_refused(self, client, method, path):
        headers = _auth_header(auth_mod.create_access_token(identity="4242"))
        body = {"current_password": "x", "new_password": "y"}
        resp = getattr(client, method)(path, headers=headers, json=body)
        assert resp.status_code == 401

    def test_demoted_admin_loses_admin_routes_at_once(self, client):
        admin = _create_user(role=UserRole.ADMIN)
        headers = _auth_header(_token(admin))
        _set(admin, role=UserRole.VIEWER)
        assert client.get("/api/v1/auth/users", headers=headers).status_code == 403


class TestSessionEnd:
    def _refresh(self, client, session):
        return client.post(
            "/api/v1/auth/refresh", headers=_auth_header(session["refresh_token"])
        )

    def test_logout_ends_the_refresh_token_too(self, client):
        user = _create_user()
        mine, other = _login(client, user).json, _login(client, user).json
        client.post("/api/v1/auth/logout", headers=_auth_header(mine["access_token"]))

        assert self._refresh(client, mine).status_code == 401
        # Signing out here does not sign the user out elsewhere.
        assert self._refresh(client, other).status_code == 200

    def test_logout_after_a_refresh_ends_the_whole_session(self, client):
        session = _login(client, _create_user()).json
        renewed = self._refresh(client, session).json["access_token"]
        client.post("/api/v1/auth/logout", headers=_auth_header(renewed))

        for token in (session["access_token"], renewed):
            resp = client.get("/api/v1/auth/profile", headers=_auth_header(token))
            assert resp.status_code == 401
        assert self._refresh(client, session).status_code == 401

    def test_changing_the_password_ends_earlier_sessions(self, client):
        user = _create_user()
        stolen = _login(client, user).json
        with patch.object(auth_mod, "datetime", wraps=datetime) as clock:
            # The same second in which the session began.
            issued = decode_token(stolen["access_token"])["iat"]
            clock.utcnow.return_value = datetime.utcfromtimestamp(issued)
            resp = client.put(
                "/api/v1/auth/change-password",
                headers=_auth_header(stolen["access_token"]),
                json={
                    "current_password": VALID_PASSWORD,
                    "new_password": NEW_PASSWORD,
                },
            )
        assert resp.status_code == 200
        assert self._refresh(client, stolen).status_code == 401
        headers = _auth_header(stolen["access_token"])
        assert client.get("/api/v1/auth/profile", headers=headers).status_code == 401

    def test_password_can_be_changed_twice(self, client, monkeypatch):
        user = _create_user()
        now = datetime.utcnow()
        for age, old, new in (
            (60, VALID_PASSWORD, NEW_PASSWORD),
            (0, NEW_PASSWORD, "Third@9012"),
        ):
            monkeypatch.setattr(auth_mod, "datetime", MagicMock(wraps=datetime))
            auth_mod.datetime.utcnow.return_value = now - timedelta(seconds=age)
            resp = client.put(
                "/api/v1/auth/change-password",
                headers=_auth_header(_token(user)),
                json={"current_password": old, "new_password": new},
            )
            assert resp.status_code == 200

    @pytest.mark.parametrize("new", ["weak", 12345678])
    def test_unusable_new_password_is_a_client_error(self, client, new):
        resp = client.put(
            "/api/v1/auth/change-password",
            headers=_auth_header(_token(_create_user())),
            json={"current_password": VALID_PASSWORD, "new_password": new},
        )
        assert resp.status_code == 400

    @pytest.mark.parametrize(
        "peer, shown",
        [
            ("192.0.2.7", "192.0.2.7"),
            ("192.0.2.7\nforged entry", "unknown"),
            (None, "unknown"),
        ],
    )
    def test_logged_address_is_only_ever_an_address(self, peer, shown):
        with auth_mod.app.test_request_context(
            headers={"X-Forwarded-For": "203.0.113.5"},
            environ_overrides={"REMOTE_ADDR": peer},
        ):
            assert auth_mod._peer_address() == shown


class TestLockout:
    def test_lock_ends_when_its_time_is_up(self, client):
        user = _create_user()
        past = datetime.utcnow() - timedelta(seconds=1)
        _set(user, failed_login_attempts=5, locked_until=past)
        assert _login(client, user).status_code == 200

    def test_one_slip_after_a_lock_does_not_lock_again(self, client):
        user = _create_user()
        past = datetime.utcnow() - timedelta(seconds=1)
        _set(user, failed_login_attempts=5, locked_until=past)
        client.post(
            "/api/v1/auth/login", json={"username": user.username, "password": "no"}
        )
        assert _login(client, user).status_code == 200

    def test_guesses_at_the_same_moment_are_all_counted(self):
        user = _create_user()
        assert user.failed_login_attempts == 0  # what this request has read
        others = auth_mod.User.__table__.update().values(failed_login_attempts=4)
        with db.engine.begin() as elsewhere:
            elsewhere.execute(others)
        auth_mod.increment_failed_login(user)
        assert user.failed_login_attempts == 5 and user.locked_until

    def test_a_right_guess_is_refused_if_others_locked_it_meanwhile(
        self, client, monkeypatch
    ):
        user = _create_user()

        def hashing(this, _password):
            auth_mod.db.session.execute(
                auth_mod.User.__table__.update().values(failed_login_attempts=5)
            )
            return True

        monkeypatch.setattr(auth_mod.User, "check_password", hashing)
        assert _login(client, user).status_code == 403

    def test_the_count_is_taken_before_it_is_judged(self, monkeypatch):
        counts = iter(range(1, 5))
        store = MagicMock(incr=lambda _key: next(counts))
        monkeypatch.setattr(auth_mod, "redis_client", store)
        allowed = [auth_mod.rate_limit("k", limit=2, window=60) for _ in range(4)]
        assert allowed == [True, True, False, False]

    def test_attempts_on_one_account_do_not_block_another(self, client, monkeypatch):
        """Everyone arrives from the gateway's address."""
        user = _create_user()
        counts: dict = {}

        def rationed(key, limit, window):
            counts[key] = counts.get(key, 0) + 1
            return counts[key] <= limit

        monkeypatch.setattr(auth_mod, "rate_limit", rationed)
        for _ in range(6):
            client.post(
                "/api/v1/auth/login", json={"username": "nobody", "password": "no"}
            )
        assert _login(client, user).status_code == 200

    @pytest.fixture
    def counting(self, monkeypatch):
        monkeypatch.setattr(auth_mod.limiter, "enabled", True)
        monkeypatch.setattr(
            auth_mod.limiter, "_limiter", FixedWindowRateLimiter(MemoryStorage())
        )

    @pytest.mark.parametrize(
        "path, body",
        [
            ("login", {"username": "nobody{n}", "password": 1}),
            ("mfa/challenge", {"mfa_token": "bogus{n}", "code": "1"}),
            ("refresh", {}),
            ("sso/oidc/callback", {}),
        ],
    )
    def test_strangers_cannot_use_up_everyones_allowance(
        self, client, counting, monkeypatch, path, body
    ):
        """All of them arrive from the gateway, which limits each client."""
        user = _create_user(mfa=path == "mfa/challenge")
        url = f"/api/v1/auth/{path}"
        for n in range(70):
            forged = {k: str(v).format(n=n) for k, v in body.items()}
            client.post(url, json=forged)

        if path == "sso/oidc/callback":
            assert client.post(url, json={}).status_code == 501
            return
        if path == "refresh":
            token = auth_mod.create_refresh_token(identity=str(user.id))
            assert client.post(url, headers=_auth_header(token)).status_code == 200
            return
        resp = _login(client, user)
        assert resp.status_code == 200
        if path == "mfa/challenge":
            code = pyotp.TOTP(user.mfa_secret).now()
            answer = {"mfa_token": resp.json["mfa_token"], "code": code}
            assert client.post(url, json=answer).status_code == 200


class TestSecondFactor:
    def _challenge(self, client, pending, code):
        return client.post(
            "/api/v1/auth/mfa/challenge", json={"mfa_token": pending, "code": code}
        )

    def test_enrolling_again_does_not_replace_the_factor(self, client):
        user = _create_user(mfa=True)
        before = user.mfa_secret
        resp = client.post(
            "/api/v1/auth/mfa/enroll", headers=_auth_header(_token(user))
        )
        assert resp.status_code == 409
        db.session.refresh(user)
        assert user.mfa_secret == before

    def test_new_backup_codes_need_the_current_code(self, client):
        user = _create_user(mfa=True)
        headers = _auth_header(_token(user))
        path = "/api/v1/auth/mfa/backup-codes"
        assert client.post(path, headers=headers, json={}).status_code == 400
        resp = client.post(path, headers=headers, json={"code": "000000"})
        assert resp.status_code == 401
        db.session.refresh(user)
        assert user.mfa_backup_codes is None

    def test_deactivated_during_the_challenge(self, client):
        user = _create_user(mfa=True)
        pending = _login(client, user).json["mfa_token"]
        _set(user, status=UserStatus.INACTIVE)
        resp = self._challenge(client, pending, pyotp.TOTP(user.mfa_secret).now())
        assert resp.status_code == 401

    def test_wrong_codes_lock_the_account(self, client):
        """The password alone must not buy unlimited guesses at the code."""
        user = _create_user(mfa=True)
        for _ in range(5):
            pending = _login(client, user).json["mfa_token"]
            assert self._challenge(client, pending, "000000").status_code == 401
        resp = self._challenge(client, pending, pyotp.TOTP(user.mfa_secret).now())
        assert resp.status_code == 403
        assert _login(client, user).status_code == 403

    def test_right_code_clears_earlier_failures(self, client):
        user = _create_user(mfa=True)
        pending = _login(client, user).json["mfa_token"]
        self._challenge(client, pending, "000000")
        code = pyotp.TOTP(user.mfa_secret).now()
        assert self._challenge(client, pending, code).status_code == 200
        db.session.refresh(user)
        assert user.failed_login_attempts == 0

    @pytest.mark.parametrize("code", [123456, None, ["1"], {"a": 1}])
    def test_odd_code_is_a_client_error(self, client, code):
        user = _create_user(mfa=True)
        pending = _login(client, user).json["mfa_token"]
        assert self._challenge(client, pending, code).status_code == 400
        for path in ("verify", "disable", "backup-codes"):
            resp = client.post(
                f"/api/v1/auth/mfa/{path}",
                headers=_auth_header(_token(user)),
                json={"code": code},
            )
            assert resp.status_code == 400


class TestSingleSignOn:
    def _callback(self, client, monkeypatch, **userinfo):
        idp = Provider(enterprise_auth, monkeypatch)
        return idp.finish(client, idp.begin(client), userinfo)

    def test_deactivated_user_gets_no_session(self, client, monkeypatch):
        user = _create_user()
        _set(user, status=UserStatus.INACTIVE)
        resp = self._callback(client, monkeypatch, email=user.email)
        assert resp.status_code == 403
        assert "access_token" not in resp.json

    def test_second_factor_still_applies(self, client, monkeypatch):
        user = _create_user(mfa=True)
        resp = self._callback(client, monkeypatch, email=user.email)
        assert "access_token" not in resp.json
        code = pyotp.TOTP(user.mfa_secret).now()
        done = client.post(
            "/api/v1/auth/mfa/challenge",
            json={"mfa_token": resp.json["mfa_token"], "code": code},
        )
        assert done.status_code == 200

    @pytest.mark.parametrize("trusted", [False, True])
    @pytest.mark.parametrize("claim", [False, "false", None, 0, "yes"])
    def test_unverified_address_does_not_claim_an_account(
        self, client, monkeypatch, claim, trusted
    ):
        monkeypatch.setattr(
            enterprise_auth, "OIDC_ALLOW_MISSING_EMAIL_VERIFIED", trusted, raising=False
        )
        user = _create_user(role=UserRole.ADMIN)
        resp = self._callback(
            client, monkeypatch, email=user.email, email_verified=claim
        )
        assert resp.status_code == 403

    @pytest.mark.parametrize("trusted, status", [(False, 403), (True, 200)])
    def test_provider_that_never_sends_the_claim_needs_opting_in(
        self, client, monkeypatch, trusted, status
    ):
        monkeypatch.setattr(
            enterprise_auth, "OIDC_ALLOW_MISSING_EMAIL_VERIFIED", trusted, raising=False
        )
        info = {"email": _create_user().email}
        resp = self._callback(client, monkeypatch, email_verified=ABSENT, **info)
        assert resp.status_code == status

    def test_known_user_still_signs_in(self, client, monkeypatch):
        user = _create_user()
        resp = self._callback(client, monkeypatch, email=user.email)
        assert resp.status_code == 200
        assert resp.json["access_token"]

    def test_saml_failure_does_not_describe_internals(self, client, monkeypatch):
        monkeypatch.setattr(enterprise_auth, "SAML_IDP_METADATA_URL", "http://idp/m")
        monkeypatch.setattr(
            enterprise_auth, "_get_saml_auth", MagicMock(side_effect=OSError("db01"))
        )
        for method, path in (("get", "login"), ("post", "acs")):
            resp = getattr(client, method)(f"/api/v1/auth/sso/saml/{path}")
            assert "db01" not in json.dumps(resp.json)


class TestProvisioning:
    @pytest.fixture(autouse=True)
    def _configured(self, monkeypatch):
        monkeypatch.setattr(enterprise_auth, "SCIM_BEARER_TOKEN", "scim-test-token")

    def _create(self, client, **extra):
        body = {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": "newcomer",
            **extra,
        }
        return client.post(
            "/api/v1/auth/scim/v2/Users",
            headers=_auth_header("scim-test-token"),
            json=body,
        )

    def test_inactive_user_is_created_inactive(self, client):
        assert self._create(client, active=False).json["active"] is False
        user = User.query.filter_by(username="newcomer").one()
        assert user.status == UserStatus.INACTIVE

    def test_rename_to_a_taken_name_is_a_conflict(self, client):
        taken = _create_user()
        made = self._create(client).json
        resp = client.put(
            f"/api/v1/auth/scim/v2/Users/{made['id']}",
            headers=_auth_header("scim-test-token"),
            json={"userName": taken.username},
        )
        assert resp.status_code == 409

    def test_non_ascii_token_is_refused(self, client):
        resp = client.get(
            "/api/v1/auth/scim/v2/Users", headers={"Authorization": "Bearer \xe9"}
        )
        assert resp.status_code == 401
