"""Accounts made by SSO and SCIM, against real row-level security.

Runs auth-service as sentinel_app, the role it has in production. In a process
of its own, since the service reads its settings on import.
"""

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

DB_URL = os.environ.get("AUDIT_TEST_DATABASE_URL")
pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not DB_URL, reason="AUDIT_TEST_DATABASE_URL unset"),
]
_SERVICE = Path(__file__).resolve().parents[1] / "auth-service"

_SCRIPT = """
import json, sys
from unittest.mock import patch
import fakeredis
with patch("redis.ConnectionPool.from_url"), patch(
    "redis.Redis", return_value=fakeredis.FakeStrictRedis()
):
    import app as service
import enterprise_auth
name, out = sys.argv[1], {}
service.limiter.enabled = False
with service.app.test_request_context():
    try:
        user = enterprise_auth._find_or_create_sso_user(f"{name}@sso.test", "")
        out["sso"] = user.tenant_id
    except Exception as exc:
        service.db.session.rollback()
        out["sso"] = type(exc).__name__
reply = service.app.test_client().post(
    "/api/v1/auth/scim/v2/Users",
    headers={"Authorization": "Bearer scim"},
    json={
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": f"{name}_scim",
    },
)
out["scim"], out["detail"] = reply.status_code, (reply.json or {}).get("detail")
out["visible"] = []
for tenant in ("7", "8"):
  service.os.environ["DEFAULT_TENANT_ID"] = tenant
  with service.app.test_request_context():
    made = service.User.query.filter(service.User.username.like(f"{name}%"))
    out["visible"] += sorted(u.username for u in made)
    made.delete(synchronize_session=False)
    service.db.session.commit()
print("RESULT" + json.dumps(out))
"""


def _provision(name, **tenants):
    pytest.importorskip("flask_sqlalchemy")
    env = {
        **{k: v for k, v in os.environ.items() if "TENANT_ID" not in k},
        "DATABASE_URL": DB_URL,
        "REDIS_URL": "memory://",
        "JWT_SECRET_KEY": "not-a-real-secret-only-for-this-test",
        "SCIM_BEARER_TOKEN": "scim",
        "PYTHONPATH": str(_SERVICE),
        **tenants,
    }
    done = subprocess.run(
        [sys.executable, "-c", _SCRIPT, name],
        env=env,
        cwd=_SERVICE,
        capture_output=True,
        text=True,
        timeout=60,
    )
    lines = [ln for ln in done.stdout.splitlines() if ln.startswith("RESULT")]
    assert lines, done.stderr
    return json.loads(lines[0][len("RESULT") :])


def test_new_accounts_get_the_installations_tenant():
    name = f"u{uuid.uuid4().hex[:12]}"
    made = _provision(name, DEFAULT_TENANT_ID="7", BOOTSTRAP_TENANT_ID="7")
    assert made["sso"] == 7
    assert made["scim"] == 201
    assert made["visible"] == [name, f"{name}_scim"]


@pytest.mark.parametrize(
    "tenants", [{}, {"DEFAULT_TENANT_ID": "7", "BOOTSTRAP_TENANT_ID": "8"}]
)
def test_without_one_clear_tenant_nothing_is_created(tenants):
    name = f"u{uuid.uuid4().hex[:12]}"
    made = _provision(name, **tenants)
    assert made["sso"] == "NoTenantError"
    assert made["scim"] == 503
    assert "default tenant" in made["detail"]
    assert made["visible"] == []
