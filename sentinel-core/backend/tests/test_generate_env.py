"""Installing must never leave the secrets published in .env.example in use."""

import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

_CORE = Path(__file__).resolve().parents[2]
_SCRIPT = _CORE / "scripts" / "generate_env.sh"


def _run(directory):
    return subprocess.run(
        ["bash", str(_SCRIPT), str(directory)], capture_output=True, text=True
    )


def _values(path):
    pairs = re.findall(r"^([A-Z_]+)=(.*)$", path.read_text(), flags=re.M)
    return dict(pairs)


@pytest.fixture
def fresh(tmp_path):
    shutil.copy(_CORE / ".env.example", tmp_path)
    return tmp_path


def test_every_example_secret_is_replaced(fresh):
    assert _run(fresh).returncode == 0
    example, made = _values(fresh / ".env.example"), _values(fresh / ".env")
    secrets = [k for k, v in example.items() if v.startswith("replace-with")]
    assert len(secrets) >= 7
    assert "replace-with" not in "".join(made.values())
    assert len({made[k] for k in secrets}) == len(secrets), "a secret was reused"
    assert {k: made[k] for k in example if k not in secrets} == {
        k: v for k, v in example.items() if k not in secrets
    }
    assert stat.S_IMODE((fresh / ".env").stat().st_mode) == 0o600


def test_an_existing_file_is_kept(fresh):
    _run(fresh)
    before = (fresh / ".env").read_text()
    assert _run(fresh).returncode == 0
    assert (fresh / ".env").read_text() == before


def test_an_existing_file_with_example_secrets_stops_the_install(fresh):
    shutil.copy(fresh / ".env.example", fresh / ".env")
    result = _run(fresh)
    assert result.returncode == 1 and "JWT_SECRET_KEY" in result.stderr


def test_installer_uses_it():
    assert "generate_env.sh" in (_CORE / "install.sh").read_text()


def _without(path, *names):
    lines = path.read_text().splitlines(keepends=True)
    path.write_text("".join(x for x in lines if x.split("=")[0] not in names))


def test_secrets_a_newer_version_needs_are_added(fresh):
    """An .env from an older release lacks them, and compose then refuses to start."""
    _run(fresh)
    env = fresh / ".env"
    _without(env, "NODE_RESPONDER_KEY", "COPILOT_PROPOSAL_SIGNING_KEY", "POSTGRES_DB")
    text = env.read_text().replace("GRAFANA_PASSWORD=", "GRAFANA_PASSWORD=\n#")
    env.write_text(text.rstrip("\n"))  # as an editor may leave it
    before = _values(env)

    result = _run(fresh)

    assert result.returncode == 0
    after = _values(env)
    for name in ("NODE_RESPONDER_KEY", "COPILOT_PROPOSAL_SIGNING_KEY"):
        assert re.fullmatch(r"[0-9a-f]{64}", after[name])
        assert name in result.stdout and after[name] not in result.stdout
    assert after["GRAFANA_PASSWORD"]
    kept = {k: v for k, v in before.items() if v}
    assert {k: after[k] for k in kept} == kept
    # The example names another database than the default this one has used.
    assert "POSTGRES_DB" not in after
    assert stat.S_IMODE(env.stat().st_mode) == 0o600
