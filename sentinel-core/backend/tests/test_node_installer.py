"""Installing over a running node must update it and lose nothing."""

import subprocess
from pathlib import Path

import pytest

_CORE = Path(__file__).resolve().parents[2]
_SCRIPT = _CORE / "deploy" / "node" / "sentinel-node"


def _bash(home, body):
    """Run ``body`` with the script's functions, acting on ``home`` only."""
    setup = f"""
source {_SCRIPT} help >/dev/null
HOME_DIR={home}/opt; LINK={home}/link; UNIT={home}/unit; RULES={home}/rules
CORE=$HOME_DIR; ENV_FILE=$CORE/.env
systemctl() {{ echo "systemctl $*"; }}
compose() {{ echo "compose $*"; }}
"""
    done = subprocess.run(
        ["bash", "-c", setup + body], capture_output=True, text=True, timeout=30
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.splitlines()


@pytest.mark.parametrize("systemd", ["true", "false"])
def test_installing_again_starts_what_was_just_built(tmp_path, systemd):
    """Starting a unit that is already active does nothing."""
    calls = _bash(
        tmp_path,
        f"""
mkdir -p "$CORE/scripts"; ln -s /bin/true "$CORE/scripts/generate_env.sh"
touch "$ENV_FILE"
has_systemd() {{ {systemd}; }}
docker() {{ :; }}
for f in refuse_other_copy install_packages choose_sensor write_unit cmd_doctor; do
  eval "$f() {{ :; }}"
done
cmd_install
""",
    )
    assert calls.index("compose build --quiet") < calls.index("compose up -d")
    assert ("systemctl start sentinel" in calls) == (systemd == "true")


def test_a_setting_is_not_glued_to_an_unfinished_line(tmp_path):
    _bash(
        tmp_path,
        """
mkdir -p "$CORE"; printf 'A=1\\nLAST=secret' >"$ENV_FILE"
set_env NODE_SENSOR auditd
""",
    )
    text = (tmp_path / "opt" / ".env").read_text()
    assert text == "A=1\nLAST=secret\nNODE_SENSOR=auditd\n"


def test_an_interrupted_upgrade_keeps_the_secrets(tmp_path):
    """Stopped between moving the old copy away and moving the new one in."""
    _bash(
        tmp_path,
        """
mkdir -p "$HOME_DIR.previous"; echo 'POSTGRES_PASSWORD=mine' >"$HOME_DIR.previous/.env"
CORE=$(mktemp -d); trap 'rm -rf "$CORE"' EXIT
mktemp() { command mktemp -d "$(dirname "$HOME_DIR")/staging.XXXXXX"; }
install_files
""",
    )
    assert "mine" in (tmp_path / "opt" / ".env").read_text()


def _crashing(home, *containers, up="20 days ago"):
    lines = "\n".join(
        f"{n} {c} $(date -u -d '{at}' +%FT%T.123456789Z)" for n, c, at in containers
    )
    return _bash(
        home,
        f"""
compose() {{ echo id; }}
docker() {{ cat <<END
{lines}
END
}}
export -f docker
xargs() {{ shift; "$@"; }}
uptime() {{ date -d '{up}' '+%F %T'; }}
crashing
""",
    )


def test_doctor_names_a_service_that_keeps_crashing(tmp_path):
    found = _crashing(
        tmp_path,
        ("node-collector", 7, "2 hours ago"),
        ("redis", 0, "2 hours ago"),
        ("api-gateway", 1, "2 hours ago"),
        ("auth-service", 9, "3 days ago"),
    )
    assert len(found) == 1
    assert found[0].startswith("node-collector (7 times, last on 20")


def test_stumbling_while_the_host_boots_is_not_crashing(tmp_path):
    early = ("api-gateway", 5, "55 minutes ago")
    assert _crashing(tmp_path, early, up="1 hour ago") == []


def test_uninstall_removes_the_firewall_table_when_nothing_can_make_it_again(tmp_path):
    calls = _bash(
        tmp_path,
        """
mkdir -p "$CORE"; touch "$ENV_FILE"; exec 3>&1
compose() { echo "compose $*" >&3; }
has_systemd() { false; }
cmd_uninstall
""",
    )
    steps = [c.split(" --")[0] for c in calls if c.startswith("compose")]
    assert steps[-3:] == ["compose stop", "compose run", "compose down"]
    assert any("delete table inet sentinel" in c for c in calls)
