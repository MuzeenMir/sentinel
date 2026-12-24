"""Required checks must be able to fail.

GitHub skips a job whose dependency failed, and branch protection accepts a
skipped check. An aggregator without ``if: always()`` therefore lets a failing
suite through while looking like a gate.
"""

import json
from pathlib import Path

import pytest
import yaml

_GITHUB = Path(__file__).resolve().parents[3] / ".github"
_JOBS = {
    name: job
    for path in _GITHUB.glob("workflows/*.yml")
    for name, job in yaml.safe_load(path.read_text())["jobs"].items()
}
_REQUIRED = json.loads((_GITHUB / "branch-protection.json").read_text())[
    "required_status_checks"
]
_CONTEXTS = _REQUIRED if isinstance(_REQUIRED, list) else _REQUIRED["contexts"]


@pytest.mark.parametrize("name", _CONTEXTS)
def test_required_check_fails_when_a_dependency_does(name):
    job = _JOBS[name]
    if not job.get("needs"):
        return
    assert "always()" in str(job.get("if")), f"{name} is skipped, not failed"
    script = " ".join(str(step) for step in job["steps"])
    assert "needs." in script and "exit 1" in script, f"{name} ignores results"


def test_tests_beside_each_service_are_run():
    """These suites cover the live detection path and once ran nowhere."""
    script = str(_JOBS["unit-services"]["steps"])
    for service in ("data-collector", "ai-engine", "api-gateway"):
        assert service in script
    assert "unit-services" in _JOBS["unit"]["needs"]


def test_runners_are_pinned():
    """ "ubuntu-latest" moved to 26.04 while nobody was looking and broke four
    required checks at once: new Python, no Playwright, newer kernel headers."""
    assert {j["runs-on"] for j in _JOBS.values()} == {"ubuntu-24.04"}
