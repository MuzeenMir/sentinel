"""Regression coverage for the SBOM workflow post-release path."""

import re
from pathlib import Path

import yaml


REPO_ROOT = Path(__file__).resolve().parents[3]
SBOM_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "sbom.yml"


def _read_workflow() -> str:
    return SBOM_WORKFLOW.read_text(encoding="utf-8")


def _job_block(text: str, job_name: str) -> str:
    match = re.search(
        rf"^  {re.escape(job_name)}:\n(?P<body>.*?)(?=^  [a-zA-Z0-9_-]+:\n|\Z)",
        text,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert match, f"missing {job_name} job"
    return match.group("body")


def _aggregate_script(text: str) -> str:
    job = _job_block(text, "sbom")
    match = re.search(
        r"^\s+- name: Aggregate\n\s+run: \|\n(?P<script>.*)",
        job,
        flags=re.MULTILINE | re.DOTALL,
    )
    assert match, "missing Aggregate run script"
    return match.group("script")


def test_workflow_run_aggregate_skips_non_success_upstream_builds():
    script = _aggregate_script(_read_workflow())

    assert "github.event.workflow_run.conclusion" in script
    assert re.search(
        r"github\.event\.workflow_run\.conclusion\s*}}\s*\"\s*!=\s*\"success\"",
        script,
    )
    assert re.search(r"upstream build.*skip", script, flags=re.IGNORECASE | re.DOTALL)
    assert "exit 0" in script


def test_sbom_images_timeout_allows_heavyweight_image_scans():
    sbom_images = _job_block(_read_workflow(), "sbom-images")
    match = re.search(
        r"^\s+timeout-minutes:\s*(\d+)\s*$", sbom_images, flags=re.MULTILINE
    )

    assert match, "sbom-images must set an explicit timeout"
    assert int(match.group(1)) >= 60


def _workflow(name: str) -> dict:
    return yaml.safe_load((REPO_ROOT / ".github" / "workflows" / name).read_text())


def test_every_built_image_gets_an_sbom_and_a_signature():
    built = _workflow("build.yml")["jobs"]["build-images"]["strategy"]["matrix"]
    signed = _workflow("sbom.yml")["jobs"]["sbom-images"]["strategy"]["matrix"]
    assert sorted(signed["service"]) == sorted(i["service"] for i in built["include"])


def test_every_image_a_node_runs_is_built_in_ci():
    built = _workflow("build.yml")["jobs"]["build-images"]["strategy"]["matrix"]
    dockerfiles = {image["dockerfile"] for image in built["include"]}
    compose = yaml.safe_load(
        (REPO_ROOT / "sentinel-core" / "docker-compose.yml").read_text()
    )
    for name, service in compose["services"].items():
        if "build" not in service or "full" in service.get("profiles", []):
            continue
        context = service["build"]["context"].removeprefix("./")
        dockerfile = service["build"].get("dockerfile", "Dockerfile")
        assert f"sentinel-core/{context}/{dockerfile}" in dockerfiles, name
