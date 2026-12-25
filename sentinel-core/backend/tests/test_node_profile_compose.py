"""The default compose stack must be the lean offline node, not the v1 farm.

Production-pivot spec (2026-06-26): the node is five real moving parts —
collector, local bus (Redis streams), detector, analyst, policy/enforce —
plus store and console. Kafka/Flink and the out-of-MVP v1 services are
gated OFF the node path by config: they carry the ``full`` compose profile
and only start when explicitly requested (COMPOSE_PROFILES=full, used by
the e2e workflows that still exercise the legacy pipeline).
"""

import os

import yaml

_COMPOSE = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "docker-compose.yml")
)

# The distributed pipeline + out-of-MVP v1 services (spec: "what dies /
# collapses for the node").
FULL_ONLY = {
    "prometheus",
    "grafana",
    "ai-engine",
    "zookeeper",
    "kafka",
    "flink-anomaly-detection",
    "flink-feature-extraction",
    "flink-drl-feed",
    "data-collector",
    "drl-engine",
    "elasticsearch",
    "kibana",
    "hids-agent",
    "hardening-service",
    "compliance-engine",
    "xai-service",
}

# The node spine + its store/console — must start with NO profile flags.
NODE_DEFAULT = {
    "postgres",
    "redis",
    "db-migrate",
    "auth-service",
    "api-gateway",
    "admin-console",
    "alert-service",
    "alert-notifier",
    "policy-orchestrator",
    "enforcement-reaper",
    "node-collector",
    "node-consumer",
    "node-responder",
    "chain-worker",
    "llm-gateway",
}


def _services():
    with open(_COMPOSE) as fh:
        return yaml.safe_load(fh)["services"]


def test_legacy_pipeline_is_gated_behind_the_full_profile():
    services = _services()
    for name in FULL_ONLY:
        profiles = services[name].get("profiles") or []
        assert "full" in profiles, f"{name} must carry the 'full' profile"


def test_node_spine_starts_by_default():
    services = _services()
    for name in NODE_DEFAULT:
        profiles = services[name].get("profiles") or []
        assert not profiles, f"{name} must not be profile-gated: {profiles}"


def test_default_services_do_not_depend_on_profiled_ones():
    """depends_on pointing at a profile-gated service makes the default
    `docker compose up` unresolvable — the lean node must come up clean."""
    services = _services()
    for name in NODE_DEFAULT:
        deps = services[name].get("depends_on") or {}
        deps = set(deps) if not isinstance(deps, str) else {deps}
        offenders = deps & FULL_ONLY
        assert not offenders, f"{name} depends on profiled services: {offenders}"


def test_every_long_running_service_returns_after_a_reboot():
    """Dependents retry forever, so a store that stays down after the host
    restarts leaves the whole node crash-looping and blind."""
    services = _services()
    one_shot = {"db-migrate"}
    stuck = {n for n, s in services.items() if s.get("restart") in (None, "no")}
    assert stuck == one_shot


def test_host_control_is_confined_to_the_responder():
    """One small service may act on the host. Everything that can reach it is
    listed here on purpose."""
    services = _services()
    svc = services["node-responder"]
    assert svc["cap_drop"] == ["ALL"]
    assert set(svc["cap_add"]) == {"KILL", "NET_ADMIN", "SYS_PTRACE"}
    assert "privileged" not in svc and "ports" not in svc and svc["read_only"]
    holders = {
        name
        for name, s in services.items()
        if any("responder_socket" in str(v) for v in s.get("volumes") or [])
        or any("NODE_RESPONDER_KEY" in str(e) for e in s.get("environment") or [])
    }
    allowed = {n for n, s in services.items() if "10550" in (s.get("group_add") or [])}
    assert allowed == {"policy-orchestrator", "enforcement-reaper"}
    assert holders == {"node-responder", "policy-orchestrator", "enforcement-reaper"}


def test_gateway_can_read_what_it_serves():
    """Audit log and chain endpoints query Postgres from the gateway itself.
    They must do so as sentinel_app, so row-level security applies."""
    env = dict(e.split("=", 1) for e in _services()["api-gateway"]["environment"])
    assert env["DATABASE_URL"].startswith("postgresql://sentinel_app:")


def test_alert_notifier_only_reads_and_is_not_reachable():
    services = _services()
    svc = services["alert-notifier"]
    assert svc["build"] == services["alert-service"]["build"]
    env = dict(e.split("=", 1) for e in svc["environment"])
    assert env["DATABASE_URL"].startswith("postgresql://sentinel_app:")
    assert "ports" not in svc and svc["cap_drop"] == ["ALL"] and svc["read_only"]
    assert "notifier-heartbeat" in svc["healthcheck"]["test"][1]


def test_node_detection_does_not_carry_the_model_libraries():
    """They made this image 5 GB and the first install many minutes longer."""
    services = _services()
    for name in ("node-consumer", "chain-worker"):
        assert services[name]["build"]["dockerfile"] == "ai-engine/Dockerfile.node"
    lock = os.path.join(
        os.path.dirname(_COMPOSE), "backend/ai-engine/requirements-node.lock"
    )
    with open(lock) as fh:
        pinned = {line.split("==")[0] for line in fh if "==" in line}
    assert pinned == {"redis", "psycopg2-binary"}


def test_every_service_of_the_node_can_be_seen_to_fail():
    """doctor reports what is unhealthy, so nothing may opt out of being asked."""
    with_own_check = {"db-migrate", "redis"}  # it exits; doctor asks for events
    for name, service in _services().items():
        if name in (NODE_DEFAULT | {"triage-worker", "exec-tap"}) - with_own_check:
            assert not service.get("healthcheck", {}).get("disable"), name


def test_nothing_can_fill_the_disk_with_logs_or_take_all_memory():
    for name, service in _services().items():
        assert service["logging"]["options"].keys() >= {"max-size", "max-file"}, name
        if name in NODE_DEFAULT | {"triage-worker", "exec-tap"}:
            assert service.get("mem_limit"), name
