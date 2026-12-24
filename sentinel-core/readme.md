# SENTINEL — Core

Security platform for server/endpoint telemetry, AI-assisted detection, policy orchestration, and compliance reporting.

> **Status:** active v1 → v2 revamp. This README describes the currently shipping v1 implementation. Target v2 architecture is in `docs/revamp/`.

## What runs

A self-protecting Linux node: a sensor (auditd or exec-tap), a command detector
and attack chains, approvals, and reversible containment on the host. See
[docs/architecture.md](docs/architecture.md). Kafka, Flink, DRL, XAI,
compliance, HIDS and hardening are legacy `--profile full` parts, not part of a
node.

## Start

Install on a host with `sudo deploy/node/sentinel-node install`, or for
development see [QUICKSTART.md](QUICKSTART.md). Python 3.12+ and Node.js for
local development.

## Project structure

```
sentinel-core/
├── backend/
│   ├── ai-engine/          # ML detection
│   ├── alert-service/
│   ├── api-gateway/
│   ├── auth-service/
│   ├── compliance-engine/  # framework scaffolding
│   ├── data-collector/
│   ├── drl-engine/         # research prototype (demoted)
│   ├── policy-orchestrator/
│   ├── node-responder/     # acts on the host
│   ├── llm-gateway/        # analyst copilot
│   ├── xai-service/        # SHAP
│   └── xdp-collector/      # eBPF/XDP
├── frontend/admin-console/
├── infrastructure/terraform/
├── stream-processing/flink-jobs/
├── docs/
│   ├── revamp/             # v2 SRS/SDD/SDP + GIT-RESTRUCTURE
│   └── adr/                # architecture decisions
├── docker-compose.yml
└── init.sql
```

Full spec index: [`docs/SPECIFICATIONS.md`](docs/SPECIFICATIONS.md). Quick refs: [`docs/security.md`](docs/security.md), [`docs/api-reference.md`](docs/api-reference.md), [`docs/ml-models.md`](docs/ml-models.md).

## API

See [docs/api-reference.md](docs/api-reference.md).

## Configuration

See `.env.example`. Key variables:

| Variable | Description | Required |
|---|---|---|
| `JWT_SECRET_KEY` | JWT signing key | Yes |
| `POSTGRES_PASSWORD` | DB password | Yes |
| `ADMIN_USERNAME` | Initial admin | Yes |
| `ADMIN_PASSWORD` | Initial admin password | Yes |
| `ADMIN_EMAIL` | Initial admin email | Yes |

### Audit log migration for v2.0.0+ (T-031)

The shared SOC2 audit path uses PostgreSQL `audit_log` as the only audit
storage surface — protected at the role level by the `sentinel_app` REVOKE
matrix (`INSERT, SELECT` only; `UPDATE, DELETE, TRUNCATE` revoked).

Operators upgrading from a Redis-backed audit deployment must run the
one-shot backfill before promoting v2.0.0+:

```shell
python scripts/migrate_audit_redis_to_pg.py \
    --redis-url "$REDIS_URL" \
    --database-url "$DATABASE_URL" \
    --delete-after-verify
```

Verification gate before Redis deletion:
`new_inserts + pre_existing_matches == successfully_parsed_records`.

Skipped malformed records are quarantined in
`scripts/migrate_audit_redis_to_pg.skipped.jsonl` for SOC review. Use
`--dry-run` to insert into PG without deleting Redis keys.

## Development

```bash
cd frontend/admin-console && npm install && npm run dev   # also: npm run test
```

Terraform in `infrastructure/terraform/` has not been validated end to end.

## Security

See [docs/security.md](docs/security.md).

## License

MIT — see [`../LICENSE`](../LICENSE).
