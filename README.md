# SENTINEL

Server and endpoint security platform: telemetry collection, AI-assisted detection, policy orchestration, and compliance reporting. Deployed via Docker Compose (dev) or Terraform/AWS (infra scaffolded, not production-validated).

> **Status:** active development. This repository is mid-revamp (v1 → v2). Claims below describe what currently ships. Target architecture and timeline live in `sentinel-core/docs/revamp/`. An April 2026 audit (`CODE-REVIEW-main-2026-04-18.md`) drives the v2 plan.

## What ships today (v1)

- **Backend microservices** (Flask, Python): auth, API gateway, alert, AI engine, XAI, data collector, policy orchestrator, compliance engine, DRL engine (demoted to research), hardening service.
- **Admin console** (React 18 + TypeScript + Vite): dashboard, policy, alert and attack chain views.
- **Attack chains** (node path): links host commands by what started them, so a multi-step intrusion can surface even when no single command alerts. Advisory only. See `sentinel-core/docs/attack-chains.md`.
- **Stream processing**: Apache Flink jobs over Kafka.
- **ML detection**: XGBoost, LSTM, Isolation Forest, Autoencoder ensemble. Accuracy numbers are research-grade, not production benchmarks.
- **Explainability**: SHAP integration via XAI service.
- **Compliance engine**: framework scaffolding for GDPR / HIPAA / NIST CSF / PCI-DSS. Control mapping is partial; no external certification.
- **Infrastructure**: Terraform modules for AWS (VPC, RDS, ElastiCache, MSK). Not deployed or validated end-to-end in production.

## What does not yet ship (deferred to v2)

- Real multi-tenant isolation with Postgres RLS.
- Consolidated services (11 → 4 + llm-gateway is a v2 goal).
- SSO / SCIM, billing, SOC2 certification.
- Helm charts and Kubernetes production deploy.
- SBOM + cosign signed releases (Phase 0 in progress).
- Signed, append-only audit at the Postgres role level.

## Install on a host

On Ubuntu or Debian, to protect the machine you run it on:

```bash
sudo sentinel-core/deploy/node/sentinel-node install
```

It installs what is missing, creates new secrets, builds and starts the
services, and then checks the whole path from a command run on the host to an
approved action reaching it. It runs from `/opt/sentinel`. Afterwards
`sudo sentinel-node doctor` repeats the checks and `sudo sentinel-node uninstall`
undoes everything. The console listens on this host only.

`sudo sentinel-node add-model` adds a language model that explains each alert. It
runs on the host, on a network with no way out, and never decides anything. On a
machine without internet access, pass it a `.gguf` file.

## Quick start (dev)

```bash
cd sentinel-core
./scripts/generate_env.sh       # creates .env with new secrets
docker compose up -d
```

Typical URLs (dev compose):

- Admin console: http://localhost:3000
- API gateway: http://localhost:8080
- API docs: http://localhost:8080/docs

Initial admin credentials are set via `ADMIN_USERNAME` / `ADMIN_PASSWORD` / `ADMIN_EMAIL` in `.env`.

## Repository layout

```
sentinel-core/
├── backend/                    # Flask microservices
├── frontend/admin-console/     # React + Vite admin UI
├── stream-processing/          # Flink jobs
├── training/                   # ML / DRL training scripts
├── infrastructure/terraform/   # AWS Terraform (scaffolded)
├── docs/                       # Quick refs + specifications index
│   └── revamp/                 # v2 design docs (SRS/SDD/SDP, GIT-RESTRUCTURE, ADRs)
├── tests/                      # Integration + e2e
└── docker-compose.yml
```

A git-flatten of `sentinel-core/` → repo root is scheduled in Phase 0 of the revamp. After that lands, these paths move up one level.

## Documentation

- **Specification index**: `sentinel-core/docs/SPECIFICATIONS.md`
- **Quick refs**: `sentinel-core/docs/security.md`, `sentinel-core/docs/api-reference.md`, `sentinel-core/docs/ml-models.md`
- **Overview**: `sentinel-core/readme.md`
- **v2 revamp**: `sentinel-core/docs/revamp/README.md` and siblings
- **ADRs**: `sentinel-core/docs/adr/`
- **Backlog**: `sentinel-core/docs/revamp/BACKLOG.md`

## Contributing

- Conventional Commits required (`commitlint.config.js`). Scopes include `collector | analyzer | controller | console | agent | llm-gateway | revamp | opa | helm | ci | docs | migrations | deps`.
- Pre-commit hooks via `.pre-commit-config.yaml`. Install with `pre-commit install`.
- `CODEOWNERS` gates review. Squash-merge only; signed commits required on `main`.

## License

MIT — see `LICENSE`.
