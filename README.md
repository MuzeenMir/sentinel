# SENTINEL

A self-protecting Linux node: it watches the commands run on a host, links them into attack chains and, once an admin approves, contains them reversibly.

> **Status:** active development. This repository is mid-revamp (v1 → v2). Claims below describe what currently ships. Target architecture and timeline live in `sentinel-core/docs/revamp/`. An April 2026 audit (`CODE-REVIEW-main-2026-04-18.md`) drives the v2 plan.

## What ships today

- A sensor (auditd or exec-tap), a command detector and [attack chains](sentinel-core/docs/attack-chains.md).
- Approvals and [reversible containment](sentinel-core/docs/enforcement.md).
- A React admin console and an analyst copilot that only explains and proposes.

The Kafka, Flink, DRL, XAI, compliance, HIDS and hardening services are legacy
`--profile full` parts, not part of a node.

## What does not ship

- SSO / SCIM, billing, any certification.
- Helm charts or a validated cloud deployment (Terraform is scaffolding).
- TLS: the console and API listen on 127.0.0.1 unless `SENTINEL_BIND_ADDRESS` is set.

## Install on a host

On Ubuntu or Debian, to protect the machine you run it on:

```bash
sudo sentinel-core/deploy/node/sentinel-node install
```

It installs what is missing, creates new secrets, builds and starts the
services, and then checks the whole path from a command run on the host to an
approved action reaching it. It runs from `/opt/sentinel`. Afterwards
`sudo sentinel-node doctor` repeats the checks and `sudo sentinel-node uninstall`
undoes everything. The console listens on this host only. `backup` and `restore`
save the node to one file and bring it back.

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

Both listen on 127.0.0.1 only by default. Day-to-day care of a node is in
`sentinel-core/docs/operations.md`.

Initial admin credentials are set via `ADMIN_USERNAME` / `ADMIN_PASSWORD` / `ADMIN_EMAIL` in `.env`.

## Repository layout

```
sentinel-core/
├── backend/                    # Python services
├── frontend/admin-console/     # React + Vite admin UI
├── stream-processing/          # Flink jobs
├── training/                   # ML / DRL training scripts
├── infrastructure/terraform/   # AWS Terraform (scaffolded)
├── docs/                       # Quick refs + specifications index
│   └── revamp/                 # v2 design docs (SRS/SDD/SDP, GIT-RESTRUCTURE, ADRs)
├── tests/                      # Integration + e2e
└── docker-compose.yml
```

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
