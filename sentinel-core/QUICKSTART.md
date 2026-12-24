# Quick start

## Protect a Linux host

Ubuntu or Debian with systemd:

```bash
sudo sentinel-core/deploy/node/sentinel-node install
```

See [operations](docs/operations.md) for health checks, upgrades and backups.

## Run from a checkout (development)

Needs Docker with Compose v2 and `openssl`. From `sentinel-core/`:

```bash
./scripts/generate_env.sh    # creates .env with new secrets
docker compose up -d
```

- Console: http://localhost:3000
- API: http://localhost:8080 (interactive docs at `/docs`)

Both listen on 127.0.0.1 unless `SENTINEL_BIND_ADDRESS` is set; neither has TLS.
Sign in with `ADMIN_USERNAME` and `ADMIN_PASSWORD` from `.env`. Admins create
other accounts; there is no self-registration.

The sensor reads auditd's log. Where auditd cannot run (such as WSL2), set
`AUDIT_LOG_DIR` to a directory it may write and add `--profile exec-tap`.

`--profile full` starts the legacy Kafka, Flink, Elasticsearch, DRL, XAI,
compliance, HIDS and hardening services. They are not part of a node.

## Stop

```bash
docker compose down        # keeps data
docker compose down -v     # deletes data
```
