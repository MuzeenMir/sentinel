# Troubleshooting

On an installed node start with `sudo sentinel-node doctor`, and see
[operations](docs/operations.md). In a checkout use `docker compose ps` and
`docker compose logs <service>`.

| Symptom | What to do |
|---|---|
| Compose says `set POSTGRES_PASSWORD` (or another variable) | Add it to `.env`. `scripts/generate_env.sh` creates a new `.env` but keeps an existing one |
| Install says Sentinel containers already exist | Run the `docker compose ... down` command it prints. Data is kept |
| Port 3000 or 8080 is in use | Stop the other program |
| Console unreachable from another machine | Expected. Use an SSH tunnel: `ssh -L 3000:localhost:3000 host` |
| `db-migrate` failed | `docker compose logs db-migrate` |
| Commands are not seen | [A sensor goes silent](docs/operations.md#a-sensor-goes-silent) |
| Alerts have no model explanation | Optional. `sudo sentinel-node add-model` |

The database is not published on a host port. Use `docker compose exec postgres psql`.
