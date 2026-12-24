# Operations

For a node installed with `sudo sentinel-core/deploy/node/sentinel-node install`.
It runs from `/opt/sentinel`; settings are in `/opt/sentinel/.env`.

## Health

```bash
sudo sentinel-node doctor
```

It checks that every service is running and healthy, the database schema is
current, the API (8080) and console (3000) answer, a command run on the host
reaches Sentinel, and approved actions can reach the host. For logs:

```bash
sudo docker compose --project-directory /opt/sentinel logs --tail 50 <service>
```

## Upgrade

Back up first. Then, from a newer checkout:

```bash
sudo sentinel-core/deploy/node/sentinel-node install
sudo systemctl restart sentinel   # start the newly built images
sudo sentinel-node doctor
```

`install` replaces the files in `/opt/sentinel` and keeps `/opt/sentinel/.env`
and the data volumes. The restart is needed because `install` does not restart a
service that is already running. It does not add new settings to an existing
`.env`: compare it with `.env.example` and add any that are missing.

## Back up and restore the database

The dump holds the database only, not `.env`. Keep a copy of `.env` somewhere
safe: it holds `SENTINEL_SECRET_KEK`, without which stored MFA secrets cannot
be read. Use your `POSTGRES_USER` and `POSTGRES_DB` if you changed them.

```bash
sudo docker exec sentinel-postgres pg_dump -U sentinel -Fc sentinel_db > sentinel.dump
```

Restore into an installed node. This replaces the current database:

```bash
sudo systemctl stop sentinel
sudo docker start sentinel-postgres
sleep 10
sudo docker exec sentinel-postgres dropdb -U sentinel --force sentinel_db
sudo docker exec sentinel-postgres createdb -U sentinel sentinel_db
sudo docker exec -i sentinel-postgres pg_restore -U sentinel -d sentinel_db --exit-on-error < sentinel.dump
sudo systemctl start sentinel
sudo sentinel-node doctor
```

On a new machine, run `install` first: it creates the `sentinel_app` database
role that the dump grants rights to.

## A sensor goes silent

Do not rely on being told: run `doctor` on a schedule. The check "commands run
on this host are seen" is the one that fails.

1. Find the sensor: `grep NODE_SENSOR /opt/sentinel/.env`.
2. `auditd`: check `systemctl status auditd`, that `sudo auditctl -l` lists
   rules (`sudo augenrules --load` reloads them), and that
   `/var/log/audit/audit.log` is growing and the disk is not full.
3. `exec-tap`: `sudo docker logs --tail 50 sentinel-exec-tap`, then
   `sudo docker restart sentinel-exec-tap`.
4. `sudo docker logs --tail 50 sentinel-node-collector`. If events arrive but no
   alerts appear, check `sentinel-node-consumer` and `sentinel-chain-worker`.
5. `sudo systemctl restart sentinel`, then `doctor` again. Re-running `install`
   also re-selects the sensor.

Commands run while the sensor was down may be missing from Sentinel.
