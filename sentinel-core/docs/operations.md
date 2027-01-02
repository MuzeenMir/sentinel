# Operations

For a node installed with `sudo sentinel-core/deploy/node/sentinel-node install`.
It runs from `/opt/sentinel`; settings are in `/opt/sentinel/.env`.

## Health

```bash
sudo sentinel-node doctor
```

It checks that every service is running and healthy, none keeps crashing (three
restarts or more, the last within a day), the database schema is current, the API (8080) and console (3000) answer, a command run on the host
reaches Sentinel, and approved actions can reach the host. For logs:

```bash
sudo docker compose --project-directory /opt/sentinel logs --tail 50 <service>
```

## Memory

A node uses about 700 MB, without a local language model. `docker stats` shows more
over time, because it also counts what Linux keeps in memory only as long as nobody
needs the room. Each API service runs one process, which is enough for a few people
using the console. If many do, set `API_WORKERS=4` in `.env` and restart; that takes
about 800 MB more.

## Upgrade

Back up first. Then, from a newer checkout:

```bash
sudo sentinel-core/deploy/node/sentinel-node install
sudo sentinel-node doctor
```

`install` replaces the files in `/opt/sentinel` and keeps `/opt/sentinel/.env`
and the data volumes. It generates any secret the new version needs that `.env`
lacks, and replaces the running containers with the newly built ones.

## Back up and restore

```bash
sudo sentinel-node backup              # to /var/backups/sentinel
sudo sentinel-node backup /mnt/x.tar   # or where you say
```

The file holds the database, the integrations and the few secrets without which
they are of no use, so only root can read it. Keep a copy on another machine. The
language model and events not yet read by the detector are not in it.

To save every night, add a line to root's crontab (`sudo crontab -e`):

```
17 3 * * * /usr/local/sbin/sentinel-node backup >/dev/null
```

Old files are not deleted for you.

```bash
sudo sentinel-node restore /mnt/x.tar
```

The backup is first loaded beside what is there now, so a damaged one or a full
disk changes nothing. For a while that takes twice the space. Then what is there
now is saved, all containment is lifted, and the database and the integrations are
replaced. On a new machine, run `install` first. You then sign in
with the password from the backup, which is also put in `/opt/sentinel/.env`. A
backup from an older version is brought up to date; one from a newer version is
not supported.

## Many alerts of the same kind

Alerts that say the same about the same program, user and host are shown as one,
with their number, the time of the first and how many different commands they
were. **Show each** lists them. **Resolve all** covers those shown, not ones
raised since. If the commands differ, it is offered only there, so that you have
seen them. Approvals are grouped too, but each freezes its own process and is
approved on its own. A language model explains each kind once.

The command is shown with common secret formats masked. Alerts raised before
version 2.4 have none.

## Stop alerts about your own jobs

A program started from `/tmp`, `/var/tmp` or `/dev/shm` raises an alert, because
anyone can write there. If one of your jobs does that, an admin can choose "This
is expected" on its alert and give a reason and an end date.

- It covers one directory for one user id, from then on. A name that changes
  every time can end with a `*`, as in `/tmp/pip-*`.
- Only starting programs and making files executable there is covered. Another
  finding in the same directory, such as a reverse shell, a setuid bit or a
  program named like a known attack tool, still raises an alert with its own
  severity. Attack chains still count the start as a weak step.
- What that user runs there is no longer reported, whatever it is called. So
  cover a directory only its owner can write to. If a job deletes the directory
  afterwards, others can create one with the same name.
- User ids are numbers, so a container that uses the same one is covered too. It
  is the user who started a program, also if the program is setuid.
- What is in force is listed below the alerts, with how often it was needed. An
  admin can end it there. Both are in the audit log.

If you can, let the job use a directory of its own instead.

## Delete old alerts

Alerts and attack chains are kept until you say otherwise. To delete them after a
while, put a number of days, 30 or more, in `/opt/sentinel/.env`:

```
NODE_RETENTION_DAYS=365
```

Then run `sudo sentinel-node start`. They are deleted for good, handled or not, so
take a backup first if you may need them. The audit log is never deleted.

## Send alerts elsewhere

In the console, open "SIEM / Integrations" and add Slack, email, a webhook,
syslog (CEF), Splunk, Elastic, XSOAR, ServiceNow or Jira. Use Test afterwards:
it sends one message, or opens one ticket.

- An integration gets alerts raised after it was added, from its minimum
  severity up (high unless you change it).
- An attack chain is sent too if it is worse than every alert in it, for example
  when it was found from steps too ordinary to raise one. It is sent again only
  if it gets worse.
- Syslog, Splunk and Elastic get every alert. The others get at most 10 single
  messages at a time, then one summary with counts and the worst examples.
- If a receiver is down, its alerts wait and are tried again, at first after 10
  seconds and at most 10 minutes apart. The page shows the error and how many
  are waiting. A receiver may get an alert twice; `alert_id` is the same.
- An alert that a receiver refuses for good, or that fails there 5 times, is sent
  with only its id, severity and time. If that is refused for good too, it is
  skipped. The page shows both.
- Receivers on your own network and on this host are fine, the latter by the
  host's LAN address. Loopback, link-local and Sentinel's own container network
  are refused.
- Syslog over UDP cannot tell whether anything arrived. Use TCP if you can.
- Mail needs STARTTLS or TLS with a certificate the system trusts.
- Messages hold the summary, program, path, host and attack chain title, never
  command arguments. An alert names its chain only if that was already found.
- A webhook with a secret is signed: `X-Sentinel-Signature` is the hex
  HMAC-SHA256 of the request body.
- Only the node's own tenant (`DEFAULT_TENANT_ID`) can see or change integrations.
- The settings are stored in Redis on this node, encrypted with
  `SENTINEL_SECRET_KEK`. If that key changes, integrations get no alerts until it
  is back or they are set up again.

If alerts wait without an error, check
`sudo docker logs --tail 50 sentinel-alert-notifier`.

## A sensor goes silent

Every integration is told within about five minutes when the sensor has gone
silent, the detector stands still or the database is away, whatever severity it
asked for, and again when that is over. So it is when commands went unchecked,
because the audit log was overwritten before it was read, or the detector or the
exec-tap sensor could not keep up. If the kernel's own audit queue overflows, only
`sudo auditctl -s` tells (`lost`); Ubuntu makes programs wait instead. The dashboard shows a silent sensor and a late detector too. A quiet host
is not mistaken for this: Sentinel's own health checks run a command every 30
seconds. `NODE_SILENT_AFTER_SECONDS` changes the five minutes.

Nobody is told if the whole host, Docker or the notifier itself is down. So also
watch the host from outside, or run `doctor` on a schedule. There the check
"commands run on this host are seen" is the one that fails.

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
