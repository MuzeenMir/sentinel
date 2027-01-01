# Containment

An approved action changes the protected host, is recorded under the approver's
name, and is undone automatically. Nothing acts without a signed-in admin.

## What it can do

| Action | Effect | Undone by |
|---|---|---|
| Freeze a process | Pauses it and everything it started. Nothing is lost | Resuming it where it was |
| Block an address | Drops its traffic to and from the host and its containers | Removing the block |
| Limit an address | Drops its traffic above 20 packets a second | Removing the limit |

There is no kill, delete or quarantine-the-host action, because those cannot be
undone.

## How an action starts

- **From an attack chain.** Select a process and choose *Freeze this process*.
  The request names the chain and the process within it, never a pid, so it can
  only reach something Sentinel observed.
- **From Approvals.** High and critical alerts are triaged into a signed
  proposal to freeze the process that raised the alert. The model writes the
  explanation. It never chooses the target.

No language model is needed. Without one, a proposal carries the detector's own
summary. A proposal can be approved for a day (`TRIAGE_APPROVAL_SECONDS`).

Both are in force for 15 minutes by default. Under **Containment** an admin can
release an action early or keep it.

An admin can also block an address or network by hand on the Containment page,
with a reason for the audit log. It expires and can be released or kept like any
other action (`POST /api/v1/containment/address`).

## What it would affect

Before anyone approves, the dialog shows what the action would hit at that moment:

- **Freeze:** the processes it would pause, and the ports that would stop answering.
- **Block:** the open connections it would cut, on the host and in its containers.
- **Either:** that the host would refuse it, and why.

It is a look and no promise: what runs or connects can change before the action. It
does not hold up an approval if the host is slow to answer, and then says that the
effect is not known. For processes that are not of root, the ports are known only
if everything their user runs is in the freeze, as with a database. Otherwise the
dialog says that it cannot be seen. The responder is not given the right to look
into them (`POST /api/v1/containment/preview`).

## How it is carried out

```
console -> api-gateway -> policy-orchestrator -> node-responder -> host
                          checks the admin,      the only service
                          records, sets expiry   that can change it
```

`node-responder` runs in the host's pid and network namespaces with three
capabilities (`KILL`, `NET_ADMIN`, `SYS_PTRACE`). It listens on a unix socket
shared only with the policy orchestrator and the reaper, and every request is
signed with `NODE_RESPONDER_KEY`. It makes no decisions.

The order is always: record who authorised it, store how to undo it, act, mark
the record active. If the record cannot be stored, nothing happens. If anything
after that fails, the action is taken back, unless the target is known to be
unchanged. A record left unfinished by a crash is undone by the reaper within
about five minutes.

The responder writes down which processes a freeze covers before it stops them,
in a file beside its socket. A freeze can therefore be undone even if the answer
was lost, and a process covered by two freezes resumes when the last one ends.

A freeze has five seconds to see everything stop. Running out of time never
resumes anything: the freeze stays in force and is shown as partly frozen, with
the number of processes still running. The same goes for a tree that was still
growing, or in which something ended before it was seen to stop. A partial freeze expires and is
released like any other. Everything is resumed at once if the tree turns out to
hold something that must not be frozen.

`enforcement-reaper` undoes expired actions, retries any undo that failed, and
puts address blocks back if a reboot or another tool removed them.

## What it refuses

- Freezing init, the kernel, the container runtime, `sshd`, `auditd` or Sentinel.
- Blocking the host's own addresses, gateway or DNS servers, loopback, or a
  range wider than /24 (IPv4) or /64 (IPv6).
- A proposal that is altered, expired or already used.
- A process that has exited, or whose pid now belongs to another.
- Anything while a firewall adapter is in dry-run mode.

## Limits

- A frozen process can be resumed by another process of the same user.
- An alert's process has often exited by the time someone approves. The attack
  chain shows its parents, which usually have not.
- Pid reuse is detected by start time, allowing 30 seconds for clock
  corrections on hosts with a large pid space, 2 seconds otherwise.
- A freeze follows parents and children. Descendants whose parent exited before
  the freeze are not found.
- Freezing does not survive a reboot, because the process does not.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `NODE_RESPONDER_KEY` | none, required | Signs requests to the responder |
| `ENFORCEMENT_DEFAULT_VENDOR` | `host` | Where approved proposals are applied |
| `ENFORCEMENT_DEFAULT_TTL_SECONDS` | `900` | How long an action lasts. Between 60 and 86400 |
| `ENFORCEMENT_REAPER_INTERVAL_SECONDS` | `30` | How often expiry is checked |

The other adapters (`iptables`, `nftables`, `aws_security_group`) apply address
rules only, and do nothing unless `ENFORCE_MODE=true`.
