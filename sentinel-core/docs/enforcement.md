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

The order is always: record who authorised it, act, store how to undo it. If the
undo record cannot be stored, the action is taken back. If the responder's reply
cannot be delivered, it undoes its own work.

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
