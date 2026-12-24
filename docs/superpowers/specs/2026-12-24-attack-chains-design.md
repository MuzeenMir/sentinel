# Attack Chains — design

- **Date:** 2026-12-24
- **Status:** implemented
- **Scope:** node path only (single host, offline). No Kafka, no Flink, no LLM in the decision path.

## Problem

The node detector scores one `execve` at a time and forgets it. The parser even
discards `ppid`. Two consequences:

1. **Alerts have no story.** An analyst sees `chmod 4755 /tmp/.x` and must work
   out by hand what ran it and what it led to.
2. **Quiet attacks are invisible.** `whoami`, `ss -tnp`, `tar czf`, `curl -T`
   each score zero. Together, from one process tree, in four minutes, they are
   an intrusion.

And when a human is asked to approve containment, nothing tells them what the
action would achieve or what it would break.

## What it does

A second, independent consumer of the `node:events` stream (`chain_worker.py`):

1. **Rebuilds causality.** Links each exec to its parent, to earlier images of
   the same pid (re-exec), and to whoever *wrote* the file it runs.
2. **Tags techniques.** Maps commands to MITRE ATT&CK techniques with a weight.
   Most are weak on their own.
3. **Opens chains.** Either because one event is already a detector alert
   (`origin=alert`), or because several weak techniques across at least three
   tactics cluster in time (`origin=emergent`).
4. **Computes containment cuts.** For each process in the chain: if it had been
   stopped at the moment of detection, which later steps could not have
   happened, and how many other commands would have been blocked with it.

The console shows this as a replayable timeline.

## Approaches considered

| Approach | Trade-off | Verdict |
|---|---|---|
| Extend `node_consumer` in place | One process, but a bug in correlation could stall alerting | Rejected |
| Postgres recursive CTE over stored events | Queryable, but means persisting every exec (high volume, holds argv secrets) | Rejected |
| **Separate worker, in-memory graph, replayable from the stream** | Bounded memory; needs the stream retained | **Chosen** |
| LLM correlates alerts | Non-deterministic, and argv is attacker-controlled text | Rejected |

## Key decisions

- **State is a pure function of the stream.** The worker has no consumer group
  and no checkpoint. On boot it replays what the stream retains, and upserts are
  idempotent. A crash cannot strand a message.
- **Unseen parents are explicit.** A process that forks without exec never
  reaches auditd. Its children hang off a *ghost* node. When both sides share an
  audit session the ghost is attached to that session's root and the edge is
  marked `inferred`, never presented as observed.
- **Write→execute is a causal edge.** `curl -o /tmp/x` in one tree and cron
  running `/tmp/x` in another belong to one chain. Only write→execute links;
  shared *reads* do not, or `/etc/passwd` would join the whole host.
- **Trees stop at service managers.** Otherwise everything descends from
  `systemd` and the host is one chain.
- **Two cut numbers, not one.** The cut is computed from the moment the chain
  became *detectable*. Steps before that are reported as already done. Quoting
  hindsight prevention would overstate what the product could have achieved.
- **Advisory only.** Nothing here calls an enforcement adapter. There is no
  process-kill adapter today, and the UI says so.

## Known limits

- Exec telemetry only: an attacker working inside one process (shellcode, a
  long-lived Python implant) produces no steps.
- A patient attacker who spaces weak steps beyond the correlation window does
  not trigger an emergent chain. Alert-level events still open one.
- Signals are argv patterns, so renaming a binary evades the name-based ones.
- The cut assumes the attacker does not retry by another route.
- Lineage needs `ppid`. Sensors that omit it still work, but each exec stands
  alone unless an artifact edge links it.

## Data

`node_chains`, one row per chain, owner-write and `SELECT` for `sentinel_app`,
matching `node_alerts`. The graph is a bounded JSONB snapshot. Common secret
shapes in argv are redacted before the snapshot is stored.

## Failure behaviour

| Failure | Result |
|---|---|
| Postgres down | Worker exits, compose restarts it, it replays the stream |
| Malformed event | Logged and skipped |
| Event flood | Graph evicts the oldest processes at a fixed cap; stream trims at `NODE_STREAM_MAXLEN` |
| Worker dead | Alerting unaffected; the consumers are independent |
