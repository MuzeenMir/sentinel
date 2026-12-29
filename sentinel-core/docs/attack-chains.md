# Attack chains

The node detector judges one command at a time. Attack chains judge what
commands do *together*. They link each command to what started it, then open a
chain when linked commands add up to an intrusion, even if no single command
raised an alert.

Opening a chain changes nothing on the host. An admin can freeze a process from
one; see [Containment](enforcement.md).

## Reading a chain

Open **Attack Chains** in the console and pick one.

- **Lanes** show the kind of activity at each step. A diamond is a step that
  also raised an alert.
- **Processes** are listed in start order. Lines show which process started
  which. A dashed line means the link was inferred from the login session.
- **Detected here** marks the moment there was enough evidence to open the chain.
- **If this had been stopped** says what stopping the selected process at that
  moment would have prevented, and what else it would have blocked. Steps before
  detection are never counted as preventable. "Best place to stop" is the
  process that prevents the most at the least cost.
- **Replay** steps through the attack in order.

## How a chain opens

| Origin | Condition |
|---|---|
| `alert` | One command crossed the detector's alert threshold |
| `emergent` | Weak signals within one window combine to at least `CHAIN_MIN_SCORE` across at least `CHAIN_MIN_TACTICS` tactics |

Repeating a technique adds nothing to the score. Routine work by package
maintainer scripts (creating service accounts, enabling units) is ignored when
`dpkg` or `rpm` started it as root.

## Configuration

Set these in `.env`. They apply to `chain-worker` unless noted.

| Variable | Default | Meaning |
|---|---|---|
| `CHAIN_WINDOW_SECONDS` | `1800` | How close in time weak signals must be. A gap this long also ends a chain |
| `CHAIN_MIN_SCORE` | `0.6` | Combined weight needed for an emergent chain |
| `CHAIN_MIN_TACTICS` | `3` | Distinct tactics needed for an emergent chain |
| `CHAIN_MAX_PROCESSES` | `50000` | Processes held in memory |
| `NODE_STREAM_MAXLEN` | `100000` | For `node-collector`. Events kept in Redis once the detector has read them, which is also how much history a restart can replay |
| `NODE_STREAM_HARD_MAXLEN` | `300000` | For `node-collector`. Unread events kept before the oldest are dropped with an `EVENTS DROPPED` error |

## What the sensor must report

`node-collector` reads `ppid`, `ses` and `cwd` from auditd records, which auditd
includes by default. A sensor that omits `ppid` still works, but its commands
cannot be linked, so only single-command chains will open.

## Accuracy

Measured on recorded real processes; see
[`backend/ai-engine/evals/chains/README.md`](../backend/ai-engine/evals/chains/README.md)
for the numbers, the known mistakes and what the measurement does not show.

## Limits

- Only program launches are visible. Work done inside one process, such as an
  implant that never starts another program, leaves no steps.
- Weak steps spaced further apart than the window do not combine.
- What is copied to the host over `sftp`, as newer versions of `scp` do, is not
  visible. It counts only if a program in a system directory is then run and
  deleted in the same login.
- Technique rules match command names and arguments, so a renamed tool can evade
  them.
- A malicious package can hide account creation or a new service among the
  routine steps ignored for `dpkg` and `rpm`.
- "Prevented" assumes the attacker does not try again another way.
- Work started through separate `tmux` windows or `systemd` units is treated as
  separate, because those programs start many unrelated things.
- Common secret formats are masked in stored arguments. This is best effort, so
  treat `node_chains` as sensitive.

## API

Both need the `admin`, `operator` or `security_analyst` role, because chains show
other users' command lines.

- `GET /api/v1/chains?limit=50` lists open chains, most recent first.
- `GET /api/v1/chains/{chain_id}` returns one chain with its process graph and
  the alerts raised along it.
