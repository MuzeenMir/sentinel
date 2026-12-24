# Chain evaluation

Replays recorded process activity through the chain engine and reports which
traces open a chain.

```bash
python evals/chains/run.py                       # from backend/ai-engine
evals/chains/record.sh                           # re-record everything (Docker)
evals/chains/record.sh benign/c_build            # re-record one
```

`tests/test_chain_traces.py` holds the engine to these results.

## How traces are made

Each script in `benign/` and `attack/` really runs, under `strace`, in a
throwaway container. `strace_to_events.py` turns the log into the exec events a
node sensor would report, including how auditd presents `#!` scripts. Forks without an exec are used to find true parent
pids and are then dropped, because an exec sensor never sees them.

Attack scripts are harmless emulations: placeholder credentials, and no network
beyond loopback. Four benign scripts need the internet and say so on line one.

## Results

"With session" means the audit session id was available, as for anything run
from a login. Daemons have none.

| | With session | Without session |
|---|---|---|
| Attack traces that opened a chain | 7 of 7 | 6 of 7 |
| Attack traces that raised any per-event alert | 1 of 7 | 1 of 7 |
| Benign traces that opened a chain | 1 of 12 | 1 of 12 |

Known mistakes:

- **Missed:** `subshell_exfil` without a session. Every parent is a subshell
  that never ran a program, so nothing ties the steps together.
- **Not an attack:** `holdout_apt_mail_db`. MariaDB's package makes a program
  setuid root, which is reported. Setgid directories, which many packages
  create, no longer are.

### Live check

On 2026-12-24 a kernel exec probe with parent pids ran for 15 minutes on a
developer machine while this suite was being recorded alongside builds, tests
and package installs. Of 24,407 execs, no session ids available:

- Five emergent chains opened, and all five were attack scripts from this
  directory. The sixth quiet attack, `subshell_exfil`, was missed as expected.
- Alert-level chains also opened for `loud_privesc`, for the known false alarm,
  and for development tools running from `/tmp`, which the detector flags by
  design.

The capture holds a person's command history, so it is not in the repository.

## Read these numbers with care

- **The attacks were written by the author of the rules.** Detecting all seven
  shows that the mechanism works, not how it does against a real adversary.
- **The rules were tuned on part of this data.** They were written before any
  recording, and the first eight benign traces opened no chain. The first run on
  third-party activity (`apt_servers`, `pip_source_build`) opened a chain on
  both, and those causes were fixed.
- **The held-out traces failed on first use.** Both `holdout_` traces were
  recorded after that tuning, and both opened a chain. One cause was a signal
  added during the tuning and since removed; the other was mostly the detector
  treating setgid directories as setuid programs, also since fixed. They are therefore no longer held out. A new claim about false alarms
  needs new recordings.
- Minutes of activity say little about a server's normal week.
