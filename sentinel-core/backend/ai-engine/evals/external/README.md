# Attacks recorded by others

`splunk.py` runs the detector over the Linux recordings in
[splunk/attack_data](https://github.com/splunk/attack_data) (Apache-2.0, not
copied here). One folder is one attack. It counts as reported if anything in it
raised an alert or opened a chain.

## First run: 2.5.4, 2026-12-27, before any rule was changed for it

**23 of 142 attacks reported, 22 rightly (15%).** In `malware/acidrain` only an
ordinary package installation was reported.

Missed, among others: becoming root through an allowed `sudo` command (25
folders, such as `sudo awk 'BEGIN {system("/bin/sh")}'`), a wiper
(`awfulshred`), `rm -rf /boot`, `shred /boot`, loading a kernel module, a PAM
backdoor, edited audit rules, `LD_PRELOAD`, and tunnels (`ngrok`).

## Read this with care

- Many folders hold one command that administrators run too, such as `chown` or
  `systemctl restart`. Reporting all 142 would be wrong.
- Three hits are owed to the laboratory's folder being under `/tmp`.
- 35 of the 142 hold command lines only. No chain can form there.
- Some attacks are in two folders. Without repeats it is 21 of 119 (18%).
- Arguments were joined with spaces, so quoting is lost.
- One recording over 80 MB (`malware/cyclopsblink`) was left out.
- These misses have now been read. After rules are changed for them, a new number
  from this set says nothing about unseen attacks.

## After `takeover_rules.py`, 2026-12-27

Rules were added for whole kinds of attack that the first run had missed. They were
committed before Atomic Red Team was opened for the first time.

| | Before | After |
|---|---|---|
| splunk/attack_data, **already read** when the rules were written | 23 of 142 | 55 of 142 |
| Atomic Red Team, Linux, **not read before** (`atomic.py`) | 33 of 400 | **44 of 400** |

The second line is the honest one. All 11 new hits are of a kind the rules were
written for: kernel modules, `ld.so.preload`, PAM, audit rules, a wiped disk. They
do not reach much further than that.

Most of the 400 are single steps that administrators take too, such as listing
users or stopping a service, and some are for FreeBSD or AWS. A node is meant to
see those as parts of a chain, which single tests cannot show.

**False alarms** of the new rules: none among 111,968 programs started on the AWS
pilot in 7 hours, and three among 102,425 on a developer's machine, all three from
writing these very rules. The recordings of ordinary work raise no new alert.

## Real bots on a decoy, 2026-12-29

`cowrie.py` replays what bots typed into a [Cowrie](https://github.com/cowrie/cowrie)
decoy that stood open on the internet. The records are not in this repository. After
42 hours: 120 addresses, 57 logins that typed something, 26 different attacks.

| | Before | After, **already read** |
|---|---|---|
| Different attacks | 8 of 26 | 14 of 26 |
| Logins | 30 of 57 | 38 of 57 |

The first column is the honest one, and it flatters: all 8 are variants of one dropper
from one address. The rules in the second column were written from these records, so
only bots recorded after 2026-12-29 02:20 UTC can say what they are worth.

Added: a firewall taken down, programs in hidden places or named like a system
service, `busybox rm` read as `rm`, and a program that is received over SSH, run and
deleted. The 12 that are left looked around or tested the shell and went away.

**False alarms** of these rules: none among 100,953 programs started on the AWS pilot
and none among 101,927 on a developer's machine.

The decoy refuses all downloads, so many bots stop early, and shell scripts are read
only roughly.

### First fair test, 2027-01-01

Only logins that came after the rules of 2.8.0 were written: 2026-12-29 02:20 to
2027-01-01 06:38 UTC, 188 logins from 60 addresses.

| | 2.6.0 | 2.8.0 | With the rule below, **already read** |
|---|---|---|---|
| Attacking addresses | 18 of 60 | **27 of 60** | 28 of 60 |
| Logins | 48 of 188 | 57 of 188 | 58 of 188 |
| Different attacks | 4 of 41 | 9 of 41 | 10 of 41 |

The middle column is the honest one. Most of what is missed tests the shell and goes
away. Attacks that differ in a random word only are counted as different, so the
addresses say the most.

Added since: a file fetched from a bare public address, run and deleted. Installers
that come from a named site do not count, nor do internal addresses.

Automatic updates on the AWS pilot had raised two false alarms, by `mkinitramfs` and the
`rsyslog` package. Both exact commands, run by root, are left out now. No new alert
among 203,802 programs on both pilots.
