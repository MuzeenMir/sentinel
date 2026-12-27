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
