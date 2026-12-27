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
