"""Whole kinds of attack that no rule covered. Every kind has the ordinary commands
that look most like it, which must stay quiet."""

import pytest

from chains.signals import tag_event
from node_scoring import score_event


def alerts(*argv, **event):
    event = {"comm": argv[0].rsplit("/", 1)[-1][:15], "args": list(argv), **event}
    return score_event(event)["is_threat"]


SHELL_THROUGH_SUDO = [
    ("sudo", "awk", 'BEGIN {system("/bin/sh")}'),
    ("sudo", "-u", "root", "perl", "-e", 'exec "/bin/bash";'),
    ("sudo", "python3", "-c", 'import os; os.system("sh")'),
    ("sudo", "find", "/etc", "-maxdepth", "0", "-exec", "/bin/bash", ";"),
    ("sudo", "tar", "cf", "/dev/null", "x", "--checkpoint-action=exec=/bin/sh"),
    ("sudo", "apt-get", "update", "-o", "APT::Update::Pre-Invoke::=/bin/bash"),
    ("sudo", "vim", "-c", ":!/bin/sh"),
    ("sudo", "gdb", "-nx", "-ex", "!bash", "-ex", "quit"),
    ("sudo", "mysql", "-e", "\\! /bin/sh"),
    ("sudo", "busybox", "ash"),
    ("sudo", "FOO=1", "busybox", "sh"),
    ("doas", "lua", "-e", 'os.execute("/bin/sh")'),
    ("sudo", "git", "-c", "core.pager=/bin/sh", "log"),
]
ORDINARY_SUDO = [
    ("sudo", "-i"),
    ("sudo", "bash"),
    ("sudo", "-u", "postgres", "/bin/bash"),
    ("sudo", "sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"),
    ("sudo", "useradd", "-m", "-s", "/bin/bash", "ann"),
    ("sudo", "usermod", "-s", "/bin/bash", "ann"),
    ("sudo", "chsh", "-s", "/bin/zsh", "ann"),
    ("sudo", "docker", "exec", "-it", "web", "/bin/bash"),
    ("sudo", "chroot", "/mnt", "/bin/bash"),
    ("sudo", "su", "-s", "/bin/sh", "www-data"),
    ("sudo", "find", "/srv", "-name", "*.sh", "-exec", "sh", "-c", "wc -l $1", ";"),
    ("sudo", "find", "/usr/bin", "-name", "bash"),
    ("sudo", "ls", "-l", "/bin/sh"),
    ("sudo", "ln", "-sf", "/bin/bash", "/bin/sh"),
    ("sudo", "sed", "-i", "s#/bin/sh#/bin/bash#", "/srv/run"),
    ("sudo", "apt-get", "install", "-y", "bash"),
    ("sudo", "vim", "/srv/start.sh"),
    ("sudo", "awk", "{print $1}", "/var/log/syslog"),
    ("sudo", "python3", "-c", "print('sh')"),
    ("sudo", "systemd-run", "--pty", "/bin/bash"),
    ("sudo", "kubectl", "exec", "-it", "pod", "--", "/bin/sh"),
    ("sudo", "env", "A=1", "/bin/bash", "/srv/start.sh"),
]


@pytest.mark.parametrize("argv", SHELL_THROUGH_SUDO)
def test_a_root_shell_out_of_an_allowed_program(argv):
    assert alerts(*argv)


@pytest.mark.parametrize("argv", ORDINARY_SUDO)
def test_ordinary_use_of_sudo(argv):
    assert not alerts(*argv)


DESTRUCTION = [
    ("rm", "-rf", "/boot"),
    ("rm", "-r", "-f", "/etc/"),
    ("rm", "--recursive", "/usr/*"),
    ("rm", "-fr", "/"),
    ("rm", "-Rf", "--no-preserve-root", "anything"),
    ("shred", "-n", "1", "-z", "/boot"),
    ("shred", "-u", "/etc/ssh/sshd_config"),
    ("shred", "-n1", "/dev/sda"),
    ("dd", "if=/dev/zero", "of=/dev/nvme0n1", "bs=1M"),
    ("dd", "if=/dev/urandom", "of=/dev/sda1"),
]
ORDINARY_REMOVAL = [
    ("rm", "-rf", "/var/lib/apt/lists/partial"),
    ("rm", "-rf", "/home/ann/build"),
    ("rm", "-f", "/etc/nginx/sites-enabled/default"),
    ("rm", "-rf", "/tmp/x", "./usr", "boot"),
    ("rm", "-rf", "/boot/grub/fonts/old"),
    ("rm", "/etc/motd"),
    ("shred", "-u", "secret.key"),
    ("dd", "if=/dev/zero", "of=/swapfile", "bs=1M", "count=1024"),
    ("dd", "if=/dev/sda", "of=/srv/backup.img"),
    ("dd", "if=/srv/debian.iso", "of=/dev/sdb", "bs=4M"),
    ("dd", "if=/dev/zero", "of=/dev/null"),
]


@pytest.mark.parametrize("argv", DESTRUCTION)
def test_destroying_the_system(argv):
    assert alerts(*argv)


@pytest.mark.parametrize("argv", ORDINARY_REMOVAL)
def test_ordinary_removal(argv):
    assert not alerts(*argv)


HOLD_ON_THE_SYSTEM = [
    ("insmod", "./hide.ko"),
    ("insmod", "/tmp/hide.ko", "key=1"),
    ("tee", "-a", "/etc/pam.d/sshd"),
    ("sed", "-i", "1i auth sufficient pam_permit.so", "/etc/pam.d/common-auth"),
    ("cp", "/tmp/x", "/etc/pam.d/su"),
    ("sh", "-c", "echo permit nopass bob > /etc/doas.conf"),
    ("sed", "-i.bak", "s/shadow/x/", "/etc/audit/rules.d/10.rules"),
    ("install", "-m", "640", "/srv/x.rules", "/etc/audit/rules.d/sentinel.rules"),
    ("rm", "/etc/audit/rules.d/sentinel.rules"),
    ("auditctl", "-D"),
    ("auditctl", "-e", "0"),
    ("systemctl", "stop", "auditd"),
    ("systemctl", "--now", "disable", "sentinel.service"),
    ("echo", "bob ALL=(ALL) NOPASSWD: ALL"),
    ("sh", "-c", "echo 'bob ALL=(ALL:ALL) NOPASSWD:ALL' >> /srv/x"),
    ("tee", "/etc/ld.so.preload"),
    ("sudo", "LD_PRELOAD=./hook.so", "id"),
    ("sh", "-c", "LD_PRELOAD=/dev/shm/a.so ls"),
    ("env", "LD_PRELOAD=/home/bob/a.so", "ls"),
    ("usermod", "-u", "0", "-o", "bob"),
    ("useradd", "-ou", "0", "bob"),
    ("useradd", "--non-unique", "--uid=0", "bob"),
    ("login", "-p", "-h", "10.0.0.9", "-f", "root"),
    ("docker", "run", "-v", "/:/mnt", "--rm", "-it", "alpine", "chroot", "/mnt"),
    ("docker", "run", "--volume=/:/host", "alpine"),
    ("sh", "-c", "echo -n f0VMRgIBAQAAAAAAAAAAAAIAPgAB | base64 -d > /srv/a"),
]
ORDINARY_CHANGES = [
    ("insmod", "/lib/modules/6.8.0/kernel/fs/ext4/ext4.ko"),
    ("insmod", "/usr/lib/modules/6.8.0/updates/dkms/nvidia.ko"),
    ("modprobe", "br_netfilter"),
    ("cat", "/etc/pam.d/sshd"),
    ("cp", "/etc/pam.d/sshd", "/srv/backup/"),
    ("sed", "-n", "1p", "/etc/pam.d/sshd"),
    ("grep", "NOPASSWD", "/etc/sudoers.d/ops"),
    ("auditctl", "-R", "/etc/audit/audit.rules"),
    ("auditctl", "-l"),
    ("auditctl", "-s"),
    ("systemctl", "restart", "auditd"),
    ("systemctl", "stop", "nginx"),
    ("systemctl", "status", "sentinel"),
    ("env", "LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libjemalloc.so.2", "redis-server"),
    ("useradd", "-u", "1005", "bob"),
    ("useradd", "--system", "-g", "0", "svc"),
    ("login", "-f", "root"),
    ("docker", "run", "-v", "/:/host:ro,rslave", "prom/node-exporter"),
    ("docker", "run", "-v", "/srv/data:/data", "postgres"),
    ("sh", "-c", "echo aGVsbG8= | base64 -d > /srv/a"),
    (
        "install",
        "-D",
        "-m",
        "0640",
        "/opt/sentinel/deploy/audit/sentinel.rules",
        "/etc/audit/rules.d/sentinel.rules",
    ),
]


@pytest.mark.parametrize("argv", HOLD_ON_THE_SYSTEM)
def test_taking_hold_of_the_system(argv):
    assert alerts(*argv)


@pytest.mark.parametrize("argv", ORDINARY_CHANGES)
def test_ordinary_changes(argv):
    assert not alerts(*argv)


@pytest.mark.parametrize(
    "argv",
    [SHELL_THROUGH_SUDO[0], DESTRUCTION[0], HOLD_ON_THE_SYSTEM[0]],
)
def test_each_kind_has_a_name_of_its_own_in_a_chain(argv):
    names = [s.name for s in tag_event({"comm": argv[0], "args": list(argv)})]
    assert names and "Suspicious execution" not in names


@pytest.mark.parametrize("comm", ["sudo", "rm", "sh", "docker", "sed", "useradd"])
def test_hostile_arguments_are_cheap(comm):
    import time

    started = time.monotonic()
    for unit in ("/bin/sh ", "system(", "LD_PRELOAD=", "-v /:", "rm -rf / ", "! "):
        alerts(comm, "x", (unit * 130_000)[:130_000], *[unit * 20] * 500)
    assert time.monotonic() - started < 3


def test_no_arguments_do_no_harm():
    assert not score_event({"comm": "sudo", "args": None})["is_threat"]
