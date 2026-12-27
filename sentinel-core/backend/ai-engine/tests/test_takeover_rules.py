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
    ("cp", "/etc/audit/audit.rules", "/etc/audit/audit.rules.prev"),
    ("cp", "-t", "/srv/backup", "/etc/pam.d/sshd", "/etc/audit/auditd.conf"),
    ("cp", "/srv/app.conf", "/etc"),
    ("mv", "/etc/nginx/a", "/etc/nginx/b"),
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


OWN = "/opt/sentinel/deploy/audit/sentinel.rules"
RULES = "/etc/audit/rules.d/sentinel.rules"


@pytest.mark.parametrize(
    "argv",
    [
        # What is left out must be all of the command, not the end of it.
        ("install", "-D", "-m", "0640", "-t", "/etc/pam.d", OWN, RULES),
        ("install", "-m", "0640", "/tmp/evil", OWN, RULES),
        ("cp", "/tmp/mine", "/etc/audit/audit.rules"),
        ("cp", "/tmp/aurules.x/../mine", "/etc/audit/audit.rules"),
        # Other ways to write the same path.
        ("tee", "-a", "//etc/pam.d/sshd"),
        ("tee", "/usr/../etc/pam.d/sshd"),
        ("sh", "-c", "echo x >> //etc/pam.d/sshd"),
        ("sh", "-c", "echo x >/usr/../etc/pam.d/sshd"),
        ("docker", "run", "-v", "//:/mnt", "alpine"),
        ("docker", "run", "-v", "/etc/..:/mnt", "alpine"),
        ("docker", "run", "-itv", "/:/mnt", "alpine"),
        ("docker", "run", "-itv/:/mnt", "alpine"),
        ("docker", "run", "-v=/:/mnt", "alpine"),
        ("docker", "run", "--mount", "type=bind,source=//,target=/mnt", "alpine"),
        ("docker", "run", "--mount=type=bind,src=/,dst=/mnt", "alpine"),
        ("sh", "-c", "LD_PRELOAD=$HOME/a.so ls"),
        ("sh", "-c", "SNAP=/tmp; LD_PRELOAD=$SNAP/a.so ls"),
        ("cp", "/tmp/aurules.abcd1234", "/etc/audit/audit.rules"),
        ("cp", "-vt", "/etc/pam.d", "/tmp/sshd"),
        ("cp", "-rt/etc/pam.d", "/tmp/sshd"),
        ("cp", "--target-dir", "/etc/pam.d", "/tmp/sshd"),
        ("install", "--target-directory=/etc/pam.d", "/tmp/sshd"),
        ("cp", "/tmp/doas.conf", "/etc"),
        ("cp", "-r", "/tmp/pam.d", "/etc/"),
        ("mv", "/tmp/ld.so.preload", "-t", "/etc"),
        ("mv", "/etc/audit/rules.d/sentinel.rules", "/srv/"),
        ("docker", "run", "--mount", "type=bind,Source=/,target=/m", "a"),
        ("docker", "run", "--mount", "type=bind,src=/srv,src=/,target=/m", "a"),
        ("docker", "run", "--mount", "type=bind,src=/,dst=/m,readonly=false", "a"),
        ("docker", "run", "--mount", "type=bind,src=/,dst=/m,ro,ro=false", "a"),
        ("docker", "run", "--mount", 'type=bind,"src=/",dst=/m', "a"),
        ("env", "LD_PRELOAD=/usr/lib/../../tmp/a.so", "ls"),
    ],
)
def test_the_same_in_other_words(argv):
    assert alerts(*argv)


@pytest.mark.parametrize(
    "argv, cwd",
    [
        (("rm", "-rf", "boot"), "/"),
        (("rm", "-rf", "../etc"), "/srv"),
        (("tee", "-a", "sshd"), "/etc/pam.d"),
        (("cp", "/tmp/x", "."), "/etc/pam.d"),
        (("insmod", "../../tmp/a.ko"), "/lib/modules"),
    ],
)
def test_names_are_taken_from_where_the_command_ran(argv, cwd):
    assert alerts(*argv, cwd=cwd)


def test_ordinary_names_where_the_command_ran():
    assert not alerts("rm", "-rf", "boot", cwd="/srv/image")
    assert not alerts("insmod", "ext4.ko", cwd="/lib/modules/6.8.0/kernel/fs/ext4")


def test_a_read_only_disk_in_a_container():
    mount = "type=bind,source=/,target=/host,readonly"
    assert not alerts("docker", "run", "--mount", mount, "agent")


def test_every_rule_copes_with_no_arguments():
    names = (
        "sudo doas rm shred dd insmod tee sed cp mv install ln truncate sh auditctl "
    )
    names += "systemctl echo env useradd login docker"
    for name in names.split():
        for argv in ([], [name], [name, ""], [name, "-t"], [name, "-v"], [name, "-u"]):
            assert not score_event({"comm": name, "args": argv})["is_threat"]


def test_a_broken_rule_does_not_silence_the_others(monkeypatch):
    import takeover_rules

    def broken(_name, _argv, _cwd):
        raise ValueError("not expected")

    rules = ((0.8, broken), *takeover_rules._RULES)
    monkeypatch.setattr(takeover_rules, "_RULES", rules)
    assert alerts("rm", "-rf", "/boot")
