"""The WSL2 exec sensor must report what auditd would."""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from auditd_source import parse_event
from exec_tap import Assembler, Launch, Log, probe_source, render


class Host:
    def __init__(self, exe="/usr/bin/curl", own=b""):
        self.exe, self.own = exe, own

    def link(self, pid, name):
        return {"exe": self.exe, "cwd": "/srv"}[name]

    def cmdline(self, pid):
        return self.own


def _raw(*argv):
    return b"".join(a.encode() + b"\0" for a in argv)


def _pieces(pid, raw, most=200, shown=2000):
    for at in range(0, min(len(raw), shown), most):
        text = "".join(f"\\x{byte:02x}" for byte in raw[at : at + most])
        yield f"A {pid} {at} {text}"


def _messages(raw, comm="curl", path="/usr/bin/curl", pid=7, local=7, size=None):
    return [
        *_pieces(pid, raw),
        f"P {pid} {path}",
        f"X {pid} {len(raw) if size is None else size} {local} 5 3 33 {comm}",
    ]


def _feed(tap, messages):
    out = [tap.feed(json.dumps({"type": "printf", "data": m})) for m in messages]
    return [launch for launch in out if launch]


def _launch(*argv, host=None, **fields):
    (launch,) = _feed(Assembler(host or Host()), _messages(_raw(*argv), **fields))
    return launch


def test_a_launch_is_put_together():
    launch = _launch("curl", "-o", "/tmp/a b", "https://x")
    assert launch.argv == ["curl", "-o", "/tmp/a b", "https://x"]
    assert (launch.pid, launch.ppid, launch.ses, launch.uid) == (7, 5, 3, 33)
    assert (launch.exe, launch.cwd, launch.partial) == ("/usr/bin/curl", "/srv", False)


def test_an_empty_argument_hides_nothing_after_it():
    argv = ["nc", "", "-e", "/bin/sh", ""]
    launch = _launch(*argv)
    assert (launch.argv, launch.partial) == (argv, False)


def test_text_that_looks_like_the_encoding_or_a_message_is_only_text():
    argv = ["echo", "\\x00", 'X 7 1 1 1 1 1 "x"', "a\nA 7 0 \\x41", "\u00fc"]
    assert _launch(*argv).argv == argv


def test_a_script_is_reported_with_its_interpreter_and_whole_path():
    path = "/tmp/" + "d" * 240 + "/x.sh"
    host = Host("/usr/bin/dash")
    launch = _launch("/bin/sh", path, "one", host=host, comm="x.sh", path=path[:199])
    assert launch.argv == ["/bin/sh", path, "one"]
    assert (launch.exe, launch.partial) == ("/usr/bin/dash", False)


def test_what_does_not_fit_comes_from_the_process_and_is_flagged():
    raw = _raw("sh", "-c", "x" * 2500, "the end")
    (launch,) = _feed(Assembler(Host(own=raw)), _messages(raw))
    assert launch.argv[-1] == "the end" and launch.partial


def test_a_process_cannot_rewrite_what_the_kernel_saw():
    raw = _raw("sh", "-c", "x" * 2500)
    (launch,) = _feed(Assembler(Host(own=_raw("sleep", "1"))), _messages(raw))
    assert launch.argv[:2] == ["sh", "-c"] and launch.partial


def test_a_lost_piece_is_noticed():
    messages = _messages(_raw("nc", "a" * 300, "-e"))
    (launch,) = _feed(Assembler(Host()), messages[1:])
    assert launch.partial


def test_launches_whose_messages_mix_are_told_apart():
    one = _messages(_raw("ls", "-l"), "ls", pid=1, local=1)
    two = _messages(_raw("nc", "-e", "x"), "nc", pid=2, local=2)
    mixed = [m for pair in zip(one, two) for m in pair]
    assert [x.argv for x in _feed(Assembler(Host()), mixed)] == [
        ["ls", "-l"],
        ["nc", "-e", "x"],
    ]


def test_what_is_left_of_a_launch_is_not_added_to_the_next():
    tap = Assembler(Host())
    assert _feed(tap, _messages(_raw("ls", "-l"))[:-1]) == []
    (launch,) = _feed(tap, _messages(_raw("nc", "-e")))
    assert (launch.argv, launch.partial) == (["nc", "-e"], False)


def test_a_launch_without_a_path_is_still_reported():
    """From a file descriptor, which is how code is run without touching disk."""
    launch = _launch("x", host=Host(exe=""), comm="3", path="/dev/fd/3")
    assert launch.exe == "[3]"
    (launch,) = _feed(Assembler(Host(exe="")), _messages(b"", "odd", "/dev/fd/3"))
    assert launch.argv == ["odd"]


def test_processes_outside_our_namespace_are_skipped():
    assert _feed(Assembler(Host()), _messages(_raw("ls"), local=0)) == []


def test_lost_messages_are_counted():
    tap = Assembler(Host())
    tap.feed(json.dumps({"type": "lost_events", "data": {"events": 12}}))
    assert tap.lost == 12


def test_the_probe_asks_the_scheduler_only():
    probe = probe_source(0)
    assert "syscalls" not in probe and probe.count("sched_process_exec") == 12


def test_records_survive_the_real_parser():
    argv = ["sh", "-c", 'echo "hi there" > /tmp/ü\nid', ""]
    launch = Launch(9, 5, 4294967295, 1000, "sh", "/usr/bin/dash", "/srv/my app", argv)
    event = parse_event(render(launch, 1, 1_760_000_000.123).splitlines())
    assert event["args"] == argv
    assert (event["ppid"], event["ses"], event["cwd"]) == (5, None, "/srv/my app")
    assert event["comm"] == "sh" and event["success"]
    assert event["args_partial"] is False


def test_partial_arguments_are_flagged_beside_them_not_among_them():
    """A marker inside argv would hide the destination from rules that read it."""
    argv = ["scp", "-v", "x", "user@host:/y"]
    launch = Launch(9, 5, 1, 0, "scp", "/usr/bin/scp", "/", argv, partial=True)
    event = parse_event(render(launch, 1, 1_760_000_000.0).splitlines())
    assert event["args"] == argv and event["args_partial"] is True


def test_log_rotates_and_is_private(tmp_path):
    path = tmp_path / "audit" / "audit.log"
    log = Log(str(path), max_bytes=100)
    for _ in range(5):
        log.write("x" * 60 + "\n")
    assert path.stat().st_size <= 200
    assert (tmp_path / "audit" / "audit.log.1").exists()
    assert path.stat().st_mode & 0o777 == 0o600


def test_a_program_that_replaces_itself_at_once_is_known_by_what_it_was():
    """By the time ``exe`` is looked up, it can be the next program's."""
    launch = _launch("x", host=Host("/usr/bin/sleep"), comm="x", path="/tmp/x")
    event = parse_event(render(launch, 1, 1_760_000_000.0).splitlines())
    assert (event["exe"], event["launched"]) == ("/usr/bin/sleep", "/tmp/x")
