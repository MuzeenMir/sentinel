"""The WSL2 exec sensor must report what auditd would."""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from auditd_source import parse_event
from exec_tap import Launch, Log, Pairing, probe_source, render


class Host:
    def __init__(self, exe="/usr/bin/curl", argv=()):
        self.exe, self.args = exe, list(argv)

    def link(self, pid, name):
        return {"exe": self.exe, "cwd": "/srv"}[name]

    def argv(self, pid):
        return self.args, False


def _feed(tap, *records):
    out = [tap.feed(json.dumps({"type": k, "data": d})) for k, d in records]
    return out[-1]


def _enter(tid, path, *argv):
    return ("printf", f"E {tid} {path}"), ("join", "\x1f".join(argv))


def _return(tid, ret, comm, pid=7, uid=33):
    return ("printf", f"X {tid} {ret} {pid} 5 3 {uid} {comm}")


def test_only_successful_launches_are_reported():
    """A PATH search enters execve once per directory and fails all but once."""
    tap = Pairing(Host())
    for directory in ("/usr/local/bin", "/tmp/node_modules/.bin"):
        assert (
            _feed(tap, *_enter(9, f"{directory}/curl", "curl"), _return(9, -2, "sh"))
            is None
        )
    launch = _feed(
        tap, *_enter(9, "/usr/bin/curl", "curl", "-T", "a b"), _return(9, 0, "curl")
    )
    assert launch.argv == ["curl", "-T", "a b"]
    assert (launch.pid, launch.ppid, launch.ses, launch.uid) == (7, 5, 3, 33)


def test_scripts_are_reported_as_auditd_reports_them():
    tap = Pairing(Host(exe="/usr/bin/dash"))
    launch = _feed(tap, *_enter(9, "/tmp/x", "/tmp/x", "arg"), _return(9, 0, "x"))
    assert launch.exe == "/usr/bin/dash"
    assert launch.argv == ["/usr/bin/dash", "/tmp/x", "arg"]


def test_arguments_cannot_forge_a_record():
    tap = Pairing(Host())
    forged = "x\nX 9 0 1 1 1 0 init"
    launch = _feed(
        tap, *_enter(9, "/usr/bin/curl", "curl", forged), _return(9, 0, "curl")
    )
    assert launch.pid == 7 and launch.argv == ["curl", forged]


def test_a_launch_without_a_path_is_still_reported():
    """Running from a file descriptor is how code avoids touching disk."""
    tap = Pairing(Host(exe="/memfd:x (deleted)", argv=["kworker", "-c"]))
    launch = _feed(tap, _enter(9, "")[0], _return(9, 0, "3"))
    assert launch.exe == "/memfd:x (deleted)" and launch.argv == ["kworker", "-c"]
    assert _feed(tap, _return(44, 0, "late")).comm == "late"  # entry lost


def test_a_stray_argument_list_is_not_attached():
    tap = Pairing(Host(argv=["curl", "real"]))
    header, _ = _enter(9, "/usr/bin/curl")
    launch = _feed(
        tap, header, _return(8, -2, "sh"), ("join", "other"), _return(9, 0, "curl")
    )
    assert launch.argv == ["curl", "real"]


def test_padding_cannot_hide_the_end_of_a_command():
    padded = ["curl", *["-v"] * 15]
    whole = [*padded, "-T", "/etc/shadow"]
    alive = Pairing(Host(argv=whole))
    launch = _feed(alive, *_enter(9, "/usr/bin/curl", *padded), _return(9, 0, "curl"))
    assert launch.argv == whole and launch.partial
    gone = Pairing(Host())
    launch = _feed(gone, *_enter(9, "/usr/bin/curl", *padded), _return(9, 0, "curl"))
    assert launch.argv == padded and launch.partial


def test_a_process_cannot_rewrite_what_the_kernel_saw():
    seen = ["curl", *["-v"] * 14, "-T"]
    tap = Pairing(Host(argv=["curl", *["harmless"] * 20]))
    launch = _feed(tap, *_enter(9, "/usr/bin/curl", *seen), _return(9, 0, "curl"))
    assert launch.argv == seen and launch.partial


def test_a_bounded_read_cannot_end_looking_complete(monkeypatch, tmp_path):
    """Argument sizes are the attacker's, so one can end exactly at the bound."""
    import exec_tap

    monkeypatch.setattr(exec_tap, "_MAX_CMDLINE", 8)
    real = open
    path = tmp_path / "cmdline"
    monkeypatch.setattr("builtins.open", lambda *a, **k: real(path, "rb"))
    path.write_bytes(b"sh\0aaaa\0rest\0")
    assert exec_tap.Proc().argv(1) == (["sh", "aaaa"], True)
    path.write_bytes(b"sh\0aaaa\0")
    assert exec_tap.Proc().argv(1) == (["sh", "aaaa"], False)


def test_length_is_measured_in_bytes():
    padding = "é" * 600  # 1200 bytes
    launch = _feed(
        Pairing(Host()), *_enter(9, "/bin/sh", "sh", padding), _return(9, 0, "sh")
    )
    assert launch.partial


def test_processes_outside_our_namespace_are_skipped():
    assert (
        _feed(Pairing(Host()), *_enter(9, "/x", "x"), _return(9, 0, "x", pid=0)) is None
    )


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


def test_a_launch_by_a_32_bit_program_is_reported():
    """Its system calls raise no event, so there is neither entry nor argument."""
    tap = Pairing(Host("/usr/bin/chmod", ["chmod", "u+s", "/x"]))
    launch = _feed(tap, ("printf", "P 7 /usr/bin/chmod"), _return(7, 0, "chmod"))
    assert launch.argv == ["chmod", "u+s", "/x"]
    assert (launch.exe, launch.partial) == ("/usr/bin/chmod", True)


def test_the_path_the_kernel_used_replaces_what_was_read_on_entry():
    for on_entry in ("", "/usr/bin/harmless"):
        launch = _feed(
            Pairing(Host("/usr/bin/dash")),
            *_enter(7, on_entry, "x.sh"),
            ("printf", "P 7 /tmp/x.sh"),
            _return(7, 0, "x.sh"),
        )
        assert launch.argv == ["/usr/bin/dash", "/tmp/x.sh"]


def test_a_script_deep_down_is_still_known_by_its_path():
    path = "/tmp/" + "d" * 240 + "/x.sh"
    for argv, own_copy in (([path], []), (["x.sh"], ["/bin/sh", path])):
        launch = _feed(
            Pairing(Host("/usr/bin/dash", own_copy)),
            *_enter(7, path[:199], *argv),
            ("printf", f"P 7 {path[:199]}"),
            _return(7, 0, "x.sh"),
        )
        assert launch.argv == ["/usr/bin/dash", path]


def test_each_launch_has_one_success_and_failures_come_from_the_call():
    success, failure = (
        probe_source(0).split("sched_process_exec {")[1].split("sys_exit_execveat")
    )
    assert success.count('"X ') == 1 and "/args->ret != 0/" in failure
