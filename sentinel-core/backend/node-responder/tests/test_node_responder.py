"""The node responder, against real processes and a real socket."""

import ipaddress
import os
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest

_HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(_HERE, ".."))
sys.path.insert(0, os.path.join(_HERE, "..", ".."))

import firewall
import processes
import reach
import responder
from _lib import responder_wire as wire

KEY = "k" * 40


def _wait(condition, timeout=5.0):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.01)


@pytest.fixture
def spawn():
    started = []

    def run(script):
        proc = subprocess.Popen(["bash", "-c", script], start_new_session=True)
        started.append(proc)
        return proc

    yield run
    for proc in started:
        for number in (signal.SIGCONT, signal.SIGKILL):
            try:
                os.killpg(proc.pid, number)
            except ProcessLookupError:
                break  # already gone, which is what we want
        proc.wait()


@pytest.fixture
def control(tmp_path):
    return processes.ProcessControl(journal=str(tmp_path / "frozen.json"))


def _states(control, frozen):
    return {control.table.get(pid).state for pid, _ in frozen["processes"]}


# --- processes ------------------------------------------------------------------


def test_a_tree_is_frozen_and_resumes_where_it_was(spawn, control, tmp_path):
    ticks = tmp_path / "ticks"
    proc = spawn(f"while :; do echo x >> {ticks}; sleep 0.02; done & sleep 60 & wait")
    _wait(
        lambda: ticks.exists()
        and len(processes.tree(control.table.all(), proc.pid)) >= 3
    )

    frozen = control.freeze(proc.pid, time.time(), "a1")
    for pid, _ in frozen["processes"]:
        assert processes.wait_stopped(control.table, pid)
    size = ticks.stat().st_size
    time.sleep(0.2)
    assert ticks.stat().st_size == size, "a frozen process kept working"

    control.thaw(freeze_id=frozen["freeze_id"])
    _wait(lambda: ticks.stat().st_size > size)


def test_a_tree_that_keeps_forking_is_fully_stopped(spawn, control, tmp_path):
    count = tmp_path / "count"
    proc = spawn(f"f() {{ echo x >> {count}; sleep 0.001; f & }}; f & f & f & sleep 60")
    _wait(lambda: count.exists() and count.stat().st_size > 20)
    control.freeze(proc.pid, time.time(), "a1")
    time.sleep(0.1)
    before = count.stat().st_size
    time.sleep(0.2)
    # Orphans that reparented away before the freeze are outside the tree and
    # may continue; what is in the tree must not.
    inside = processes.tree(control.table.all(), proc.pid)
    assert {p.state for p in inside} <= {"T", "Z"}
    assert before >= 20


# The first thread ends and leaves another one working, which any program can do.
_LEADERLESS = """
import ctypes, sys, threading, time
def work():
    while True:
        with open(sys.argv[1], "a") as f:
            f.write("x")
        time.sleep(0.02)
threading.Thread(target=work).start()
ctypes.CDLL(None).pthread_exit(None)
"""


def test_a_process_whose_first_thread_ended_can_be_frozen(spawn, control, tmp_path):
    ticks = tmp_path / "ticks"
    proc = spawn(f"exec {sys.executable} -c '{_LEADERLESS}' {ticks}")
    _wait(lambda: control.table.look(proc.pid).state == "Z" and ticks.exists())
    assert control.table.executable(proc.pid) == os.path.realpath(sys.executable)

    frozen = control.freeze(proc.pid, time.time(), "a1")
    assert processes.wait_stopped(control.table, proc.pid)
    size = ticks.stat().st_size
    time.sleep(0.2)
    assert ticks.stat().st_size == size, "a frozen process kept working"

    control.thaw(freeze_id=frozen["freeze_id"])
    _wait(lambda: ticks.stat().st_size > size)


# As above, but each thread lives a moment and hands over to a new one, so any
# list of them is out of date by the time it is read.
_RELAY = """
import ctypes, sys, threading
def work():
    with open(sys.argv[1], "a") as f:
        f.write("x")
    threading.Thread(target=work).start()
for _ in range(4):
    threading.Thread(target=work).start()
ctypes.CDLL(None).pthread_exit(None)
"""


def test_a_process_whose_threads_keep_changing_can_be_frozen(spawn, control, tmp_path):
    ticks = tmp_path / "ticks"
    proc = spawn(f"exec {sys.executable} -c '{_RELAY}' {ticks}")
    _wait(lambda: ticks.exists() and ticks.stat().st_size > 50)
    for attempt in range(20):
        frozen = control.freeze(proc.pid, time.time(), f"a{attempt}")
        size = ticks.stat().st_size
        time.sleep(0.03)
        assert ticks.stat().st_size == size, "a frozen process kept working"
        control.thaw(freeze_id=frozen["freeze_id"])
        _wait(lambda: ticks.stat().st_size > size)


@pytest.mark.parametrize(
    "states, state",
    [("TT", "T"), ("TS", "S"), ("ST", "S"), ("Tt", "t"), ("ZT", "T"), ("ZZ", "Z"),
     ("ZR", "R"), ("tD", "D")],
)  # fmt: skip
def test_the_state_of_a_process_is_that_of_all_its_threads(tmp_path, states, state):
    """Only when every thread is stopped has someone paused the process."""
    for n, letter in enumerate(states):
        task = tmp_path / "7" / "task" / str(n)
        task.mkdir(parents=True)
        (task / "stat").write_text(f"{n} (a) b) {letter} 1 " + "0 " * 17 + "99 0")
    (tmp_path / "7" / "stat").write_text("7 (a) b) Z 1 " + "0 " * 17 + "99 0")
    assert processes.ProcessTable(str(tmp_path)).get(7).state == state


def test_what_is_not_seen_to_stop_is_reported_and_not_let_go(
    spawn, control, monkeypatch
):
    proc = spawn("sleep 60")
    monkeypatch.setattr(processes, "_STOP_TIMEOUT", 0.2)
    monkeypatch.setattr(control.table, "state", lambda pid: "D")
    frozen = control.freeze(proc.pid, time.time(), "a1")
    assert proc.pid in frozen["not_stopped"]
    _wait(lambda: control.table.look(proc.pid).state == "T")
    control.thaw(freeze_id="a1")
    _wait(lambda: control.table.look(proc.pid).state == "S")


def test_a_member_that_will_not_stop_does_not_release_the_others(
    family, control, monkeypatch
):
    parent, child = family
    monkeypatch.setattr(processes, "_STOP_TIMEOUT", 0.3)
    real_signal, real_state = control._signal, control.table.state
    monkeypatch.setattr(
        control,
        "_signal",
        lambda proc, number: proc.pid == child or real_signal(proc, number),
    )
    frozen = control.freeze(parent, time.time(), "a1")
    assert (frozen["not_stopped"], frozen["incomplete"]) == ([child], "timeout")
    assert {pid for pid, _ in frozen["processes"]} == {parent, child}
    assert (_state(control, parent), _state(control, child)) == ("T", "S")

    monkeypatch.setattr(control, "_signal", real_signal)
    assert control.table.state == real_state
    control.thaw(freeze_id="a1")
    assert _state(control, parent) == "S"


def test_a_paused_member_resumed_midway_is_frozen_like_the_rest(
    family, control, monkeypatch
):
    parent, child = family
    os.kill(child, signal.SIGSTOP)
    assert processes.wait_stopped(control.table, child)
    real, scans = control.table.state, []

    def state(pid):
        answer = real(pid)
        scans.append(pid)
        if scans.count(child) == 1 and pid == child:
            os.kill(child, signal.SIGCONT)  # just after it was seen paused
            _wait(lambda: control.table.look(child).state == "S")
        return answer

    monkeypatch.setattr(control.table, "state", state)
    frozen = control.freeze(parent, time.time(), "a1")
    assert not frozen["not_stopped"]
    assert {pid for pid, _ in frozen["processes"]} == {parent, child}
    assert (_state(control, parent), _state(control, child)) == ("T", "T")
    control.thaw(freeze_id="a1")
    assert _state(control, child) == "S"


_CROWD = """
import sys, threading, time
threading.stack_size(65536)
for _ in range(2000):
    threading.Thread(target=time.sleep, args=(60,), daemon=True).start()
open(sys.argv[1], "w").close()
time.sleep(60)
"""


def test_a_process_with_very_many_threads_is_frozen_in_few_scans(
    spawn, control, tmp_path, monkeypatch
):
    ready = tmp_path / "ready"
    proc = spawn(f"exec {sys.executable} -c '{_CROWD}' {ready}")
    _wait(ready.exists, 20)
    real, reads = control.table._stat, []
    monkeypatch.setattr(
        control.table, "_stat", lambda d: reads.append("task" in d) or real(d)
    )
    frozen = control.freeze(proc.pid, time.time(), "a1")
    assert not frozen["not_stopped"]
    assert sum(reads) < 3 * 2001


def test_the_deadline_covers_a_scan_that_takes_too_long(family, control, monkeypatch):
    """What could not be confirmed in time is said to be unconfirmed."""
    parent, child = family
    monkeypatch.setattr(processes, "_STOP_TIMEOUT", 0.3)
    real = control.table._threads

    def threads(pid):
        while pid == child and time.monotonic() < control.table.deadline:
            time.sleep(0.01)
        return real(pid)

    monkeypatch.setattr(control.table, "_threads", threads)
    began = time.monotonic()
    frozen = control.freeze(parent, time.time(), "a1")
    assert time.monotonic() - began < 1
    assert frozen["not_stopped"] == [child]


def _kill_after_stopping(control, monkeypatch, target, last):
    """End ``target`` once ``last`` has been sent its signal."""
    real = control._signal

    def signal_and_kill(proc, number):
        done = real(proc, number)
        if proc.pid == last and number == signal.SIGSTOP:
            os.kill(target, signal.SIGKILL)
            _wait(lambda: control.table.look(target).state == "Z")
        return done

    monkeypatch.setattr(control, "_signal", signal_and_kill)


def test_what_a_target_started_stays_frozen_when_it_ends(family, control, monkeypatch):
    """Even though it no longer belongs to the tree by then."""
    parent, child = family
    _kill_after_stopping(control, monkeypatch, parent, child)
    frozen = control.freeze(parent, time.time(), "a1")
    assert (frozen["not_stopped"], frozen["incomplete"]) == ([], "exited")
    assert _state(control, child) == "T"
    control.thaw(freeze_id="a1")
    assert _state(control, child) == "S"
    os.kill(child, signal.SIGKILL)


def test_a_member_that_ended_unseen_may_have_left_something_running(
    family, control, monkeypatch
):
    """What it had started by then is no longer in the tree."""
    parent, child = family
    real = control._signal

    def end_instead_of_stopping(proc, number):
        if proc.pid == child and number == signal.SIGSTOP:
            os.kill(child, signal.SIGKILL)
            _wait(lambda: control.table.look(child).state == "Z")
        return real(proc, number)

    monkeypatch.setattr(control, "_signal", end_instead_of_stopping)
    frozen = control.freeze(parent, time.time(), "a1")
    assert (frozen["not_stopped"], frozen["incomplete"]) == ([], "exited")
    assert _state(control, parent) == "T"


def test_what_had_ended_before_the_freeze_does_not_make_it_partial(spawn, control):
    proc = spawn("true & exec sleep 60")  # which never collects its child
    _wait(
        lambda: [p.state for p in processes.tree(control.table.all(), proc.pid)][1:]
        == ["Z"]
    )
    frozen = control.freeze(proc.pid, time.time(), "a1")
    assert (frozen["not_stopped"], frozen["incomplete"]) == ([], "")


def test_a_last_look_that_finds_nothing_new_counts_even_if_late(
    spawn, control, monkeypatch
):
    proc = spawn("exec sleep 60")
    monkeypatch.setattr(processes, "_STOP_TIMEOUT", 0.3)
    real, states = control.table.all, []

    def listing():
        if "T" in states:
            time.sleep(0.4)
        table = real()
        states.append(table[proc.pid].state)
        return table

    monkeypatch.setattr(control.table, "all", listing)
    assert control.freeze(proc.pid, time.time(), "a1")["incomplete"] == ""


def test_a_target_that_ends_alone_is_reported_as_ended(spawn, control, monkeypatch):
    monkeypatch.setattr(processes, "_STOP_TIMEOUT", 60)  # CI machines can stall
    proc = spawn("exec sleep 60")
    _kill_after_stopping(control, monkeypatch, proc.pid, proc.pid)
    with pytest.raises(processes.Refused, match="exited"):
        control.freeze(proc.pid, time.time(), "a1")


def test_a_slow_identification_does_not_cost_the_freeze(family, control, monkeypatch):
    parent, child = family
    monkeypatch.setattr(processes, "_STOP_TIMEOUT", 4)
    asked = []

    def executable(pid):
        asked.append((pid, control.table.look(pid).state))
        while asked[-1][1] != "T" and not control.table.late():
            time.sleep(0.01)
        return ""

    monkeypatch.setattr(control.table, "executable", executable)
    frozen = control.freeze(parent, time.time(), "a1")
    assert (frozen["not_stopped"], frozen["incomplete"]) == ([], "")
    assert (_state(control, parent), _state(control, child)) == ("T", "T")
    # The first used up the time there was for asking. Both were asked again.
    assert [state for _, state in asked] == ["S", "T", "T"]
    assert {pid for pid, _ in asked[1:]} == {parent, child}


def test_a_service_of_ours_is_let_go_with_everything_else(family, control, monkeypatch):
    parent, child = family
    marker = {("0:52", "/m/_data")}
    reads = []
    monkeypatch.setattr(control.table, "own_mounts", lambda: reads.append(1) or marker)
    monkeypatch.setattr(
        control.table, "is_sentinel", lambda pid, own: own == marker and pid == child
    )
    with pytest.raises(processes.Refused, match="Sentinel"):
        control.freeze(parent, time.time(), "a1")
    assert (_state(control, parent), _state(control, child)) == ("S", "S")
    assert len(reads) == 1


def _later(control, monkeypatch, limit, change):
    """Let ``change`` alter every listing but the first, under a new limit."""
    real, listings = control.table.all, []

    def listing():
        table = real()
        listings.append(1)
        if len(listings) > 1:
            monkeypatch.setattr(processes, "_MAX_PROCESSES", limit)
        return change(table, len(listings))

    monkeypatch.setattr(control.table, "all", listing)


def test_a_tree_that_outgrows_the_limit_is_frozen_as_far_as_it_was_seen(
    family, control, monkeypatch
):
    parent, child = family

    def hide_child_at_first(table, listing):
        if listing == 1:
            del table[child]
        return table

    _later(control, monkeypatch, 1, hide_child_at_first)
    frozen = control.freeze(parent, time.time(), "a1")
    assert (frozen["not_stopped"], frozen["incomplete"]) == ([], "growing")
    assert (_state(control, parent), _state(control, child)) == ("T", "T")
    monkeypatch.undo()
    control.thaw(freeze_id="a1")
    assert (_state(control, parent), _state(control, child)) == ("S", "S")


def test_processes_that_have_ended_do_not_count_towards_the_limit(
    family, control, monkeypatch
):
    parent, _ = family

    def add_ended(table, listing):
        gone = range(10_000_000, 10_000_005 if listing > 1 else 10_000_000)
        return {**table, **{n: processes.Proc(n, parent, "Z", 1) for n in gone}}

    _later(control, monkeypatch, 2, add_ended)
    assert control.freeze(parent, time.time(), "a1")["incomplete"] == ""


def test_only_so_much_is_read_about_mounts(tmp_path, monkeypatch):
    """Anyone can create mounts, and the list is read for every process."""
    line = "37 35 0:52 /m/_data /run/sentinel-protected ro - ext4 /dev/sda rw\n"
    own = processes._shared_mounts(line)
    (tmp_path / "7").mkdir()
    (tmp_path / "7" / "stat").write_text("7 (a) S 1 " + "0 " * 17 + "99 0")
    mountinfo = tmp_path / "7" / "mountinfo"
    table = processes.ProcessTable(str(tmp_path))
    mountinfo.write_text(line)
    assert table.is_sentinel(7, own)
    mountinfo.write_text(line + "x" * processes._MAX_MOUNTINFO)
    assert not table.is_sentinel(7, own)


# Traces its child, which is then only ever stopped on the tracer's behalf.
_TRACER = """
import ctypes, os, signal, time
child = os.fork()
if child == 0:
    ctypes.CDLL(None).ptrace(0, 0, None, None)
    os.kill(os.getpid(), signal.SIGSTOP)
    time.sleep(60)
os.waitpid(child, 0)
time.sleep(60)
"""


@pytest.fixture
def traced(spawn, control):
    tracer = spawn(f"exec {sys.executable} -c '{_TRACER}'").pid
    _wait(lambda: len(processes.tree(control.table.all(), tracer)) == 2)
    child = processes.tree(control.table.all(), tracer)[1].pid
    _wait(lambda: control.table.get(child).state == "t")
    return tracer, child


def test_a_traced_process_is_frozen_together_with_its_tracer(traced, control):
    tracer, child = traced
    frozen = control.freeze(tracer, time.time(), "a1")
    assert {pid for pid, _ in frozen["processes"]} == {tracer, child}


def test_a_process_traced_from_outside_cannot_be_promised_to_stay_frozen(
    traced, control, monkeypatch
):
    _, child = traced
    monkeypatch.setattr(processes, "_STOP_TIMEOUT", 0.2)
    assert control.freeze(child, time.time(), "a1")["not_stopped"] == [child]


def test_what_cannot_be_identified_while_it_runs_is_identified_once_stopped(
    spawn, control, monkeypatch
):
    """And let go again if it is something that must not be frozen."""
    proc = spawn("sleep 60")
    seen = []

    def executable(pid):
        seen.append(control.table.get(pid).state)
        return "/usr/bin/dockerd" if seen[-1] == "T" else ""

    monkeypatch.setattr(control.table, "executable", executable)
    monkeypatch.setattr(control.table, "runs_as_host_root", lambda pid: True)
    with pytest.raises(processes.Refused, match="dockerd"):
        control.freeze(proc.pid, time.time(), "a1")
    assert seen[0] != "T" and seen[-1] == "T"
    _wait(lambda: control.table.get(proc.pid).state == "S")


def test_a_reused_pid_is_not_frozen(spawn, control):
    proc = spawn("sleep 60")
    with pytest.raises(processes.Refused, match="reused"):
        control.freeze(proc.pid, time.time() - 3600, "a1")
    assert control.table.get(proc.pid).state in "RS"


def test_an_exited_process_is_reported(control):
    gone = subprocess.Popen(["true"])
    gone.wait()
    with pytest.raises(processes.Refused, match="exited"):
        control.freeze(gone.pid, time.time(), "a1")


@pytest.mark.parametrize("pid", [1, os.getpid(), os.getppid()])
def test_init_and_sentinel_itself_are_refused(control, pid):
    with pytest.raises(processes.Refused):
        control.freeze(pid, time.time(), "a1")


def test_a_protected_program_anywhere_in_the_tree_stops_nothing(
    spawn, control, monkeypatch
):
    proc = spawn("sleep 61 & sleep 60")
    _wait(lambda: len(processes.tree(control.table.all(), proc.pid)) == 3)
    leaf = processes.tree(control.table.all(), proc.pid)[-1].pid
    real = control.table.executable
    monkeypatch.setattr(
        control.table,
        "executable",
        lambda pid: "/usr/bin/dockerd" if pid == leaf else real(pid),
    )
    monkeypatch.setattr(control.table, "runs_as_host_root", lambda pid: pid == leaf)
    with pytest.raises(processes.Refused, match="dockerd"):
        control.freeze(proc.pid, time.time(), "a1")
    assert "T" not in {p.state for p in processes.tree(control.table.all(), proc.pid)}


def test_a_decoy_cannot_make_a_tree_unfreezable(spawn, control, monkeypatch):
    """An ordinary user may run a copy of sshd. That protects nothing."""
    proc = spawn("sleep 60")
    monkeypatch.setattr(control.table, "executable", lambda pid: "/usr/sbin/sshd")
    assert control.freeze(proc.pid, time.time(), "a1")["processes"]


def test_what_cannot_be_identified_stays_frozen(spawn, control, monkeypatch):
    """Only what is known to be protected is let go."""
    proc = spawn("sleep 60")
    monkeypatch.setattr(control.table, "executable", lambda pid: "")
    control.freeze(proc.pid, time.time(), "a1")
    assert _state(control, proc.pid) == "T"


def test_services_that_undo_our_work_are_recognised():
    line = "36 35 0:52 /vol/_data /run/sentinel rw - ext4 /dev/sda rw"
    marker = "37 35 0:52 /m/_data /run/sentinel-protected ro - ext4 /dev/sda rw"
    assert processes._shared_mounts(f"{line}\n{marker}") == {
        ("0:52", "/vol/_data"),
        ("0:52", "/m/_data"),
    }
    assert processes._shared_mounts("36 35 0:52 / /tmp rw - tmpfs x rw") == set()


def test_a_job_the_user_paused_is_not_resumed_by_thaw(spawn, control):
    proc = spawn("sleep 60 & echo; wait")
    _wait(lambda: len(processes.tree(control.table.all(), proc.pid)) == 2)
    child = processes.tree(control.table.all(), proc.pid)[1].pid
    os.kill(child, signal.SIGSTOP)
    assert processes.wait_stopped(control.table, child)
    control.freeze(proc.pid, time.time(), "a1")
    control.thaw(freeze_id="a1")
    _wait(lambda: control.table.get(proc.pid).state == "S")
    assert control.table.get(child).state == "T"


def test_thaw_is_repeatable_and_ignores_strangers(spawn, control):
    proc = spawn("sleep 60")
    frozen = control.freeze(proc.pid, time.time(), "a1")
    assert control.thaw(freeze_id=frozen["freeze_id"])["resumed"] == len(
        frozen["processes"]
    )
    assert control.thaw(freeze_id=frozen["freeze_id"])["resumed"] >= 0
    stranger = [[proc.pid, 1]]  # same pid, different start time
    assert control.thaw(stranger, frozen["boot_id"]) == {"resumed": 0, "gone": 1}
    assert control.thaw(frozen["processes"], "another-boot")["resumed"] == 0


# --- freezes that overlap, and freezes cut short ---------------------------------


@pytest.fixture
def family(spawn, control):
    """A parent and a child, both running."""
    parent = spawn("sleep 60 & echo; wait").pid
    _wait(lambda: len(processes.tree(control.table.all(), parent)) == 2)
    return parent, processes.tree(control.table.all(), parent)[1].pid


def _freeze(control, pid, freeze_id):
    control.freeze(pid, time.time(), freeze_id)
    assert processes.wait_stopped(control.table, pid)


def _state(control, pid):
    time.sleep(0.05)  # signals are asynchronous
    return control.table.get(pid).state


def test_a_process_stays_frozen_until_the_last_freeze_of_it_ends(family, control):
    parent, child = family
    _freeze(control, child, "child")
    _freeze(control, parent, "parent")
    control.thaw(freeze_id="child")
    assert (_state(control, parent), _state(control, child)) == ("T", "T")
    control.thaw(freeze_id="parent")
    assert (_state(control, parent), _state(control, child)) == ("S", "S")


def test_the_order_in_which_overlapping_freezes_end_does_not_matter(family, control):
    parent, child = family
    _freeze(control, child, "child")
    _freeze(control, parent, "parent")
    control.thaw(freeze_id="parent")
    assert (_state(control, parent), _state(control, child)) == ("S", "T")
    control.thaw(freeze_id="child")
    assert _state(control, child) == "S"


def test_a_failed_freeze_leaves_an_earlier_one_in_place(family, control, monkeypatch):
    parent, child = family
    _freeze(control, child, "child")
    monkeypatch.setattr(control.table, "all", _then_fail(control.table.all))
    with pytest.raises(RuntimeError):
        control.freeze(parent, time.time(), "parent")
    assert (_state(control, parent), _state(control, child)) == ("S", "T")


def _then_fail(real):
    answers = [real()]

    def call():
        if not answers:
            raise RuntimeError("interrupted")
        return answers.pop()

    return call


def test_a_freeze_the_responder_did_not_survive_is_undone_by_its_id(family, tmp_path):
    parent, child = family
    journal = str(tmp_path / "frozen.json")
    # Killed outright once it has sent every signal, so it never answers.
    script = (
        "import os, sys, time, processes\n"
        "control = processes.ProcessControl(journal=sys.argv[1])\n"
        "real, calls = control.table.all, []\n"
        "def all():\n"
        "    calls.append(1)\n"
        "    if len(calls) == 2: os.kill(os.getpid(), 9)\n"
        "    return real()\n"
        "control.table.all = all\n"
        "control.freeze(int(sys.argv[2]), time.time(), 'a1')\n"
    )
    died = subprocess.run(
        [sys.executable, "-B", "-c", script, journal, str(parent)],
        cwd=os.path.join(_HERE, ".."),
    )
    assert died.returncode == -signal.SIGKILL
    restarted = processes.ProcessControl(journal=journal)
    assert (_state(restarted, parent), _state(restarted, child)) == ("T", "T")

    assert restarted.thaw(freeze_id="a1")["resumed"] == 2
    assert (_state(restarted, parent), _state(restarted, child)) == ("S", "S")


def test_a_freeze_that_never_started_is_undone_by_doing_nothing(control):
    assert control.thaw(freeze_id="unknown") == {"resumed": 0, "gone": 0}


def test_nothing_is_stopped_unless_it_can_be_written_down_first(spawn, tmp_path):
    control = processes.ProcessControl(journal=str(tmp_path / "no" / "frozen.json"))
    proc = spawn("sleep 60")
    with pytest.raises(OSError):
        control.freeze(proc.pid, time.time(), "a1")
    assert _state(control, proc.pid) in "RS"


def test_a_freeze_needs_an_id_of_its_own(family, control):
    parent, child = family
    _freeze(control, child, "a1")
    for used_or_empty in ("a1", ""):
        with pytest.raises(processes.Refused, match="id"):
            control.freeze(parent, time.time(), used_or_empty)


def test_what_was_frozen_before_a_reboot_is_forgotten(family, control, monkeypatch):
    parent, child = family
    _freeze(control, parent, "a1")
    monkeypatch.setattr(control.table, "boot_id", lambda: "the next boot")
    assert control.thaw(freeze_id="a1") == {"resumed": 0, "gone": 0}


# --- firewall ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "address, reason",
    [
        ("0.0.0.0/0", "too broad"),
        ("10.0.0.0/8", "too broad"),
        ("2001:db8::/32", "too broad"),
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("169.254.169.254", "link-local"),
        ("example.com", "not an IP"),
        ("1.2.3.4; flush ruleset", "not an IP"),
        ("2001:db8::1%eth0", "scope"),
        ("2001:db8::1%a b/128", "scope"),
        ("::ffff:1.2.3.4%x", "scope"),
    ],
)
def test_unsafe_addresses_are_refused(address, reason):
    with pytest.raises(firewall.Refused, match=reason):
        firewall.parse(address)


@pytest.mark.parametrize(
    "address, meaning",
    [
        ("::ffff:203.0.113.5", "203.0.113.5/32"),
        ("::ffff:cb00:7105", "203.0.113.5/32"),
        ("::ffff:203.0.113.0/120", "203.0.113.0/24"),
        ("2001:db8::1", "2001:db8::1/128"),
    ],
)
def test_ipv4_written_as_ipv6_is_blocked_as_ipv4(address, meaning):
    """The kernel never sees such an address on the wire, only the IPv4 one."""
    assert str(firewall.parse(address)) == meaning


@pytest.mark.parametrize(
    "address, reason",
    [
        ("::ffff:127.0.0.1", "loopback"),
        ("::ffff:169.254.169.254", "link-local"),
        ("::ffff:10.0.0.0/112", "too broad"),
        ("::ffff:0:0/96", "too broad"),
        ("::fffe:0:0/95", "too broad"),
    ],
)
def test_ipv4_written_as_ipv6_is_refused_like_ipv4(address, reason):
    with pytest.raises(firewall.Refused, match=reason):
        firewall.parse(address)


def test_the_host_is_protected_however_its_address_is_written():
    own = {"DNS server": {"::ffff:192.168.1.10"}, "gateway": {"192.168.1.1"}}
    for address in ("192.168.1.10", "::ffff:192.168.1.10", "::ffff:192.168.1.1"):
        with pytest.raises(firewall.Refused, match="this host's"):
            firewall.refuse_self_harm(firewall.parse(address), own)


def test_the_host_cannot_cut_itself_off():
    own = {"own address": {"192.168.1.10"}, "gateway": {"192.168.1.1"}}
    for address in ("192.168.1.10", "192.168.1.1", "192.168.1.0/24"):
        with pytest.raises(firewall.Refused, match="this host's"):
            firewall.refuse_self_harm(firewall.parse(address), own)
    firewall.refuse_self_harm(firewall.parse("192.168.1.77"), own)


# --- wire --------------------------------------------------------------------------


@pytest.fixture
def served(tmp_path, monkeypatch):
    path = str(tmp_path / "r.sock")
    monkeypatch.setenv(wire.KEY_ENV, KEY)
    monkeypatch.setenv(wire.SOCKET_ENV, path)
    service = responder.Responder(fw=object())
    service.operations = {
        "echo": lambda value: {"value": value},
        "break": lambda: 1 / 0,
        "slow": lambda: time.sleep(0.2) or {},
    }
    server = responder.make_server(path, KEY.encode(), service)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield
    server.shutdown()
    server.server_close()


def test_a_signed_request_is_answered(served):
    answer = wire.call("echo", value=[1, 2])
    assert answer == {"value": [1, 2]}


def test_another_key_is_rejected(served, monkeypatch):
    monkeypatch.setenv(wire.KEY_ENV, "z" * 40)
    with pytest.raises(wire.ResponderError, match="bad signature"):
        wire.call("echo", value=1)


def test_unknown_operations_and_arguments_are_refused(served):
    with pytest.raises(wire.ResponderError, match="unknown operation"):
        wire.call("kill", pid=1)
    with pytest.raises(wire.ResponderError, match="bad arguments"):
        wire.call("echo", nope=1)


def test_a_captured_request_cannot_be_replayed():
    opener = wire.Opener(KEY.encode())
    raw = wire.seal(KEY.encode(), "echo", {})
    first = opener.open(raw)
    assert first == ("echo", {})
    with pytest.raises(wire.ResponderError, match="repeated"):
        opener.open(raw)
    with pytest.raises(wire.ResponderError, match="stale"):
        wire.Opener(KEY.encode()).open(raw, now=time.time() + 60)


@pytest.mark.parametrize("raw", [b"", b"x\n", b"[]\n", b'{"body": 1, "mac": 2}\n'])
def test_garbage_is_rejected(raw):
    with pytest.raises(wire.ResponderError):
        wire.Opener(KEY.encode()).open(raw)


@pytest.mark.parametrize("key", ["", "short", "replace-with-64-random-characters-xxxx"])
def test_a_missing_or_placeholder_key_is_fatal(monkeypatch, key):
    monkeypatch.setenv(wire.KEY_ENV, key)
    with pytest.raises(wire.ResponderError):
        wire.load_key()


def test_a_caller_can_tell_whether_anything_may_have_changed(
    served, monkeypatch, tmp_path
):
    """What was refused needs no undoing. What went quiet might."""
    with pytest.raises(wire.NotDone) as unknown:
        wire.call("kill", pid=1)
    assert not isinstance(unknown.value, wire.Declined)
    with pytest.raises(wire.ResponderError, match="failed") as failed:
        wire.call("break")
    assert not isinstance(failed.value, wire.NotDone)
    with pytest.raises(wire.ResponderError, match="timed out") as silent:
        wire.call("slow", timeout=0.05)
    assert not isinstance(silent.value, wire.NotDone)
    with pytest.raises(wire.NotDone):
        monkeypatch.setenv(wire.KEY_ENV, "z" * 40)
        wire.call("echo", value=1)
    with pytest.raises(wire.NotDone):
        monkeypatch.setenv(wire.SOCKET_ENV, str(tmp_path / "none.sock"))
        wire.call("echo", value=1)


def test_lifting_is_not_limited_to_what_may_be_blocked():
    """The limits may have been wider when the block was made."""
    scripts = []

    def nft(script, *arguments):
        scripts.append(script)
        return subprocess.CompletedProcess(arguments, 0, "", "")

    lifted = firewall.Firewall(nft).remove("10.0.0.0/8", "blocked")
    assert lifted["removed"]
    assert "delete element inet sentinel blocked4 { 10.0.0.0/8 }" in scripts[-1]


def test_what_cannot_be_understood_is_not_reported_as_lifted():
    for address in ("2001:db8::1%eth0", "example.com"):
        with pytest.raises(firewall.Refused):
            firewall.Firewall(run=None).remove(address, "blocked")


def test_work_is_undone_when_the_caller_has_gone(tmp_path):
    undone = []

    class Slow(responder.Responder):
        def undo(self, operation, result):
            undone.append((operation, result))

    service = Slow(fw=object())
    release = threading.Event()
    service.operations = {"freeze": lambda: release.wait(5) and {"boot_id": "b"}}
    path = str(tmp_path / "r.sock")
    server = responder.make_server(path, KEY.encode(), service)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket(socket.AF_UNIX) as caller:
        caller.connect(path)
        caller.sendall(wire.seal(KEY.encode(), "freeze", {}))
        time.sleep(0.1)
    release.set()
    _wait(lambda: undone)
    assert undone == [("freeze", {"boot_id": "b"})]
    server.shutdown()
    server.server_close()


def test_the_dns_server_is_protected(tmp_path):
    conf = tmp_path / "resolv.conf"
    conf.write_text("# x\nnameserver 8.8.8.8\nnameserver fe80::1%eth0\nsearch a\n")
    assert firewall.resolvers(str(conf)) == {"8.8.8.8", "fe80::1"}


def test_an_absent_responder_is_an_error_not_a_success(monkeypatch, tmp_path):
    monkeypatch.setenv(wire.KEY_ENV, KEY)
    monkeypatch.setenv(wire.SOCKET_ENV, str(tmp_path / "none.sock"))
    with pytest.raises(wire.ResponderError, match="unavailable"):
        wire.call("status")


# --- what an action would affect --------------------------------------------------

_SERVER = """python3 -c '
import socket, sys, time
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen()
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
time.sleep(60)
' {0} & sleep 60 & wait"""


@pytest.fixture
def service(spawn, tmp_path):
    """A shell with two children, one of which serves a port."""
    told = tmp_path / "port"
    proc = spawn(_SERVER.format(told))
    _wait(lambda: told.exists() and told.read_text())
    return proc, int(told.read_text())


def test_looking_at_a_freeze_tells_its_reach_and_changes_nothing(
    service, control, tmp_path
):
    proc, port = service
    _wait(lambda: len(processes.tree(control.table.all(), proc.pid)) == 3)
    found = reach.of_process(control, proc.pid, time.time())
    assert found["process_count"] == 3 and not found["incomplete"]
    names = {p["name"]: p["count"] for p in found["programs"]}
    assert names["bash"] == names["sleep"] == 1
    assert {"protocol": "tcp", "port": port} in found["ports"]
    assert control.table.get(proc.pid).state == "S"
    assert not (tmp_path / "frozen.json").exists()


@pytest.mark.parametrize("has_more", [False, True])
def test_a_port_that_cannot_be_looked_up_follows_from_its_user(
    service, control, monkeypatch, has_more
):
    """A database runs all its processes in one tree. A person does not."""
    proc, port = service
    inside = {p.pid for p in processes.tree(control.table.all(), proc.pid)}

    def refused(_pid):
        raise PermissionError

    me = os.getuid() or 4242
    monkeypatch.setattr(control.table, "socket_inodes", refused)
    monkeypatch.setattr(
        control.table, "owner", lambda pid: me if has_more or pid in inside else 4243
    )
    original = reach._sockets
    monkeypatch.setattr(
        reach,
        "_sockets",
        lambda *a: (s._replace(uid=me) for s in original(*a) if s.port == port),
    )
    found = reach.of_process(control, proc.pid, time.time())
    assert found["ports_unclear"] == has_more
    expected = [] if has_more else [{"protocol": "tcp", "port": port}]
    assert found["ports"] == expected


def test_looking_is_refused_where_freezing_would_be(spawn, control):
    with pytest.raises(processes.Refused, match="init"):
        reach.of_process(control, 1, time.time())
    with pytest.raises(processes.Refused, match="Sentinel"):
        reach.of_process(control, os.getpid(), time.time())
    proc = spawn("sleep 60")
    with pytest.raises(processes.Refused, match="reused"):
        reach.of_process(control, proc.pid, time.time() - 3600)
    proc.kill()
    proc.wait()
    with pytest.raises(processes.Refused, match="exited"):
        reach.of_process(control, proc.pid, time.time())


def test_open_connections_with_an_address(control):
    home = ipaddress.ip_network("127.0.0.1/32")
    with socket.create_server(("127.0.0.1", 0)) as server:
        port = server.getsockname()[1]
        with socket.create_connection(("127.0.0.1", port)):
            found = reach.of_address(control.table, home)
            incoming = {"incoming": True, "port": port, "count": 1}
            assert incoming in found["connections"]
        elsewhere = ipaddress.ip_network("203.0.113.0/24")
        assert reach.of_address(control.table, elsewhere)["connection_count"] == 0


@pytest.mark.parametrize(
    "text, address, port",
    [
        ("0100007F:1F90", "127.0.0.1", 8080),
        ("0000000000000000FFFF0000097100CB:0016", "203.0.113.9", 22),
        ("B80D0120000000000000000001000000:01BB", "2001:db8::1", 443),
    ],
)
def test_addresses_as_the_kernel_writes_them(text, address, port):
    assert reach._endpoint(text) == (ipaddress.ip_address(address), port)


def test_the_address_that_may_not_be_blocked_is_refused_on_looking(monkeypatch):
    monkeypatch.setattr(
        firewall, "host_addresses", lambda: {"gateway": {"203.0.113.1"}}
    )
    service = responder.Responder(fw=firewall.Firewall(lambda *_: None))
    reply = service.handle("reach_address", {"address": "203.0.113.0/24"})
    assert reply["declined"] and "gateway" in reply["error"]
