"""The tool runner on a fake binary: timeout, exit codes, large output and process trees."""

import _thread
import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from infra.adapters.tools.runner import ALWAYS_SET, ToolRun, run_tool
from infra.domain.results import Failed

WINDOWS = sys.platform == "win32"
FAKE = Path(__file__).with_name("fake_tool.py")
# The real interpreter: on Windows the venv's python.exe is a launcher whose PID is
# not the interpreter's (plan Z1.1.4, "Testy"). The launcher has its own test below.
PYTHON = Path(getattr(sys, "_base_executable", sys.executable))
MiB = 2**20


def _run(tmp_path: Path, *scenario: str, python: Path = PYTHON, **kwargs: Any) -> ToolRun:
    kwargs.setdefault("timeout", 30.0)
    return run_tool(python, ["-I", FAKE, *scenario], cwd=tmp_path, **kwargs)


def _code(error: Failed) -> str:
    return error.findings[0].code


def _read(path: Path) -> str | None:
    for _ in range(20):
        try:
            return path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except PermissionError:  # Windows: being written right now
            time.sleep(0.01)
    return None


def _wait_for(path: Path, seconds: float = 10.0) -> None:
    deadline = time.monotonic() + seconds
    while not path.exists():
        assert time.monotonic() < deadline, f"{path.name} never appeared"
        time.sleep(0.05)


# A live heartbeat writes every 0.1 s, so a full window without a change means it is
# dead. The window never gets shorter, only the overall limit does (plan Z1.1.16, C2).
_HEARTBEAT_WINDOW = 1.0


def _assert_heartbeat_stopped(heartbeat: Path, seconds: float = 10.0) -> None:
    # A heartbeat killed between write_text's truncation and its write changes the file
    # once more after it is dead (plan Z1.1.16, F1), so one changed window is not proof
    # of life: start the window again from the new content until the limit runs out.
    assert seconds >= 2 * _HEARTBEAT_WINDOW
    assert heartbeat.exists(), "the grandchild never started"
    deadline = time.monotonic() + seconds
    previous = _read(heartbeat)
    while True:
        time.sleep(_HEARTBEAT_WINDOW)
        current = _read(heartbeat)
        # An unreadable or missing file (None) is never a stable window (plan, C1).
        if current is not None and current == previous:
            return
        assert time.monotonic() < deadline, "the grandchild is still alive"
        previous = current


def _wait_for_content(path: Path, seconds: float = 10.0) -> str:
    deadline = time.monotonic() + seconds
    while not (content := _read(path)):
        assert time.monotonic() < deadline, f"{path.name} never got any content"
        time.sleep(0.05)
    return content


def _start_fake(*scenario: str) -> subprocess.Popen[bytes]:
    return subprocess.Popen([PYTHON, "-I", FAKE, *scenario])


def _stop(process: subprocess.Popen[bytes]) -> None:
    process.kill()
    process.wait(timeout=10)


# --- the heartbeat check itself (plan Z1.1.16) -------------------------------


def test_a_heartbeat_that_dies_late_is_not_reported_alive(tmp_path: Path) -> None:
    # The kill landed between write_text's truncation and its write, so the file
    # changes once more after the first read and then stays empty (Z1.1.16, F1).
    heartbeat = tmp_path / "heartbeat"
    process = _start_fake("late-death", str(heartbeat), "0.5")
    try:
        assert _wait_for_content(heartbeat)
        _assert_heartbeat_stopped(heartbeat)
        assert process.wait(timeout=10) == 0
        assert _read(heartbeat) == ""
    finally:
        _stop(process)


def test_a_live_heartbeat_is_reported_alive(tmp_path: Path) -> None:
    heartbeat = tmp_path / "heartbeat"
    process = _start_fake("heartbeat", str(heartbeat))
    try:
        _wait_for_content(heartbeat)
        with pytest.raises(AssertionError, match="still alive"):
            _assert_heartbeat_stopped(heartbeat, seconds=2 * _HEARTBEAT_WINDOW)
    finally:
        _stop(process)


# --- exit codes -------------------------------------------------------------


@pytest.mark.parametrize("code", [0, 1, 2, 3, 255])
def test_exit_codes_pass_through(tmp_path: Path, code: int) -> None:
    run = _run(tmp_path, "exit", str(code))
    assert run.returncode == code
    assert run.executable == PYTHON


# --- timeout ----------------------------------------------------------------


def test_timeout_without_grandchild(tmp_path: Path) -> None:
    start = time.monotonic()
    with pytest.raises(Failed) as error:
        _run(tmp_path, "sleep", "30", timeout=1.0, kill_grace=1.0)
    assert _code(error.value) == "TOOL-TIMEOUT-001"
    assert time.monotonic() - start < 1.0 + 1.0 + 2.0


@pytest.mark.parametrize(
    "python",
    [PYTHON, *([Path(sys.executable)] if WINDOWS else [])],
    ids=["interpreter", *(["launcher"] if WINDOWS else [])],
)
def test_timeout_kills_a_grandchild_that_holds_the_pipe(tmp_path: Path, python: Path) -> None:
    heartbeat = tmp_path / "heartbeat"
    start = time.monotonic()
    with pytest.raises(Failed) as error:
        _run(
            tmp_path, "grandchild", str(heartbeat), "30", python=python, timeout=2.0, kill_grace=1.0
        )
    assert _code(error.value) == "TOOL-TIMEOUT-001"
    assert time.monotonic() - start < 2.0 + 1.0 + 2.0
    _assert_heartbeat_stopped(heartbeat)


def test_descendants_of_a_finished_tool_are_killed(tmp_path: Path) -> None:
    heartbeat = tmp_path / "heartbeat"
    run = _run(tmp_path, "grandchild", str(heartbeat), "1")
    assert run.returncode == 0
    _assert_heartbeat_stopped(heartbeat)


@pytest.mark.skipif(WINDOWS, reason="killpg is POSIX")
@pytest.mark.parametrize("refusals", [1, 3])
def test_kill_retries_a_refused_killpg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refusals: int
) -> None:
    # BSD and macOS refuse the whole group with EPERM when one member fails the check,
    # e.g. a zombie (plan Z1.1.7); the runner reaps the leader and retries.
    if sys.platform != "win32":
        real_killpg = os.killpg
        calls: list[int] = []

        def refuse(pid: int, sig: int) -> None:
            calls.append(sig)
            if len(calls) <= refusals:
                raise PermissionError(1, "Operation not permitted")
            real_killpg(pid, sig)

        monkeypatch.setattr(os, "killpg", refuse)
        heartbeat = tmp_path / "heartbeat"
        run = _run(tmp_path, "grandchild", str(heartbeat), "1")
        assert run.returncode == 0
        assert len(calls) == refusals + 1
        _assert_heartbeat_stopped(heartbeat)


@pytest.mark.skipif(WINDOWS, reason="killpg is POSIX")
def test_kill_gives_up_after_bounded_refusals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A group that keeps refusing must not hang the runner; the leftover holder of the
    # pipe is then reported as TOOL-OUTPUT-002, never as a complete result.
    if sys.platform != "win32":
        real_killpg = os.killpg
        groups: list[int] = []
        times: list[float] = []

        def always_refuse(pid: int, sig: int) -> None:
            groups.append(pid)
            times.append(time.monotonic())
            raise PermissionError(1, "Operation not permitted")

        monkeypatch.setattr(os, "killpg", always_refuse)
        heartbeat = tmp_path / "heartbeat"
        try:
            with pytest.raises(Failed) as error:
                _run(tmp_path, "grandchild", str(heartbeat), "1")
        finally:
            if groups:  # the heartbeat survived on purpose; stop it for real
                real_killpg(groups[0], signal.SIGKILL)
        assert _code(error.value) == "TOOL-OUTPUT-002"
        # 5 attempts per kill, and two kills: in _supervise and as the error leaves run_tool.
        assert len(groups) == 10
        # Attempts are _POLL (0.1 s) apart, not back to back (review r2 of Z1.1.7).
        assert times[4] - times[0] >= 4 * 0.1 * 0.9
        _assert_heartbeat_stopped(heartbeat)


def _has_console() -> bool:
    # if/else (not an early return) lets mypy skip the other platform's branch.
    present = True
    if sys.platform == "win32":
        import ctypes

        code_page: int = ctypes.windll.kernel32.GetConsoleCP()
        present = code_page != 0
    return present


# CTRL_BREAK_EVENT reaches the tool only through a console it shares with this process
# (plan Z1.1.13, P9; research F15, F16).
@pytest.mark.skipif(not _has_console(), reason="Windows: this process has no console")
def test_timeout_stops_the_tool_gracefully_first(tmp_path: Path) -> None:
    marker = tmp_path / "marker"
    with pytest.raises(Failed):
        _run(tmp_path, "term-marker", str(marker), "30", timeout=1.0, kill_grace=5.0)
    assert marker.read_text(encoding="utf-8") == "graceful"


# --- Ctrl+C -----------------------------------------------------------------


def _interrupt_after(*delays: float) -> list[threading.Timer]:
    timers = [threading.Timer(d, _thread.interrupt_main) for d in delays]
    for timer in timers:
        timer.start()
    return timers


def test_ctrl_c_kills_the_tree_and_propagates(tmp_path: Path) -> None:
    heartbeat = tmp_path / "heartbeat"
    timers = _interrupt_after(1.5)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, "grandchild", str(heartbeat), "30", kill_grace=1.0)
    for timer in timers:
        timer.join()
    _assert_heartbeat_stopped(heartbeat)


def test_second_ctrl_c_ends_the_grace_period(tmp_path: Path) -> None:
    heartbeat = tmp_path / "heartbeat"
    timers = _interrupt_after(1.5, 2.0)
    start = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        # The tool ignores SIGTERM/SIGBREAK, so only the second Ctrl+C ends the wait.
        _run(tmp_path, "ignore-term", str(heartbeat), "30", kill_grace=10.0)
    for timer in timers:
        timer.join()
    assert time.monotonic() - start < 6.0
    _assert_heartbeat_stopped(heartbeat)


# --- output -----------------------------------------------------------------


def test_large_stdout_in_memory(tmp_path: Path) -> None:
    run = _run(tmp_path, "stdout", str(32 * MiB))
    assert len(run.stdout) == 32 * MiB


def test_stdout_over_the_default_limit_stops_the_tool(tmp_path: Path) -> None:
    with pytest.raises(Failed) as error:
        _run(tmp_path, "stdout", str(65 * MiB))
    assert _code(error.value) == "TOOL-OUTPUT-001"


def test_stdout_over_the_limit_kills_the_tree(tmp_path: Path) -> None:
    heartbeat = tmp_path / "heartbeat"
    with pytest.raises(Failed) as error:
        _run(tmp_path, "flood", str(heartbeat), stdout_limit=8 * MiB)
    assert _code(error.value) == "TOOL-OUTPUT-001"
    _wait_for(heartbeat)
    _assert_heartbeat_stopped(heartbeat)


def test_both_streams_at_once_do_not_deadlock(tmp_path: Path) -> None:
    run = _run(tmp_path, "both", str(32 * MiB), stderr_limit=64 * MiB)
    assert (len(run.stdout), len(run.stderr)) == (32 * MiB, 32 * MiB)


def test_stderr_keeps_its_tail(tmp_path: Path) -> None:
    run = _run(tmp_path, "stderr", str(10 * MiB))
    assert len(run.stderr) == MiB
    assert run.stderr_truncated


def test_stdout_file_receives_large_output(tmp_path: Path) -> None:
    target = tmp_path / "out.json"
    run = _run(tmp_path, "stdout", str(100 * MiB), stdout_file=target)
    assert run.stdout == b""
    assert run.stdout_file == target
    assert target.stat().st_size == 100 * MiB


def test_stdout_file_over_its_limit_is_removed(tmp_path: Path) -> None:
    target = tmp_path / "out.json"
    with pytest.raises(Failed) as error:
        _run(tmp_path, "stdout", str(16 * MiB), stdout_file=target, stdout_file_limit=8 * MiB)
    assert _code(error.value) == "TOOL-OUTPUT-001"
    assert not target.exists()


def test_stdout_file_is_removed_after_a_timeout(tmp_path: Path) -> None:
    target = tmp_path / "out.json"
    with pytest.raises(Failed):
        _run(tmp_path, "sleep", "30", stdout_file=target, timeout=1.0, kill_grace=1.0)
    assert not target.exists()


def test_stdout_file_is_removed_after_ctrl_c(tmp_path: Path) -> None:
    target = tmp_path / "out.json"
    timers = _interrupt_after(1.0)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, "sleep", "30", stdout_file=target, kill_grace=1.0)
    for timer in timers:
        timer.join()
    assert not target.exists()


def test_existing_stdout_file_is_never_overwritten(tmp_path: Path) -> None:
    target = tmp_path / "out.json"
    target.write_bytes(b"keep")
    with pytest.raises(ValueError, match="already exists"):
        _run(tmp_path, "stdout", "10", stdout_file=target)
    assert target.read_bytes() == b"keep"


@pytest.mark.skipif(WINDOWS, reason="Windows ignores POSIX permission bits")
def test_stdout_file_is_owner_only(tmp_path: Path) -> None:
    target = tmp_path / "out.json"
    previous = os.umask(0o022)
    try:
        _run(tmp_path, "stdout", "10", stdout_file=target)
    finally:
        os.umask(previous)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


# --- environment, stdin, decoding -------------------------------------------


def test_child_sees_only_the_filtered_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("TF_LOG", "TF_CLI_ARGS_plan", "TF_VAR_x", "CKV_SKIP_CHECK", "BC_API_KEY"):
        monkeypatch.setenv(name, "1")
    monkeypatch.setenv("AWS_PROFILE", "client-a")
    env = json.loads(_run(tmp_path, "env", inherit=["AWS_PROFILE"]).stdout)
    names = {name.upper() for name in env}
    assert names.isdisjoint(
        {"TF_LOG", "TF_CLI_ARGS_PLAN", "TF_VAR_X", "CKV_SKIP_CHECK", "BC_API_KEY"}
    )
    assert env["AWS_PROFILE"] == "client-a"
    for name, value in ALWAYS_SET.items():
        assert env[name] == value


def test_base_env_reaches_the_child(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Plan Z1.2.4, D3: run_tool passes base_env on to build_env.
    monkeypatch.setenv("SSL_CERT_FILE", "/x/ca.pem")
    narrow = [name for name in ("PATH", "SYSTEMROOT") if name in os.environ]
    env = json.loads(_run(tmp_path, "env", base_env=narrow).stdout)
    assert "SSL_CERT_FILE" not in {name.upper() for name in env}
    wide = json.loads(_run(tmp_path, "env").stdout)
    assert "SSL_CERT_FILE" in {name.upper() for name in wide}


def test_stdin_is_closed(tmp_path: Path) -> None:
    assert _run(tmp_path, "stdin").stdout == b"0"


def test_stdin_data_reaches_the_tool(tmp_path: Path) -> None:
    assert _run(tmp_path, "stdin", stdin_data=b"checkov==3.4.3\n").stdout == b"15"


def test_stdin_data_does_not_block_on_a_tool_that_never_reads(tmp_path: Path) -> None:
    # More than any pipe buffer: the writer must not hold up the supervisor.
    run = _run(tmp_path, "exit", "0", stdin_data=b"x" * (4 * 2**20), timeout=20.0)
    assert run.returncode == 0


def test_text_is_utf8_with_lf(tmp_path: Path) -> None:
    run = _run(tmp_path, "crlf")
    assert run.stdout_text() == "zażółć\n�\n"


# --- invalid calls ----------------------------------------------------------


@pytest.mark.parametrize("executable", [Path("python"), "python", Path("bin") / "tool"])
def test_relative_executable_is_rejected(tmp_path: Path, executable: Path | str) -> None:
    with pytest.raises(Failed) as error:
        run_tool(executable, [], cwd=tmp_path, timeout=5.0)
    assert _code(error.value) == "TOOL-PATH-001"


@pytest.mark.parametrize("suffix", [".bat", ".cmd", ".BAT"])
def test_batch_files_are_rejected(tmp_path: Path, suffix: str) -> None:
    script = tmp_path / f"tool{suffix}"
    script.write_bytes(b"")
    with pytest.raises(Failed) as error:
        run_tool(script, [], cwd=tmp_path, timeout=5.0)
    assert _code(error.value) == "TOOL-PATH-001"


def test_missing_executable(tmp_path: Path) -> None:
    with pytest.raises(Failed) as error:
        run_tool(tmp_path / "nope.exe", [], cwd=tmp_path, timeout=5.0)
    assert _code(error.value) == "TOOL-MISSING-001"


@pytest.mark.skipif(WINDOWS, reason="execute permission exists only on POSIX")
def test_file_without_execute_permission(tmp_path: Path) -> None:
    tool = tmp_path / "tool"
    tool.write_bytes(b"")
    with pytest.raises(Failed) as error:
        run_tool(tool, [], cwd=tmp_path, timeout=5.0)
    assert _code(error.value) == "TOOL-PATH-001"


@pytest.mark.skipif(WINDOWS, reason="control characters are not allowed in Windows file names")
def test_tool_name_with_control_characters_is_sanitized(tmp_path: Path) -> None:
    with pytest.raises(Failed) as error:
        run_tool(tmp_path / "to\x1bol", [], cwd=tmp_path, timeout=5.0)
    finding = error.value.findings[0]
    assert finding.code == "TOOL-MISSING-001"
    assert finding.message.startswith("to\\u001bol:")


@pytest.mark.parametrize(
    "call",
    [
        lambda p: run_tool(PYTHON, ["a\0b"], cwd=p, timeout=5.0),
        lambda p: run_tool(PYTHON, [], cwd=Path("relative"), timeout=5.0),
        lambda p: run_tool(PYTHON, [], cwd=p / "missing", timeout=5.0),
        lambda p: run_tool(PYTHON, [], cwd=p, timeout=0),
        lambda p: run_tool(PYTHON, [], cwd=p, timeout=5.0, inherit=["TF_LOG"]),
    ],
    ids=["nul", "relative-cwd", "missing-cwd", "zero-timeout", "forbidden-env"],
)
def test_invalid_calls_raise_value_error(tmp_path: Path, call: Callable[[Path], object]) -> None:
    with pytest.raises(ValueError):
        call(tmp_path)


def test_wrong_argument_type_raises_type_error(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        run_tool(PYTHON, [1], cwd=tmp_path, timeout=5.0)  # type: ignore[list-item]
    with pytest.raises(TypeError):
        run_tool(PYTHON, "-V", cwd=tmp_path, timeout=5.0)


# --- SIGTERM to infra itself (plan, round 2 review R2-W1) --------------------

_ENTRYPOINT = """
import sys
from pathlib import Path
import infra.cli.main as cli
from infra.adapters.tools.runner import run_tool

python, fake, heartbeat, cwd = sys.argv[1:5]
app = cli.build_app()


@app.command("probe")
def probe() -> None:
    run_tool(Path(python), ["-I", fake, "grandchild", heartbeat, "60"],
             cwd=Path(cwd), timeout=60.0, kill_grace=1.0)


cli.build_app = lambda: app
sys.argv = ["infra", "probe"]
cli.entrypoint()
"""


@pytest.mark.skipif(WINDOWS, reason="SIGTERM and SIGHUP are POSIX signals")
@pytest.mark.parametrize("signame", ["SIGTERM", "SIGHUP"])
def test_sigterm_to_infra_still_kills_the_tool_tree(tmp_path: Path, signame: str) -> None:
    import signal

    heartbeat = tmp_path / "heartbeat"
    proc = subprocess.Popen(
        [sys.executable, "-c", _ENTRYPOINT, str(PYTHON), str(FAKE), str(heartbeat), str(tmp_path)],
        stderr=subprocess.PIPE,
    )
    _wait_for(heartbeat)
    proc.send_signal(getattr(signal, signame))
    _, stderr = proc.communicate(timeout=30)
    assert proc.returncode == 1
    assert b"[CLI-INTERRUPTED-001]" in stderr
    _assert_heartbeat_stopped(heartbeat)


# --- implementation review, round 1 -----------------------------------------


@pytest.mark.skipif(WINDOWS, reason="a job object does not let descendants escape")
@pytest.mark.parametrize("to_file", [False, True], ids=["memory", "file"])
def test_escaped_process_holding_the_pipe_is_not_a_success(tmp_path: Path, to_file: bool) -> None:
    import signal

    heartbeat, pid_file = tmp_path / "heartbeat", tmp_path / "pid"
    target = tmp_path / "out.json" if to_file else None
    start = time.monotonic()
    try:
        with pytest.raises(Failed) as error:
            _run(tmp_path, "escape", str(heartbeat), str(pid_file), stdout_file=target)
    finally:
        if sys.platform != "win32":  # narrows the platform for mypy (test is POSIX only)
            _wait_for(pid_file)
            os.kill(int(pid_file.read_text(encoding="utf-8")), signal.SIGKILL)
    assert _code(error.value) == "TOOL-OUTPUT-002"
    # One shared 2 s deadline for both readers (not 2 s each).
    assert time.monotonic() - start < 3.5
    assert target is None or not target.exists()


def test_a_file_that_is_not_a_program_does_not_start(tmp_path: Path) -> None:
    tool = tmp_path / ("tool.exe" if WINDOWS else "tool")
    tool.write_bytes(b"\x00\x01not a program")
    tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
    with pytest.raises(Failed) as error:
        run_tool(tool, [], cwd=tmp_path, timeout=5.0)
    assert _code(error.value) == "TOOL-START-001"


def test_marker_scenario_writes_its_marker_when_the_tool_runs(tmp_path: Path) -> None:
    # Control for the test below: a normal run does write the marker.
    marker = tmp_path / "ran"
    assert _run(tmp_path, "marker", str(marker), "0").returncode == 0
    assert marker.read_text(encoding="utf-8") == "ran"


@pytest.mark.skipif(not WINDOWS, reason="job objects exist only on Windows")
@pytest.mark.parametrize("failing", ["AssignProcessToJobObject", "NtResumeProcess"])
def test_failed_job_setup_kills_the_tool_before_it_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    from infra.adapters.tools import _windows

    if sys.platform == "win32":  # narrows the platform for mypy (test is Windows only)
        if failing == "AssignProcessToJobObject":
            monkeypatch.setattr(_windows._kernel32, failing, lambda *_: 0)  # FALSE
        else:
            monkeypatch.setattr(_windows._ntdll, failing, lambda *_: 1)  # non-zero NTSTATUS
    marker = tmp_path / "ran"
    with pytest.raises(Failed) as error:
        # The fake tool writes the marker as its first action, so it proves it never ran.
        _run(tmp_path, "marker", str(marker), "5")
    assert _code(error.value) == "TOOL-START-001"
    time.sleep(0.5)
    assert not marker.exists()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"timeout": float("nan")},
        {"timeout": float("inf")},
        {"timeout": 5.0, "kill_grace": float("nan")},
    ],
    ids=["nan-timeout", "inf-timeout", "nan-grace"],
)
def test_non_finite_times_are_rejected(tmp_path: Path, kwargs: dict[str, float]) -> None:
    with pytest.raises(ValueError, match="finite"):
        run_tool(PYTHON, ["-V"], cwd=tmp_path, **kwargs)  # type: ignore[arg-type]


def test_interrupt_before_supervision_still_kills_the_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from infra.adapters.tools import runner

    def interrupted(*_: object) -> ToolRun:
        time.sleep(1.5)  # let the tool start its grandchild
        raise KeyboardInterrupt

    monkeypatch.setattr(runner, "_supervise", interrupted)
    heartbeat = tmp_path / "heartbeat"
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, "grandchild", str(heartbeat), "30")
    _wait_for(heartbeat)
    _assert_heartbeat_stopped(heartbeat)
