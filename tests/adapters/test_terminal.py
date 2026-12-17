"""The console adapter of approvals (plan Z1.8.3a, D7; acceptance "a confirmation without a
TTY gives exit code 3"; conditions 4 and 5).

The probe ``tests/manual/approval_probe.py`` runs in a subprocess with the real adapter: with
stdin from ``DEVNULL`` or a pipe, or stdout to a file, it ends with exit code 3 and no entry,
within the time limit (no wait for input). On Linux and macOS a pseudo terminal shows the
positive path; the Windows consoles are the human's step.
"""

import importlib
import io
import os
import re
import select
import subprocess
import sys
import time
from pathlib import Path
from typing import IO, Any

import pytest

from infra.adapters.terminal import (
    MAX_DRAIN,
    MAX_LINE,
    OVERLONG,
    ConsoleTerminal,
    console_check,
    is_terminal,
    windows_console,
)
from infra.domain.approval.confirm import matches

PROBE = Path(__file__).resolve().parents[1] / "manual" / "approval_probe.py"
TIMEOUT = 60
_PREFIX = "0123abcd"
_DIGEST = _PREFIX + "0" * 56


class _Stream(io.StringIO):
    """A stream that claims a terminal and a descriptor."""

    def __init__(self, text: str = "", *, tty: bool = True, descriptor: int | None = 7) -> None:
        super().__init__(text)
        self._tty, self._descriptor = tty, descriptor

    def isatty(self) -> bool:
        return self._tty

    def fileno(self) -> int:
        if self._descriptor is None:
            raise io.UnsupportedOperation("fileno")
        return self._descriptor


def _console(stdin_console: bool, stdout_console: bool) -> Any:
    handles = {10: stdin_console, 11: stdout_console}
    return console_check(lambda descriptor: descriptor, lambda handle: handles[handle])


@pytest.mark.parametrize(
    ("stdin_console", "stdout_console", "problem"),
    [
        (True, True, None),
        (False, True, "no-tty"),
        (True, False, "no-tty"),
        (False, False, "no-tty"),
    ],
)
def test_windows_needs_a_console_on_both_streams(
    stdin_console: bool, stdout_console: bool, problem: str | None
) -> None:
    terminal = ConsoleTerminal(
        _Stream(descriptor=10), _Stream(descriptor=11), _console(stdin_console, stdout_console)
    )
    assert terminal.problem() == problem


def _closed() -> _Stream:
    stream = _Stream()
    stream.close()
    return stream


@pytest.mark.parametrize(
    "stream",
    [None, _Stream(tty=False), _Stream(descriptor=None), _closed()],
    ids=["none", "not-a-tty", "no-fileno", "closed"],
)
def test_a_stream_that_is_not_a_terminal(stream: _Stream | None) -> None:
    assert not is_terminal(stream, None)
    assert ConsoleTerminal(stream, _Stream(), None).problem() == "no-tty"
    assert ConsoleTerminal(_Stream(), stream, None).problem() == "no-tty"


def test_a_failed_handle_is_no_console() -> None:
    def no_handle(descriptor: int) -> int:
        raise OSError(9, "bad descriptor")

    check = console_check(no_handle, lambda handle: True)
    assert not check(7)
    assert ConsoleTerminal(_Stream(), _Stream(), check).problem() == "no-tty"


@pytest.mark.skipif(sys.platform != "win32", reason="NUL and GetConsoleMode exist on Windows")
def test_nul_passes_isatty_but_not_the_console_check() -> None:
    """Condition 4: the real check on a stream opened on NUL (F27, F28)."""
    console = windows_console()
    assert console is not None
    with (
        Path(os.devnull).open(encoding="utf-8") as stdin,
        Path(os.devnull).open("w", encoding="utf-8") as out,
    ):
        assert stdin.isatty() and out.isatty()
        assert not console(stdin.fileno()) and not console(out.fileno())
        assert ConsoleTerminal(stdin, out, console).problem() == "no-tty"


def test_windows_console_is_only_on_windows() -> None:
    assert (windows_console() is None) == (sys.platform != "win32")


# --- reading one answer (condition 5) ------------------------------------------------------


def test_an_overlong_line_is_one_answer() -> None:
    long_line = "a" * (MAX_LINE + 100) + "\n"
    out = _Stream()
    terminal = ConsoleTerminal(_Stream(long_line + "next\n"), out, None)
    assert terminal.ask("? ") == OVERLONG
    assert terminal.ask("? ") == "next\n"
    assert terminal.ask("? ") is None
    assert out.getvalue() == "? ? ? "


@pytest.mark.parametrize(
    "line",
    [
        f"{_PREFIX}{' ' * 400}tail-garbage\n",  # the case of the review: prefix, then padding
        f"{_PREFIX}{' ' * (MAX_LINE - len(_PREFIX) + 1)}\n",  # only whitespace past the limit
        f"{' ' * MAX_LINE}{_PREFIX}\n",
    ],
    ids=["prefix-padding-tail", "prefix-padding", "padding-prefix"],
)
def test_an_overlong_line_never_confirms(line: str) -> None:
    """Conditions 5 and 6: a line over the limit is a wrong attempt, whatever it starts with."""
    assert len(line) > MAX_LINE + 1
    # its beginning (the answer before the review r1) or the whole line would pass the check
    assert matches(line[: MAX_LINE + 1], _DIGEST) or matches(line, _DIGEST)
    terminal = ConsoleTerminal(_Stream(line), _Stream(), None)
    answer = terminal.ask("? ")
    assert answer is not None
    assert not matches(answer, _DIGEST)
    assert terminal.ask("? ") is None


def test_a_line_at_the_limit_is_read_whole() -> None:
    line = f"{_PREFIX}{' ' * (MAX_LINE - len(_PREFIX))}\n"
    terminal = ConsoleTerminal(_Stream(line), _Stream(), None)
    assert terminal.ask("? ") == line


def test_an_endless_line_ends_the_input() -> None:
    terminal = ConsoleTerminal(_Stream("a" * (MAX_LINE + MAX_DRAIN + 10)), _Stream(), None)
    assert terminal.ask("? ") is None


# --- the probe in a subprocess --------------------------------------------------------------


def _probe(stdin: int | IO[str], stdout: int | IO[str], *args: str) -> tuple[int, str, float]:
    started = time.monotonic()
    done = subprocess.run(
        [sys.executable, str(PROBE), *args],
        stdin=stdin,
        stdout=stdout,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        timeout=TIMEOUT,
        check=False,
    )
    return done.returncode, done.stderr, time.monotonic() - started


@pytest.mark.parametrize("case", ["devnull", "pipe", "file", "json"])
def test_without_a_terminal_the_probe_gives_exit_code_3(case: str, tmp_path: Path) -> None:
    """Acceptance: a confirmation without a TTY gives exit code 3, no entry, no wait."""
    if case == "file":
        with (tmp_path / "out.txt").open("w", encoding="utf-8") as out:
            code, stderr, _ = _probe(subprocess.DEVNULL, out)
    else:
        stdin = subprocess.DEVNULL if case != "pipe" else subprocess.PIPE
        code, stderr, _ = _probe(stdin, subprocess.PIPE, *(["--json"] if case == "json" else []))
    assert code == 3, stderr
    assert "probe: exit 3, entries 0" in stderr
    # the versions for the record of the human's step 2 (review r1, note 5)
    assert re.search(rf"entries 0, python {sys.version_info.major}\.\d+\.\d+, \S", stderr)
    if sys.platform == "win32":
        assert re.search(r", windows \d+\.\d+\.\d+ ", stderr)
    if case != "json":
        assert "[APPROVAL-TTY-001]" in stderr


@pytest.mark.skipif(sys.platform == "win32", reason="pseudo terminals of Linux and macOS")
@pytest.mark.parametrize(
    ("answers", "code", "entries"),
    [
        (["{prefix}"], 0, 1),
        (["x", "y", "z"], 3, 0),
        (["a" * (MAX_LINE + 40), "x", "{prefix}"], 0, 1),  # an overlong line is one attempt
        (["{prefix}" + " " * (MAX_LINE + 40) + "tail", "x", "y"], 3, 0),  # and never confirms
    ],
    ids=["prefix", "three-wrong", "overlong", "overlong-prefix"],
)
def test_in_a_pseudo_terminal(answers: list[str], code: int, entries: int) -> None:
    pty: Any = importlib.import_module("pty")  # no pty on Windows, also for mypy there
    controller, terminal = pty.openpty()
    process = subprocess.Popen(
        [sys.executable, str(PROBE)], stdin=terminal, stdout=terminal, stderr=subprocess.PIPE
    )
    os.close(terminal)
    output, deadline, pending = b"", time.monotonic() + TIMEOUT, list(answers)
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([controller], [], [], 0.2)
            if not ready:
                if process.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(controller, 4096)
            except OSError:  # EIO: the process closed the terminal
                break
            if not chunk:
                break
            output += chunk
            if pending and output.count(b"to approve: ") > len(answers) - len(pending):
                found = re.search(rb"Document hash: ([0-9a-f]{64})", output)
                assert found is not None
                answer = pending.pop(0).replace("{prefix}", found.group(1)[:8].decode())
                os.write(controller, answer.encode() + b"\n")
        _, stderr = process.communicate(timeout=TIMEOUT)
    finally:
        process.kill()
        os.close(controller)
    assert process.returncode == code, output
    assert f"probe: exit {code}, entries {entries}".encode() in stderr
