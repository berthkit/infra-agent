"""A fake external tool for the runner tests. Usage: fake_tool.py <scenario> [args...].

Scenarios:
    exit CODE                 exit with CODE
    sleep SECONDS             sleep, then exit 0
    grandchild HEARTBEAT S    start a grandchild that inherits stdout and touches
                              HEARTBEAT every 0.1 s, then sleep S
    stdout BYTES / stderr BYTES / both BYTES
                              write BYTES bytes to the stream(s), then exit 0
    echo TEXT                 print TEXT and a newline
    env                       print the environment as JSON
    stdin                     print how many bytes stdin delivered
    crlf                      print UTF-8 text with CRLF and one invalid byte
    marker MARKER S           write MARKER as soon as it starts, then sleep S
    term-marker MARKER S      on SIGTERM/SIGBREAK write MARKER and exit 0; else sleep S
    ignore-term HEARTBEAT S   ignore SIGTERM/SIGBREAK, start a heartbeat grandchild, sleep S
    escape HEARTBEAT PIDFILE  POSIX: start a heartbeat in a new session that keeps stdout, exit 0
    flood HEARTBEAT           start a heartbeat grandchild, wait for it, then write stdout forever
    heartbeat HEARTBEAT       touch HEARTBEAT every 0.1 s in this process, until killed
    late-death HEARTBEAT S    write HEARTBEAT once, wait S, empty it and exit 0: a heartbeat whose
                              last write was cut short by its death (plan Z1.1.16, D2)
"""

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import NoReturn

_CHUNK = b"x" * (1 << 16)

_HEARTBEAT = (
    "import pathlib, sys, time\n"
    "path = pathlib.Path(sys.argv[1])\n"
    "while True:\n"
    "    path.write_text(str(time.monotonic()), encoding='utf-8')\n"
    "    time.sleep(0.1)\n"
)


def _beat(path: Path) -> NoReturn:
    while True:
        path.write_text(str(time.monotonic()), encoding="utf-8")
        time.sleep(0.1)


def _write(stream: int, size: int) -> None:
    out = os.fdopen(stream, "wb", closefd=False)
    while size > 0:
        part = _CHUNK[: min(size, len(_CHUNK))]
        out.write(part)
        size -= len(part)
    out.flush()


def _start_heartbeat(path: str) -> None:
    # Inherits stdout and stderr, like a provider plugin started by a tool.
    subprocess.Popen([sys.executable, "-I", "-c", _HEARTBEAT, path])


def _termination_signals() -> list[int]:
    # if/else (not an early return) lets mypy skip the other platform's branch.
    signals: list[int]
    if sys.platform == "win32":
        signals = [signal.SIGBREAK]
    else:
        signals = [signal.SIGTERM]
    return signals


def main(argv: list[str]) -> int:
    scenario, args = argv[0], argv[1:]
    if scenario == "exit":
        return int(args[0])
    if scenario == "sleep":
        time.sleep(float(args[0]))
        return 0
    if scenario == "grandchild":
        _start_heartbeat(args[0])
        time.sleep(float(args[1]))
        return 0
    if scenario in {"stdout", "stderr", "both"}:
        size = int(args[0])
        if scenario in {"stdout", "both"}:
            _write(1, size)
        if scenario in {"stderr", "both"}:
            _write(2, size)
        return 0
    if scenario == "echo":
        print(args[0])
        return 0
    if scenario == "env":
        sys.stdout.write(json.dumps(dict(os.environ), sort_keys=True))
        return 0
    if scenario == "stdin":
        sys.stdout.write(str(len(sys.stdin.buffer.read())))
        return 0
    if scenario == "crlf":
        os.write(1, "zażółć\r\n".encode() + b"\xff\r\n")
        return 0
    if scenario == "marker":
        Path(args[0]).write_text("ran", encoding="utf-8")
        time.sleep(float(args[1]))
        return 0
    if scenario == "term-marker":
        marker = Path(args[0])

        def on_term(_signum: int, _frame: object) -> None:
            marker.write_text("graceful", encoding="utf-8")
            sys.exit(0)

        for sig in _termination_signals():
            signal.signal(sig, on_term)
        # Short naps: on Windows a SIGBREAK handler runs only after time.sleep() returns
        # (research Z1.1.13, F13), so one long sleep would outlast the runner's grace.
        deadline = time.monotonic() + float(args[1])
        while time.monotonic() < deadline:
            time.sleep(0.05)
        return 0
    if scenario == "escape":
        # POSIX: a descendant that leaves the tool's session but keeps its stdout.
        heartbeat, pid_file = args
        child = subprocess.Popen(
            [sys.executable, "-I", "-c", _HEARTBEAT, heartbeat], start_new_session=True
        )
        Path(pid_file).write_text(str(child.pid), encoding="utf-8")
        sys.stdout.write("head:")
        sys.stdout.flush()
        return 0
    if scenario == "flood":
        _start_heartbeat(args[0])
        deadline = time.monotonic() + 10
        while not Path(args[0]).exists() and time.monotonic() < deadline:
            time.sleep(0.05)  # the grandchild must be alive before the limit trips
        while True:
            os.write(1, _CHUNK)
    if scenario == "ignore-term":
        for sig in _termination_signals():
            signal.signal(sig, signal.SIG_IGN)
        _start_heartbeat(args[0])
        time.sleep(float(args[1]))
        return 0
    if scenario == "heartbeat":
        _beat(Path(args[0]))
    if scenario == "late-death":
        # write_text truncates before it writes, so a heartbeat killed between the two
        # leaves an empty file; here that happens after the test's first read.
        beat = Path(args[0])
        beat.write_text(str(time.monotonic()), encoding="utf-8")
        time.sleep(float(args[1]))
        beat.write_text("", encoding="utf-8")
        return 0
    msg = f"unknown scenario {scenario!r}"
    raise SystemExit(msg)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
