"""Run external tools (tofu, tflint, checkov, conftest, infracost) behind a trust boundary.

- The child sees only an allow-listed environment plus what the wrapper names.
- Only absolute paths to real executables run; ``.bat``/``.cmd`` never do.
- stdin is closed unless the wrapper passes ``stdin_data``; stdout and stderr are
  always captured and never logged.
- A timeout, an output limit or Ctrl+C kill the whole process tree.

The runner does not interpret exit codes: ``ToolRun.returncode`` belongs to the
wrapper, and it never becomes infra's own exit code (ADR-010). The runner's own
failures raise ``Failed`` with a ``TOOL-...`` code.
"""

import contextlib
import math
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, BinaryIO

from infra.domain.results import Failed, Finding, sanitize_text

# Inherited from infra's own environment: what tools need to start, log in
# (home directories) and reach the network. Nothing else gets through.
BASE_ENV: tuple[str, ...] = (
    "PATH",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "HOMEDRIVE",
    "HOMEPATH",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",  # containers/auth.json: the credentials of a registry of modules
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)

# Set last, after the wrapper's values; a wrapper cannot override them.
ALWAYS_SET: dict[str, str] = {
    "TF_IN_AUTOMATION": "1",
    "TF_INPUT": "0",
    "CHECKPOINT_DISABLE": "1",
}

# Change results, log credentials or send data out without a trace in the arguments.
_FORBIDDEN_PREFIXES = ("TF_LOG", "TF_CLI_ARGS", "TF_VAR_", "CKV_", "BC_", "PRISMA_")
_FORBIDDEN_NAMES = frozenset(
    {
        "TF_WORKSPACE",
        "TF_DATA_DIR",
        "TF_REATTACH_PROVIDERS",
        "TF_TEMP_LOG_PATH",
        "TOFU_CPU_PROFILE",
        "GODEBUG",
        "TFLINT_LOG",
        *ALWAYS_SET,
    }
)
# Allowed only as explicit values from a wrapper, never inherited from the shell.
_SET_ONLY = frozenset({"TF_ENCRYPTION", "TF_CLI_CONFIG_FILE"})

_READ_CHUNK = 1 << 16
_POLL = 0.1
_JOIN_AFTER_KILL = 2.0
# killpg attempts on BSD and macOS, _POLL apart, while zombies block the group.
_KILLPG_TRIES = 5
# Output data in --json (ADR-010), not a module path; unchanged by the Z1.1b.1 move.
_SOURCE = "tools.runner"
_INSTALL_HINT = "Install the tool and point infra at its absolute path (see `infra doctor`)."


def _key(name: str) -> str:
    # Windows environment names are case-insensitive.
    return name.upper() if sys.platform == "win32" else name


def _forbidden(name: str) -> bool:
    key = _key(name)
    return key in {_key(n) for n in _FORBIDDEN_NAMES} or key.startswith(
        tuple(_key(p) for p in _FORBIDDEN_PREFIXES)
    )


def _put(env: dict[str, str], name: str, value: str) -> None:
    for existing in [n for n in env if _key(n) == _key(name)]:
        del env[existing]
    env[name] = value


def build_env(
    inherit: Iterable[str] = (),
    set_env: Mapping[str, str] | None = None,
    base_env: Iterable[str] = BASE_ENV,
) -> dict[str, str]:
    """Build the child environment: base, then ``inherit``, then ``set_env``, then ALWAYS_SET.

    ``base_env`` replaces ``BASE_ENV`` for a narrower list, e.g. ``AWS_STAGE_ENV`` without
    the CA and proxy variables (plan Z1.2.4, D3). It only narrows: a name outside
    ``BASE_ENV`` is an error, so it never lets a forbidden name through.
    """
    base_env = list(base_env)
    inherit = list(inherit)
    values = dict(set_env or {})
    base = {_key(n) for n in BASE_ENV}
    for name in base_env:
        if _key(name) not in base:
            msg = f"environment variable {name!r} is not in BASE_ENV; base_env only narrows it"
            raise ValueError(msg)
    set_only = {_key(n) for n in _SET_ONLY}
    for name in inherit:
        if _forbidden(name) or _key(name) in set_only:
            msg = f"environment variable {name!r} must not be inherited"
            raise ValueError(msg)
    for name, value in values.items():
        if _forbidden(name):
            msg = f"environment variable {name!r} must not be set for a tool"
            raise ValueError(msg)
        if "\0" in name or "\0" in value or "=" in name or not name:
            msg = f"environment variable {name!r} has an empty name, '=' or a NUL character"
            raise ValueError(msg)
    wanted = {_key(n) for n in (*base_env, *inherit)}
    env = {name: value for name, value in os.environ.items() if _key(name) in wanted}
    for name, value in values.items():
        _put(env, name, value)
    for name, value in ALWAYS_SET.items():
        _put(env, name, value)
    return env


def resolve_executable(name: str, path_env: str | None = None) -> Path | None:
    """Find ``name`` in the absolute directories of PATH; never in the current directory.

    ``path_env`` replaces the PATH of this process, so `infra tools install` and doctor
    can judge the PATH a run was given (plan Z1.1.12, P1).
    """
    if not name or name in {".", ".."} or any(sep in name for sep in ("/", "\\")):
        return None
    if sys.platform == "win32":
        suffixes = (".exe", ".com")
        names = [name] if name.lower().endswith(suffixes) else [name + s for s in suffixes]
    else:
        names = [name]
    path = os.environ.get("PATH", "") if path_env is None else path_env
    for entry in path.split(os.pathsep):
        directory = Path(entry)
        if not entry or not directory.is_absolute():
            continue
        for candidate in (directory / n for n in names):
            if candidate.is_file() and (sys.platform == "win32" or os.access(candidate, os.X_OK)):
                return candidate
    return None


@dataclass(frozen=True, slots=True)
class ToolRun:
    """The outcome of a tool that ran to the end. Bytes only; never serialized."""

    executable: Path
    args: tuple[str, ...]
    returncode: int
    stdout: bytes
    stderr: bytes
    stderr_truncated: bool
    stdout_file: Path | None

    def stdout_text(self) -> str:
        return _decode(self.stdout)

    def stderr_text(self) -> str:
        return _decode(self.stderr)


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace").replace("\r\n", "\n")


def _tool_finding(code: str, message: str) -> Finding:
    return Finding(source=_SOURCE, severity="error", code=code, message=message)


def _check_executable(executable: object) -> Path:
    if not isinstance(executable, str | os.PathLike):
        msg = f"executable must be a path, not {type(executable).__name__}"
        raise TypeError(msg)
    path = Path(executable)
    label = sanitize_text(path.name or "tool")
    if not path.is_absolute():
        raise Failed(
            _tool_finding("TOOL-PATH-001", f"{label}: not an absolute path. {_INSTALL_HINT}")
        )
    if path.suffix.lower() in {".bat", ".cmd"}:
        raise Failed(
            _tool_finding("TOOL-PATH-001", f"{label}: batch files are not run. {_INSTALL_HINT}")
        )
    if not path.exists():
        raise Failed(_tool_finding("TOOL-MISSING-001", f"{label}: not found. {_INSTALL_HINT}"))
    if not path.is_file() or (not sys.platform == "win32" and not os.access(path, os.X_OK)):
        raise Failed(
            _tool_finding("TOOL-PATH-001", f"{label}: not an executable file. {_INSTALL_HINT}")
        )
    return path


def _check_args(args: object) -> tuple[str, ...]:
    if isinstance(args, str | bytes) or not isinstance(args, Sequence):
        msg = "args must be a sequence of arguments, not a single string"
        raise TypeError(msg)
    checked: list[str] = []
    for arg in args:
        text: object = os.fspath(arg) if isinstance(arg, os.PathLike) else arg
        if not isinstance(text, str):
            msg = f"argument of type {type(text).__name__} is not a text string or path"
            raise TypeError(msg)
        if "\0" in text:
            msg = "argument contains a NUL character"
            raise ValueError(msg)
        checked.append(text)
    return tuple(checked)


def _check_call(cwd: Path, timeout: float, limits: Iterable[float]) -> Path:
    cwd = Path(cwd)
    if not cwd.is_absolute() or not cwd.is_dir():
        msg = "cwd must be an existing absolute directory"
        raise ValueError(msg)
    # NaN compares false with everything and inf removes the limit; both are rejected.
    values = (timeout, *limits)
    if not all(math.isfinite(value) and value > 0 for value in values):
        msg = "timeout, limits and kill_grace must be finite and positive"
        raise ValueError(msg)
    return cwd


def _open_output_file(path: Path) -> BinaryIO:
    """Create ``path`` for the tool's stdout: never overwrite, owner-only on POSIX."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError as exc:
        msg = "stdout_file already exists; the runner never overwrites a file"
        raise ValueError(msg) from exc
    except FileNotFoundError as exc:
        msg = "the directory of stdout_file does not exist"
        raise ValueError(msg) from exc
    return os.fdopen(fd, "wb")


class _Reader(threading.Thread):
    """Drain one pipe into memory (with a limit or a tail) or into a file (with a limit)."""

    def __init__(
        self, stream: IO[bytes], limit: int, *, tail: bool, sink: BinaryIO | None = None
    ) -> None:
        # daemon: a descendant that escaped and holds the pipe must not block exit.
        super().__init__(daemon=True)
        self._stream = stream
        self._limit = limit
        self._tail = tail
        self._sink = sink
        self.data = bytearray()
        self.total = 0
        self.truncated = False
        self.exceeded = threading.Event()

    def run(self) -> None:
        try:
            self._drain()
        finally:
            # Closed here, even when the pipe ends long after run_tool returned
            # (a process outside the tree held it).
            with contextlib.suppress(OSError):
                self._stream.close()

    def _drain(self) -> None:
        with contextlib.suppress(OSError, ValueError):
            while chunk := self._stream.read1(_READ_CHUNK):  # type: ignore[attr-defined]
                self.total += len(chunk)
                if self._sink is not None:
                    if self.total > self._limit:
                        self.exceeded.set()
                        return
                    self._sink.write(chunk)
                elif self._tail:
                    self.data += chunk
                    if len(self.data) > self._limit:
                        del self.data[: len(self.data) - self._limit]
                        self.truncated = True
                else:
                    if self.total > self._limit:
                        self.exceeded.set()
                        return
                    self.data += chunk


class _Tree:
    """The tool and every process it starts."""

    def __init__(self, cmd: Sequence[str], **popen_kwargs: Any) -> None:
        self._job: int | None = None
        # True once _supervise owns the pipes (its finally closes them).
        self.guarded = False
        if sys.platform == "win32":
            from infra.adapters.tools import _windows

            self.proc, self._job = _windows.start_in_job(cmd, **popen_kwargs)
        else:
            # A new session makes the tool the leader of its own process group.
            self.proc = subprocess.Popen(cmd, start_new_session=True, **popen_kwargs)

    def interrupt(self) -> None:
        """Ask the tree to stop (SIGTERM / CTRL_BREAK_EVENT); best effort."""
        with contextlib.suppress(OSError):
            if sys.platform == "win32":
                self.proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                os.killpg(self.proc.pid, signal.SIGTERM)

    def kill(self) -> None:
        """Kill the whole tree, including descendants of a tool that already exited."""
        if sys.platform == "win32":
            from infra.adapters.tools import _windows

            if self._job is not None:
                _windows.terminate_job(self._job)
        else:
            for _ in range(_KILLPG_TRIES):
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except PermissionError:
                    # BSD and macOS: EPERM, and no process signalled, when any group
                    # member fails the check, e.g. an unreaped zombie. Kill and reap the
                    # leader: its zombie children then pass to init, which reaps them.
                    with contextlib.suppress(OSError):
                        self.proc.kill()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        self.proc.wait(timeout=_POLL)
                    # wait returns at once for a reaped leader; give init time to reap.
                    time.sleep(_POLL)
                    continue
                except ProcessLookupError:
                    pass
                break
        with contextlib.suppress(OSError):
            self.proc.kill()

    def close(self) -> None:
        if sys.platform == "win32" and self._job is not None:
            from infra.adapters.tools import _windows

            _windows.close_job(self._job)
            self._job = None


def _wait_interruptibly(proc: subprocess.Popen[bytes], until: float) -> bool:
    """Wait for ``proc`` until the monotonic deadline; True if it exited."""
    while time.monotonic() < until:
        try:
            proc.wait(timeout=_POLL)
        except subprocess.TimeoutExpired:
            continue
        return True
    return False


def run_tool(
    executable: Path | str,
    args: Sequence[str | os.PathLike[str]],
    *,
    cwd: Path,
    timeout: float,
    inherit: Iterable[str] = (),
    set_env: Mapping[str, str] | None = None,
    stdout_file: Path | None = None,
    stdout_limit: int = 64 * 2**20,
    stdout_file_limit: int = 2**30,
    stderr_limit: int = 2**20,
    kill_grace: float = 5.0,
    stdin_data: bytes | None = None,
    base_env: Iterable[str] = BASE_ENV,
) -> ToolRun:
    """Run a tool to completion or stop its whole process tree; see the module docstring."""
    path = _check_executable(executable)
    argv = _check_args(args)
    cwd = _check_call(cwd, timeout, (stdout_limit, stdout_file_limit, stderr_limit, kill_grace))
    env = build_env(inherit, set_env, base_env)
    sink = _open_output_file(stdout_file) if stdout_file is not None else None
    label = sanitize_text(path.name)
    completed = False
    try:
        try:
            tree = _Tree(
                [str(path), *argv],
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL if stdin_data is None else subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError as exc:
            raise Failed(
                _tool_finding(
                    "TOOL-START-001",
                    f"{label}: could not be started. "
                    "Check the file permissions and the platform of the binary.",
                )
            ) from exc
        if stdin_data is not None:
            _feed(tree.proc.stdin, stdin_data)
        try:
            run = _supervise(
                tree,
                path,
                argv,
                sink,
                stdout_file,
                stdout_limit,
                stdout_file_limit,
                stderr_limit,
                timeout,
                kill_grace,
                label,
            )
        except BaseException:
            # Covers Ctrl+C after the start but before _supervise guards the tree.
            tree.kill()
            if not tree.guarded:
                with contextlib.suppress(OSError):
                    tree.proc.wait(timeout=_JOIN_AFTER_KILL)
                for pipe in (tree.proc.stdout, tree.proc.stderr):
                    if pipe is not None:
                        pipe.close()
            tree.close()
            raise
        completed = True
        return run
    finally:
        if sink is not None:
            sink.close()
            if not completed and stdout_file is not None:
                # A partial output (e.g. part of a decrypted state) never stays on disk.
                with contextlib.suppress(OSError):
                    stdout_file.unlink()


def _feed(pipe: IO[bytes] | None, data: bytes) -> None:
    """Write ``data`` to the tool's stdin and close it, without blocking the supervisor."""
    if pipe is None:  # set by Popen(stdin=PIPE)
        msg = "the tool's stdin pipe is missing"
        raise RuntimeError(msg)

    def write() -> None:
        # A tool that exits or is killed before reading everything closes the pipe.
        with contextlib.suppress(OSError), pipe:
            pipe.write(data)

    threading.Thread(target=write, name="tool-stdin", daemon=True).start()


def _supervise(
    tree: _Tree,
    path: Path,
    argv: tuple[str, ...],
    sink: BinaryIO | None,
    stdout_file: Path | None,
    stdout_limit: int,
    stdout_file_limit: int,
    stderr_limit: int,
    timeout: float,
    kill_grace: float,
    label: str,
) -> ToolRun:
    proc = tree.proc
    if proc.stdout is None or proc.stderr is None:  # set by Popen(stdout=PIPE, stderr=PIPE)
        msg = "the tool's output pipes are missing"
        raise RuntimeError(msg)
    out = _Reader(proc.stdout, stdout_file_limit if sink else stdout_limit, tail=False, sink=sink)
    err = _Reader(proc.stderr, stderr_limit, tail=True)
    reason: str | None = None
    try:
        tree.guarded = True
        out.start()
        err.start()
        deadline = time.monotonic() + timeout
        try:
            while True:
                if _wait_interruptibly(proc, min(deadline, time.monotonic() + _POLL)):
                    break
                if out.exceeded.is_set():
                    reason = "output"
                    break
                if time.monotonic() >= deadline:
                    reason = "timeout"
                    tree.interrupt()
                    _wait_interruptibly(proc, time.monotonic() + kill_grace)
                    break
        except KeyboardInterrupt:
            tree.interrupt()
            # A second Ctrl+C here ends the grace period at once; finally kills the tree.
            _wait_interruptibly(proc, time.monotonic() + kill_grace)
            raise
    finally:
        # Always: descendants of a finished tool, a timeout, an interrupt or an error.
        tree.kill()
        with contextlib.suppress(OSError):
            proc.wait(timeout=_JOIN_AFTER_KILL)
        # One deadline for both readers, so an escaped process costs 2 s, not 4.
        join_until = time.monotonic() + _JOIN_AFTER_KILL
        for reader, pipe in ((out, proc.stdout), (err, proc.stderr)):
            if reader.ident is None:
                pipe.close()  # never started; a started reader closes its own pipe
            else:
                # A reader still blocked on a pipe held by an escaped process keeps it.
                reader.join(max(0.0, join_until - time.monotonic()))
        tree.close()
    if reason == "timeout":
        raise Failed(
            _tool_finding(
                "TOOL-TIMEOUT-001",
                f"{label}: did not finish in time and was stopped. "
                "Re-run; if it keeps happening, check network access or the tool's logs.",
            )
        )
    if reason == "output" or out.exceeded.is_set():
        raise Failed(
            _tool_finding(
                "TOOL-OUTPUT-001",
                f"{label}: produced more output than expected and was stopped. "
                "Report it with the command used.",
            )
        )
    if out.is_alive() or err.is_alive():
        # A process that left the tree (e.g. setsid on POSIX) still holds the pipe,
        # so what was read may be cut short: never report it as a complete result.
        raise Failed(
            _tool_finding(
                "TOOL-OUTPUT-002",
                f"{label}: its output may be incomplete because a process it started "
                "is still running outside its process tree. Stop that process and re-run.",
            )
        )
    return ToolRun(
        executable=path,
        args=argv,
        returncode=proc.returncode,
        stdout=b"" if sink is not None else bytes(out.data),
        stderr=bytes(err.data),
        stderr_truncated=err.truncated,
        stdout_file=stdout_file,
    )
