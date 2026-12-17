"""Check that the external tools from tools.lock.yaml are installed (plan Z1.1.5).

The checksum comes first: a binary whose sha256 matches the lockfile is the
pinned version, so it is never run, and one that does not match is never run
either (plan Z1.1.12, P6): TOOL-CHECKSUM-001 names what to install instead. A
version probe runs only for a tool without a binary checksum (checkov from PyPI),
after its environment matched the lock, in an empty temporary directory, offline.

checkov comes from PyPI without a binary checksum. Before anything from it runs,
infra.adapters.tools.checkov_env ties the checkov script on PATH to a virtual environment that
matches the hash-pinned lock in the package; any difference is TOOL-ENV-001 (plan
Z1.1.9b). The probe and every later run then start the environment's interpreter with
``-I -m checkov.main`` on every system, never the script (P16).
"""

import hashlib
import json
import os
import re
import sys
import tempfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import JsonValue

from infra import __version__
from infra.adapters.tools import checkov_env
from infra.adapters.tools.lock import (
    Platform,
    ToolEntry,
    ToolName,
    ToolsLock,
    current_platform,
    load_lock,
)
from infra.adapters.tools.runner import ToolRun, resolve_executable, run_tool
from infra.domain.results import Blocked, Failed, Finding, sanitize_text

Status = Literal[
    "ok",
    "missing",
    "unreadable",
    "wrong_environment",
    "wrong_version",
    "wrong_checksum",
    "no_version",
    "runner_error",
]

# Output data in --json (ADR-010), not a module path; unchanged by the Z1.1b.1 move.
_SOURCE = "tools.doctor"
_RULESET_SOURCE = "github.com/terraform-linters/tflint-ruleset-aws"
# Offline and with nothing from the client repository or the user's tflint setup.
_PROBE_ENV = {"TFLINT_DISABLE_VERSION_CHECK": "1", "INFRACOST_SKIP_UPDATE_CHECK": "true"}
# Python tools from PyPI: the module infra runs with the environment's interpreter.
# -I keeps the working directory (a client repository), the script's directory and
# PYTHON* variables out of sys.path; SyntaxWarning is ignored as in checkov's script.
_PYTHON_MODULES = {"checkov": ("-I", "-W", "ignore::SyntaxWarning", "-m", "checkov.main")}


@dataclass(frozen=True, slots=True)
class Launch:
    """How to start a checked tool: run_tool(executable, [*prefix, *args]).

    path is the checked file (for the ruleset the plugin file, which infra never runs).
    """

    path: Path
    executable: Path
    prefix: tuple[str, ...] = ()


Command = Callable[[Launch, Path], tuple[Path, tuple[str, ...]]]
Parser = Callable[[ToolRun], str | None]


@dataclass(frozen=True, slots=True)
class Probe:
    """How to ask a tool for its version: command(launch, empty work dir) and a parser."""

    command: Command
    parse: Parser
    timeout: float = 15.0


@dataclass(frozen=True, slots=True)
class ToolCheck:
    name: str
    expected: str
    found: str | None
    path: Path | None
    status: Status
    finding: Finding | None
    launch: Launch | None = None

    def to_data(self) -> dict[str, JsonValue]:
        return {
            "name": self.name,
            "expected": self.expected,
            "found": self.found,
            "path": None if self.path is None else str(self.path),
            "status": self.status,
        }


def _line_parser(pattern: str) -> Parser:
    """Match one whole output line; the group is a strict MAJOR.MINOR.PATCH version."""
    regex = re.compile(pattern)

    def parse(run: ToolRun) -> str | None:
        for line in run.stdout_text().splitlines():
            if match := regex.fullmatch(line.strip()):
                return match.group(1)
        return None

    return parse


def _parse_tofu(run: ToolRun) -> str | None:
    try:
        data = json.loads(run.stdout_text())
    except ValueError:
        return None
    version = data.get("terraform_version") if isinstance(data, dict) else None
    return version if isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+", version) else None


def _own(*args: str) -> Command:
    return lambda launch, _work: (launch.executable, (*launch.prefix, *args))


def _tflint(launch: Launch, work: Path) -> tuple[Path, tuple[str, ...]]:
    # An explicit empty config: without it tflint falls back to ~/.tflint.hcl, whose
    # plugin_dir would start plugins even with TFLINT_PLUGIN_DIR set (plan review r2).
    return launch.executable, (*launch.prefix, "--config", str(work / ".tflint.hcl"), "--version")


PROBES: Mapping[str, Probe] = {
    "tofu": Probe(_own("version", "-json"), _parse_tofu),
    "tflint": Probe(_tflint, _line_parser(r"TFLint version v?(\d+\.\d+\.\d+)")),
    "conftest": Probe(_own("--version"), _line_parser(r"Conftest: v?(\d+\.\d+\.\d+)")),
    "infracost": Probe(_own("--version"), _line_parser(r"Infracost v?(\d+\.\d+\.\d+)")),
    # checkov starts in 14-20 s (research Z1.1.5, F19); the first start on Windows,
    # while Python compiles its modules, took 103 s (plan Z1.1.5, F45).
    "checkov": Probe(_own("--version"), _line_parser(r"(\d+\.\d+\.\d+)"), timeout=180.0),
}


def _finding(severity: Literal["error", "blocked"], code: str, message: str) -> Finding:
    return Finding(source=_SOURCE, severity=severity, code=code, message=sanitize_text(message))


def plugin_dir() -> Path:
    """tflint's plugin directory: TFLINT_PLUGIN_DIR if set, else ~/.tflint.d/plugins."""
    configured = os.environ.get("TFLINT_PLUGIN_DIR", "")
    return Path(configured) if configured else Path.home() / ".tflint.d" / "plugins"


def _ruleset_path(entry: ToolEntry, platform: Platform) -> Path:
    assert entry.platforms is not None  # noqa: S101 - validated by ToolEntry
    member = entry.platforms[platform].binary.member
    return plugin_dir() / _RULESET_SOURCE / entry.version / member


def _fix(name: str, entry: ToolEntry, platform: Platform) -> str:
    """What to do, for this kind of installation."""
    if entry.install == "pypi":
        scripts = "Scripts" if sys.platform == "win32" else "bin"
        lock = checkov_env.shipped_lock_path()
        return (
            "Run `infra tools install`, or install "
            f"{name} {entry.version} into a new environment from the hash-pinned lock: "
            f"`uv venv <dir> --python 3.14`, then `uv pip install --python <dir> "
            f"--require-hashes --only-binary :all: --no-deps -r {lock}`, and put "
            f"<dir>/{scripts} on PATH (docs/commands/doctor.md)."
        )
    assert entry.platforms is not None  # noqa: S101 - validated by ToolEntry
    archive = entry.platforms[platform].archive
    source = (
        f"Run `infra tools install`, or install {name} {entry.version} from {entry.release}: "
        f"{archive.name} (sha256 {archive.sha256})"
    )
    if entry.install == "tflint-plugin":
        target = plugin_dir() / _RULESET_SOURCE / entry.version
        return f"{source}, and unpack it to {target}."
    executable = entry.platforms[platform].binary.member
    suffix = ".exe" if executable.endswith(".exe") else ""
    return f"{source}, and put it on PATH as {name}{suffix}."


def _find_script(name: str, path_env: str | None = None) -> Path | None:
    """A file named exactly ``name`` (no extension) in the absolute directories of PATH."""
    path = os.environ.get("PATH", "") if path_env is None else path_env
    for entry in path.split(os.pathsep):
        candidate = Path(entry) / name
        if entry and Path(entry).is_absolute() and candidate.is_file():
            return candidate
    return None


def checkov_on_path(path_env: str | None = None) -> Path | None:
    """The checkov on PATH that doctor judges, and `infra tools install` warns about.

    The same order on every call (plan Z1.1.12, P1): checkov.exe or checkov.com on
    Windows, a runnable checkov on POSIX, then on Windows a file named exactly checkov
    (a uv environment's script has no .exe, research Z1.1.12 F8).
    """
    path = resolve_executable("checkov", path_env)
    if path is None and sys.platform == "win32":
        path = _find_script("checkov", path_env)
    return path


def _remove_advice(path: Path, version: str) -> str | None:
    """When infra's own Checkov matches the lock but ``path`` comes first on PATH.

    Then installing again changes nothing: the file on PATH must go (plan Z1.1.12, P3;
    audit 2026-11-11 W2). None when the known location is missing, is the same file, or
    fails or cannot be read itself; the usual fix applies then (review r1, D4). Never
    advises to put the environment's Scripts or bin first: its python would take over
    every `python` of the shell (review r1, W1).
    """
    known = checkov_env.script_in(checkov_env.default_location(version))
    if not known.is_file() or checkov_env.same_path(known, path):
        return None
    try:
        checkov_env.verify(known, _checkov_lock_text())
    except checkov_env.EnvironmentMismatch, ValueError, OSError:
        return None
    files = f"{path} and {path}.cmd" if sys.platform == "win32" and not path.suffix else str(path)
    advice = (
        f"infra's own Checkov in {known.parent.parent} matches the lock, but {path} comes "
        f"first on PATH: remove {files} (for a uv tool: `uv tool uninstall checkov`)"
    )
    if os.name == "nt":  # not sys.platform: mypy would drop the other branch
        return f"{advice}."
    return f"{advice}, then run `infra tools install` to restore its link."


def _checkov_lock_text() -> str:
    """The Checkov lock shipped in the package; tests replace it with a small one."""
    return checkov_env.shipped_lock_text()


def _probe(probe: Probe, launch: Launch) -> tuple[str | None, Finding | None]:
    with tempfile.TemporaryDirectory(prefix="infra-doctor-") as tmp:
        work, plugins = Path(tmp) / "work", Path(tmp) / "plugins"
        work.mkdir()
        plugins.mkdir()
        (work / ".tflint.hcl").write_text("", encoding="utf-8")
        executable, args = probe.command(launch, work)
        env = {
            **_PROBE_ENV,
            "TFLINT_PLUGIN_DIR": str(plugins),
        }  # non-empty: an empty value means unset
        try:
            run = run_tool(executable, args, cwd=work, timeout=probe.timeout, set_env=env)
        except Failed as exc:
            return None, exc.findings[0]
    return probe.parse(run), None


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _check(
    name: ToolName,
    lock: ToolsLock,
    platform: Platform,
    probes: Mapping[str, Probe],
    path_env: str | None = None,
) -> ToolCheck:
    entry = lock.tools[name]
    expected, fix = entry.version, _fix(name, entry, platform)

    def result(
        status: Status,
        found: str | None,
        path: Path | None,
        finding: Finding | None,
        launch: Launch | None = None,
    ) -> ToolCheck:
        return ToolCheck(name, expected, found, path, status, finding, launch)

    def wrong_version(found: str, path: Path) -> ToolCheck:
        message = f"{name}: found version {found}, but infra needs {expected}. {fix}"
        return result(
            "wrong_version", found, path, _finding("blocked", "TOOL-VERSION-001", message)
        )

    if entry.install == "tflint-plugin":
        path: Path | None = _ruleset_path(entry, platform)
        where = "in the tflint plugin directory"
    else:
        path = (
            checkov_on_path(path_env) if name == "checkov" else resolve_executable(name, path_env)
        )
        where = "on PATH"
        if path is None and name == "checkov":
            # Where `infra tools install` builds it, on every system (plan Z1.1.10b, P5).
            known = checkov_env.script_in(checkov_env.default_location(entry.version))
            path = known if known.is_file() else None
            where = f"on PATH or in {known.parent.parent}"
    if path is None or not path.is_file():
        message = f"{name}: not found {where}. {fix}"
        return result("missing", None, path, _finding("error", "TOOL-MISSING-001", message))

    if entry.install == "pypi":
        # Nothing from the environment runs before it matches the lock (plan Z1.1.9b, P12).
        try:
            environment = checkov_env.verify(path, _checkov_lock_text())
        except (checkov_env.EnvironmentMismatch, ValueError) as exc:
            # ValueError: content the check could not interpret is not the lock's either,
            # and one tool's problem must not stop doctor (implementation review r2, W1).
            detail = str(exc) if isinstance(exc, checkov_env.EnvironmentMismatch) else "unreadable"
            advice = _remove_advice(path, entry.version) or fix
            message = f"{name}: the environment of {path} differs from the lock: {detail}. {advice}"
            finding = _finding("blocked", "TOOL-ENV-001", message)
            return result("wrong_environment", None, path, finding)
        except OSError as exc:
            reason = exc.strerror or type(exc).__name__
            message = f"{name}: cannot read {path} or its environment ({reason}). {fix}"
            return result("unreadable", None, path, _finding("error", "TOOL-READ-001", message))
        launch = Launch(path, environment.python, _PYTHON_MODULES[name])
        found, failure = _probe(probes[name], launch)
        if failure is not None:
            return result("runner_error", None, path, failure)
        if found is None:
            message = f"{name}: `{name} --version` did not print a version. {fix}"
            return result("no_version", None, path, _finding("error", "TOOL-VERSION-002", message))
        if found != expected:
            return wrong_version(found, path)
        return result("ok", found, path, None, launch)

    assert entry.platforms is not None  # noqa: S101 - validated by ToolEntry
    try:
        checksum = _sha256(path)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        message = f"{name}: cannot read {path} to check its sha256 ({reason}). {fix}"
        return result("unreadable", None, path, _finding("error", "TOOL-READ-001", message))
    if checksum == entry.platforms[platform].binary.sha256:
        return result("ok", expected, path, None, Launch(path, path))  # the checksum proves it
    # Never run a file that is not the official release, not even for --version (plan
    # Z1.1.12, P6; audit 2026-11-11 D2): the fix names the version, archive and sha256.
    message = (
        f"{name}: the installed file differs from the official {expected} release "
        f"(sha256 mismatch). {fix}"
    )
    return result("wrong_checksum", None, path, _finding("blocked", "TOOL-CHECKSUM-001", message))


def check_tools(
    lock: ToolsLock | None = None,
    names: Iterable[ToolName] | None = None,
    *,
    probes: Mapping[str, Probe] = PROBES,
    path_env: str | None = None,
) -> list[ToolCheck]:
    """Check each tool (sorted by name); one tool's failure never stops the others.

    ``path_env`` replaces the PATH of this process (plan Z1.1.12, review r1, D3).
    """
    lock = lock if lock is not None else load_lock()
    platform = current_platform()  # one global TOOL-PLATFORM-001 for an unsupported host
    names = sorted(names or lock.tools)
    return [_check(name, lock, platform, probes, path_env) for name in names]


_REQUIRED: dict[str, Launch] = {}


def require_tool(
    name: ToolName, *, lock: ToolsLock | None = None, probes: Mapping[str, Probe] = PROBES
) -> Launch:
    """How to start a checked tool: run_tool(launch.executable, [*launch.prefix, *args]).
    For the ruleset, launch.path is the plugin file and must never be run: the tflint wrapper sets
    TFLINT_PLUGIN_DIR to plugin_dir(). Blocked for a wrong version or checksum, Failed
    otherwise. Successes with the shipped lockfile are cached for the process, because
    the checkov probe takes 14-20 s; call it once per infra run."""
    cacheable = lock is None and probes is PROBES
    if cacheable and name in _REQUIRED:
        return _REQUIRED[name]
    (check,) = check_tools(lock, [name], probes=probes)
    if check.status == "ok" and check.launch is not None:
        if cacheable:
            _REQUIRED[name] = check.launch
        return check.launch
    assert check.finding is not None  # noqa: S101 - every non-ok check has a finding
    if check.finding.severity == "blocked":
        raise Blocked(check.finding)
    raise Failed(check.finding)


def clear_cache() -> None:
    """Forget cached require_tool results (tests, or after installing a tool)."""
    _REQUIRED.clear()


def doctor_data(checks: list[ToolCheck]) -> dict[str, JsonValue]:
    return {
        "infra_version": __version__,
        "platform": current_platform(),
        "tools": [check.to_data() for check in checks],
    }


def doctor_text(checks: list[ToolCheck]) -> str:
    rows = [("tool", "expected", "found", "status")] + [
        (c.name, c.expected, c.found or "-", c.status) for c in checks
    ]
    widths = [max(len(row[i]) for row in rows) for i in range(3)]
    return "".join(
        "  ".join(cell.ljust(width) for cell, width in zip(row[:3], widths, strict=True))
        + f"  {row[3]}\n"
        for row in rows
    )
