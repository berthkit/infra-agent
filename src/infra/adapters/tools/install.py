"""``infra tools install``: the tools of tools.lock.yaml on this host, all or nothing.

Plan Z1.1.10b. Two stages:

1. prepare: every archive tool whose installed file lacks the lock's sha256 is
   downloaded, checked twice (archive, then the binary taken out of it in memory) and
   written to a temporary file next to its target. Checkov is built last, in place in
   infra's data directory (uv writes absolute paths into the environment, so it cannot
   be moved), and must pass checkov_env.verify. An older Checkov environment there that
   does not verify is moved aside first;
2. commit: every temporary file replaces its target (``os.replace``), the old Checkov
   environment and other Checkov versions go, and on POSIX ``<bin-dir>/checkov`` links
   to the environment's script.

The first failure in stage 1 ends the run: the temporary files, a new Checkov
environment and empty directories this run created are removed, and an environment moved
aside comes back. Nothing downloaded runs before it is checked; doctor runs only after a
successful commit, so its "missing tool" errors never hide a blocked checksum.
"""

import contextlib
import hashlib
import os
import re
import secrets
import shutil
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import JsonValue

from infra.adapters.tools import checkov_env, doctor
from infra.adapters.tools._fetch import (
    RULESET_DIR,
    TEMP_MARK,
    Download,
    FetchError,
    fetch,
    target_path,
    write_temp,
)
from infra.adapters.tools.lock import (
    TOOL_NAMES,
    Platform,
    ToolName,
    ToolsLock,
    current_platform,
    load_lock,
)
from infra.adapters.tools.runner import ToolRun, resolve_executable, run_tool
from infra.domain.results import Failed, Finding, Severity, sanitize_text

# The uv versions infra supports; equal to [tool.uv] required-version (a test checks it).
UV_REQUIRED_VERSION = ">=0.13.7,<0.14"
_UV_TIMEOUT = 600.0
_STALE_SECONDS = 3600.0
_LOCK_FILE = ".infra-install.lock"
# Output data in --json (ADR-010), not a module path; unchanged by the Z1.1b.1 move.
_SOURCE = "tools.install"
_VERSION = re.compile(r"uv (\d+)\.(\d+)\.(\d+)")
_BOUND = re.compile(r"(>=|<)(\d+(?:\.\d+)*)")

Action = Literal["installed", "already_ok"]
Uv = Callable[[Sequence[str]], ToolRun]


@dataclass(frozen=True, slots=True)
class ToolAction:
    name: ToolName
    version: str
    path: Path
    action: Action


@dataclass
class InstallResult:
    platform: Platform
    bin_dir: Path
    actions: list[ToolAction] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    doctor: list[doctor.ToolCheck] | None = None

    def data(self) -> dict[str, JsonValue]:
        tools: list[JsonValue] = [
            {"name": a.name, "version": a.version, "path": str(a.path), "action": a.action}
            for a in sorted(self.actions, key=lambda a: a.name)
        ]
        checks = None if self.doctor is None else doctor.doctor_data(self.doctor)["tools"]
        return {
            "platform": self.platform,
            "bin_dir": str(self.bin_dir),
            "tools": tools,
            "doctor": checks,
        }

    def text(self) -> str:
        lines = [f"{a.name:<20} {a.version:<10} {a.action:<11} {a.path}" for a in self.actions]
        if self.doctor is not None:
            lines += ["", doctor.doctor_text(self.doctor).rstrip("\n")]
        return "\n".join(lines) + "\n" if lines else ""


class _Stop(Exception):
    def __init__(self, finding: Finding) -> None:
        super().__init__(finding.message)
        self.finding = finding


def _finding(severity: Severity, code: str, message: str) -> Finding:
    return Finding(source=_SOURCE, severity=severity, code=code, message=sanitize_text(message))


def _stop(severity: Severity, code: str, message: str) -> _Stop:
    return _Stop(_finding(severity, code, message))


def _fetch_failure(exc: FetchError) -> _Stop:
    if exc.kind == "checksum":
        return _stop(
            "blocked",
            "TOOL-CHECKSUM-002",
            f"{exc}. Nothing was installed. Do not retry or install it by hand: the release "
            "may have been replaced; report it and check the lock with the generator's --check.",
        )
    if exc.kind == "download":
        return _stop(
            "error",
            "TOOL-DOWNLOAD-001",
            f"{exc}. Nothing was installed. Check the network and HTTPS_PROXY, then run "
            "`infra tools install` again.",
        )
    return _stop("error", "TOOL-INSTALL-001", f"{exc}. Nothing was installed.")


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def uv_version_ok(version: tuple[int, ...], spec: str = UV_REQUIRED_VERSION) -> bool:
    """Whether a uv version meets a ``>=a.b.c,<d.e`` specifier."""
    for operator, bound in _BOUND.findall(spec):
        limit = _version_tuple(bound)
        padded = version[: len(limit)]
        if operator == ">=" and version < limit:
            return False
        if operator == "<" and padded >= limit:
            return False
    return True


def uv_message(run: ToolRun) -> str:
    """uv's error: and cause: lines (P14); otherwise its last non-empty line."""
    lines = [line.strip() for line in run.stderr_text().splitlines() if line.strip()]
    chosen = [line for line in lines if line.startswith(("error:", "cause:"))][:3]
    return "; ".join(chosen or lines[-1:] or ["no output"])


def _hash_mismatch(run: ToolRun) -> bool:
    return any(
        line.strip().startswith("cause:") and "Hash mismatch for" in line
        for line in run.stderr_text().splitlines()
    )


def _real_uv(cwd: Path) -> Uv:
    uv = resolve_executable("uv")
    if uv is None:
        raise _stop(
            "error",
            "TOOL-INSTALL-001",
            "uv is not on PATH; install uv (README.md, Requirements) and run again.",
        )

    def run(args: Sequence[str]) -> ToolRun:
        try:
            # XDG_DATA_HOME: uv keeps its managed Pythons where the user's uv does (P9).
            return run_tool(
                uv, list(args), cwd=cwd, timeout=_UV_TIMEOUT, inherit=("XDG_DATA_HOME",)
            )
        except Failed as exc:  # uv could not start or ran out of time (r1 U6)
            message = f"uv could not run: {exc.findings[0].message}. Nothing was installed."
            raise _stop("error", "TOOL-INSTALL-001", message) from None

    return run


def _os_failure(exc: OSError) -> _Stop:
    """A file system error before the commit (implementation review r1, U2)."""
    where = f" {exc.filename}" if exc.filename else ""
    message = (
        f"cannot prepare the installation:{where} ({exc.strerror or type(exc).__name__}). "
        "Close any program using it, check the directory's permissions and run again. "
        "Nothing was installed."
    )
    return _stop("error", "TOOL-INSTALL-001", message)


def _path_command(directory: Path) -> str:
    """How to put ``directory`` on PATH in the current shell (r1 U6)."""
    if os.name == "nt":  # not sys.platform: mypy would drop the other branch
        return f'$env:Path = "{directory};" + $env:Path'
    return f'export PATH="{directory}:$PATH"'


def _on_path(directory: Path, path_env: str) -> bool:
    # Literal paths, not resolved ones: PATH names directories, symlinks included.
    wanted = os.path.normcase(str(directory.absolute()))
    return any(
        os.path.normcase(str(Path(entry).absolute())) == wanted
        for entry in path_env.split(os.pathsep)
        if entry
    )


class _Run:
    """One installation; the fields are what the cleanup must undo."""

    def __init__(
        self,
        lock: ToolsLock,
        platform: Platform,
        bin_dir: Path,
        plugin_dir: Path,
        data_dir: Path,
        download: Download | None,
        uv: Uv | None,
    ) -> None:
        self.lock, self.platform = lock, platform
        self.bin_dir, self.plugin_dir, self.data_dir = bin_dir, plugin_dir, data_dir
        self.download, self.uv = download, uv
        self.created_dirs: list[Path] = []
        self.staged: list[tuple[Path, Path]] = []
        self.new_checkov: Path | None = None
        self.aside: tuple[Path, Path] | None = None  # (moved to, original place)
        self.lock_file: Path | None = None
        self.warnings: list[Finding] = []
        self.warned: list[Path] = []  # one TOOL-INSTALL-003 per file (plan Z1.1.12, P4)

    # --- helpers ----------------------------------------------------------------

    def ensure_dir(self, path: Path) -> None:
        missing = []
        current = path
        while not current.exists():
            missing.append(current)
            current = current.parent
        for directory in reversed(missing):
            directory.mkdir()
            self.created_dirs.append(directory)

    def acquire(self) -> None:
        self.ensure_dir(self.data_dir)
        lock_file = self.data_dir / _LOCK_FILE
        try:
            descriptor = os.open(lock_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise _stop(
                "error",
                "TOOL-INSTALL-001",
                f"another `infra tools install` holds {lock_file}; wait for it, or delete the "
                "file if none is running.",
            ) from None
        os.close(descriptor)
        self.lock_file = lock_file

    def clean_stale(self, names: Sequence[str]) -> None:
        """Leftovers of a killed run, older than an hour: only our names, never a link.

        Best effort: a leftover has a random name and blocks nothing, so one that cannot
        be removed stays for a later run instead of stopping this one (r1 U2).
        """
        pattern = re.compile(
            r"\.(?:"
            + "|".join(re.escape(n) for n in names)
            + r")(?:\.exe)?"
            + re.escape(TEMP_MARK)
            + r"[0-9a-f]{16}"
            + r"|\.checkov-[0-9.]+\.infra-old-[0-9a-f]{16}"
        )
        now = time.time()
        directories = [self.bin_dir, self.data_dir, self.plugin_dir / RULESET_DIR]
        directories += [p for p in (self.plugin_dir / RULESET_DIR).glob("*") if p.is_dir()]
        for directory in directories:
            # Set before the suppress: never unbound, never a previous directory's (r2 U1).
            entries: list[Path] = []
            with contextlib.suppress(OSError):
                entries = list(directory.iterdir()) if directory.is_dir() else []
            for entry in entries:
                with contextlib.suppress(OSError):
                    if not pattern.fullmatch(entry.name) or entry.is_symlink():
                        continue
                    if now - entry.lstat().st_mtime < _STALE_SECONDS:
                        continue
                    if entry.is_dir():
                        shutil.rmtree(entry)
                    elif entry.is_file():
                        entry.unlink()

    # --- stage 1 --------------------------------------------------------------------

    def stage_archive(self, name: ToolName) -> ToolAction:
        entry = self.lock.tools[name]
        target = target_path(name, entry, self.platform, self.bin_dir, self.plugin_dir)
        assert entry.platforms is not None  # noqa: S101 - archive tools have platforms
        pinned = entry.platforms[self.platform].binary.sha256
        if target.is_file() and _sha256(target) == pinned:
            return ToolAction(name, entry.version, target, "already_ok")
        try:
            binary = fetch(name, entry, self.platform, download=self.download)
        except FetchError as exc:
            raise _fetch_failure(exc) from None
        try:
            self.ensure_dir(target.parent)
            self.staged.append((write_temp(target, binary), target))
        except OSError as exc:
            message = f"cannot write next to {target}: {exc.strerror or type(exc).__name__}"
            raise _stop("error", "TOOL-INSTALL-001", message) from None
        return ToolAction(name, entry.version, target, "installed")

    def stage_checkov(self) -> ToolAction:
        version = self.lock.tools["checkov"].version
        location = self.data_dir / f"checkov-{version}"
        script = checkov_env.script_in(location)
        lock_text = checkov_env.shipped_lock_text()
        if location.exists():
            with contextlib.suppress(checkov_env.EnvironmentMismatch, OSError, ValueError):
                checkov_env.verify(script, lock_text)
                return ToolAction("checkov", version, script, "already_ok")
            aside = self.data_dir / f".checkov-{version}.infra-old-{secrets.token_hex(8)}"
            location.rename(aside)
            self.aside = (aside, location)
        location.mkdir()  # claimed by this run (P13); exists only if another run raced us
        self.new_checkov = location
        uv = self.uv or _real_uv(self.data_dir)
        self._check_uv(uv)
        self._uv(
            uv, ["-q", "venv", str(location), "--python", "3.14", "--managed-python", "--no-config"]
        )
        self._uv(
            uv,
            [
                "-q",
                "pip",
                "install",
                "--python",
                str(location),
                "--no-config",
                "--require-hashes",
                "--only-binary",
                ":all:",
                "--no-deps",
                "-r",
                str(checkov_env.shipped_lock_path()),
            ],
        )
        try:
            checkov_env.verify(script, lock_text)
        except (checkov_env.EnvironmentMismatch, ValueError) as exc:
            message = (
                f"the new Checkov environment differs from the lock: {exc}. Nothing was installed."
            )
            raise _stop("blocked", "TOOL-ENV-001", message) from None
        return ToolAction("checkov", version, script, "installed")

    def _check_uv(self, uv: Uv) -> None:
        run = uv(["--version"])
        match = _VERSION.search(run.stdout_text())
        if run.returncode != 0 or match is None:
            raise _stop("error", "TOOL-INSTALL-001", f"`uv --version` failed: {uv_message(run)}")
        found = tuple(int(part) for part in match.groups())
        if not uv_version_ok(found):
            version = ".".join(map(str, found))
            raise _stop(
                "error",
                "TOOL-INSTALL-001",
                f"uv {version} is not supported; infra needs uv {UV_REQUIRED_VERSION}.",
            )

    def _uv(self, uv: Uv, args: list[str]) -> None:
        run = uv(args)
        if run.returncode == 0:
            return
        if _hash_mismatch(run):
            raise _stop(
                "blocked",
                "TOOL-CHECKSUM-002",
                f"uv refused a Checkov package: {uv_message(run)}. Nothing was installed. Do not "
                "retry: a package may have been replaced; report it.",
            )
        raise _stop(
            "error", "TOOL-INSTALL-001", f"uv failed: {uv_message(run)}. Nothing was installed."
        )

    # --- stage 2 --------------------------------------------------------------------

    def commit(self) -> None:
        self.new_checkov = None  # verified and in place: kept from here on
        replaced: list[Path] = []
        for temp, target in self.staged:
            try:
                temp.replace(target)
            except OSError as exc:
                done = ", ".join(str(p) for p in replaced) or "none"
                message = (
                    f"cannot replace {target} ({exc.strerror or type(exc).__name__}); close any "
                    f"program using it and run again. Already replaced: {done}."
                )
                raise _stop("error", "TOOL-INSTALL-001", message) from None
            replaced.append(target)
        self.staged = []
        if self.aside is not None:
            shutil.rmtree(self.aside[0], ignore_errors=True)
            self.aside = None

    def link_checkov(self, version: str) -> None:
        """POSIX: <bin-dir>/checkov -> the environment's script, never over a foreign file."""
        link = self.bin_dir / "checkov"
        script = checkov_env.script_in(self.data_dir / f"checkov-{version}")
        ours = link.is_symlink() and checkov_env.inside(link, self.data_dir)
        if (link.exists() or link.is_symlink()) and not ours:
            self.warned.append(link)
            self.warnings.append(
                _finding(
                    "warning",
                    "TOOL-INSTALL-003",
                    f"{link} is not infra's Checkov and was left alone; doctor checks the "
                    f"first checkov on PATH, not infra's Checkov in {script.parent.parent}. If "
                    "it is an old install (e.g. a uv tool: `uv tool uninstall checkov`), remove "
                    "it, then run `infra tools install` to make the link.",
                )
            )
            return
        temp = link.with_name(f".checkov{TEMP_MARK}{secrets.token_hex(8)}")
        try:
            self.ensure_dir(self.bin_dir)
            temp.symlink_to(script)
            temp.replace(link)
        except OSError as exc:  # after the commit: the tools are in place (r1 U2)
            with contextlib.suppress(OSError):
                temp.unlink(missing_ok=True)
            self.warnings.append(
                _finding(
                    "warning",
                    "TOOL-INSTALL-003",
                    f"cannot link {link} to Checkov ({exc.strerror or type(exc).__name__}); "
                    f"doctor finds Checkov in {script.parent.parent}.",
                )
            )

    def warn_foreign_checkov(self, version: str, path_env: str) -> None:
        """TOOL-INSTALL-003 when the checkov doctor judges is not infra's (plan Z1.1.12, P4).

        On every system, after the link and after old versions are gone (review r1, D2),
        with the lookup doctor uses. Worded as a condition: it may be an environment the
        user built from the lock by hand (review r1, D9). Never raises after the commit.
        """
        with contextlib.suppress(OSError):
            first = doctor.checkov_on_path(path_env)
            if first is None or checkov_env.inside(first, self.data_dir):
                return
            if any(checkov_env.same_path(first, warned) for warned in self.warned):
                return
            root = self.data_dir / f"checkov-{version}"
            # The same files as doctor names: a uv tool on Windows has a .cmd next to it
            # (implementation review r1, D3).
            cmd = f" and {first}.cmd" if sys.platform == "win32" and not first.suffix else ""
            self.warned.append(first)
            self.warnings.append(
                _finding(
                    "warning",
                    "TOOL-INSTALL-003",
                    f"{first} comes first on PATH and is not infra's Checkov; doctor checks "
                    f"that file, not infra's Checkov in {root}. If it is an old install (e.g. "
                    f"a uv tool: `uv tool uninstall checkov`), remove it{cmd}.",
                )
            )

    def remove_other_checkovs(self, version: str) -> None:
        with contextlib.suppress(OSError):
            self._remove_other_checkovs(version)

    def _remove_other_checkovs(self, version: str) -> None:
        for directory in self.data_dir.glob("checkov-*"):
            current = directory.name == f"checkov-{version}"
            if not current and directory.is_dir() and not directory.is_symlink():
                shutil.rmtree(directory, ignore_errors=True)

    # --- cleanup --------------------------------------------------------------------

    def cleanup(self) -> None:
        for temp, _target in self.staged:
            with contextlib.suppress(OSError):
                temp.unlink(missing_ok=True)
        if self.new_checkov is not None:
            shutil.rmtree(self.new_checkov, ignore_errors=True)
        if self.aside is not None:
            with contextlib.suppress(OSError):
                self.aside[0].rename(self.aside[1])
        if self.lock_file is not None:
            with contextlib.suppress(OSError):
                self.lock_file.unlink()
        for directory in reversed(self.created_dirs):
            with contextlib.suppress(OSError):
                directory.rmdir()  # only when empty


def install_tools(
    names: Sequence[ToolName] | None,
    bin_dir: Path,
    *,
    lock: ToolsLock | None = None,
    download: Download | None = None,
    uv: Uv | None = None,
    plugin_dir: Path | None = None,
    data_dir: Path | None = None,
    path_env: str | None = None,
) -> InstallResult:
    """Install ``names`` (all tools when empty); see the module docstring."""
    lock = lock if lock is not None else load_lock()
    platform = current_platform()
    selected: list[ToolName] = sorted(set(names or TOOL_NAMES))
    run = _Run(
        lock,
        platform,
        bin_dir,
        plugin_dir if plugin_dir is not None else doctor.plugin_dir(),
        data_dir if data_dir is not None else checkov_env.data_root(),
        download,
        uv,
    )
    result = InstallResult(platform, bin_dir)
    # One PATH for TOOL-INSTALL-002, TOOL-INSTALL-003 and doctor (plan Z1.1.12, P1, D3).
    path = os.environ.get("PATH", "") if path_env is None else path_env
    committed = False
    try:
        run.acquire()
        run.clean_stale(TOOL_NAMES)  # leftovers of any tool, not only the selected ones (r1 U6)
        actions = [run.stage_archive(name) for name in selected if name != "checkov"]
        if "checkov" in selected:
            actions.append(run.stage_checkov())
        run.commit()
        committed = True
        result.actions = actions
        # After the commit nothing raises: a failed link is a warning (r1 U2).
        if "checkov" in selected:
            if sys.platform != "win32":
                run.link_checkov(lock.tools["checkov"].version)
            run.remove_other_checkovs(lock.tools["checkov"].version)
            run.warn_foreign_checkov(lock.tools["checkov"].version, path)
    except OSError as exc:  # before the commit, outside the steps that name it (r1 U2)
        result.findings.append(_os_failure(exc).finding)
    except _Stop as stop:
        result.findings.append(stop.finding)
    finally:
        if committed:
            run.created_dirs = []  # the directories hold the installed tools now
        run.cleanup()
    result.findings.extend(run.warnings)
    if not committed:
        return result
    uses_bin_dir = any(a.path.parent == bin_dir for a in result.actions) or (
        "checkov" in selected and sys.platform != "win32"
    )
    if uses_bin_dir and not _on_path(bin_dir, path):
        result.findings.append(
            _finding(
                "error",
                "TOOL-INSTALL-002",
                f"the tools are in {bin_dir}, which is not on PATH; add it for this shell with "
                f"`{_path_command(bin_dir)}` (and in your shell profile to keep it), then run "
                "`infra doctor`.",
            )
        )
        return result
    doctor.clear_cache()
    checks = doctor.check_tools(lock, selected, path_env=path)
    result.doctor = checks
    result.findings.extend(check.finding for check in checks if check.finding is not None)
    return result
