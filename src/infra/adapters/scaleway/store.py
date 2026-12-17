"""The generated Scaleway profile on disk, for tofu (plan Z1.2.5i, D3, D5, D9).

Unlike the generated AWS files, this one holds a secret: the plan key, valid for at most an
hour (P1). ``tempfile.mkdtemp`` gives a directory for its owner only (``0o700`` on POSIX; on
Windows an ACL for SYSTEM, administrators and the owner). On POSIX the modes are then set
explicitly, whatever the ``umask``: ``0o700`` on the directory before the file exists and
``0o600`` on the file's descriptor before the first byte, because the Scaleway SDK warns on
stderr about any other mode (FI8).

Before the file is created the directory must be fit for it (D9), else ``GUARD-TEMP-001`` and
no file: its path passes the guard's own rule for ``SCW_CONFIG_PATH`` (``config_paths``; a UNC
path does not), and on POSIX it belongs to the user with exactly ``0o700``, which a file
system without owners or modes does not keep. On Windows nothing checks the ACL: a volume
without them (FAT, exFAT, some network drives) is not detected (R2).

The directory is removed when the ``with`` block ends, also after an exception; a failure is
``GUARD-CLEANUP-002`` in ``cleanup_findings``. Ctrl+C during the removal does not leave the
secret without a word: one more try, then the interruption goes on, with the finding
(``LeftBehind``) when the directory is still there. This is the adapter's own code, not shared with
``infra.adapters.aws`` (D4).
"""

import os
import shutil
import stat
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

from infra.adapters.scaleway.env import scw_tool_env
from infra.domain.guard.scw_env import CONFIG_PATH, config_paths
from infra.domain.guard.scw_tool_profile import ScwToolConfig
from infra.domain.results import Finding, LeftBehind, Location, sanitize_text
from infra.ports.aws_identity import ToolEnv
from infra.ports.scaleway import MaterializedScwConfig, ScwToolPaths

SOURCE: Final = "guard"
CLEANUP: Final = "GUARD-CLEANUP-002"
UNFIT: Final = "GUARD-TEMP-001"
PREFIX: Final = "infra-scw-"
FILE: Final = "config.yaml"

_CREATE_FLAGS: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
_REMOVE_TRIES: Final = 20
_REMOVE_PAUSE: Final = 0.1


def _where(directory: Path) -> Location:
    # The path comes from TMP, TEMP or TMPDIR: untrusted text.
    return Location(field=sanitize_text(str(directory)))


def _unfit_finding(directory: Path) -> Finding:
    message = (
        "The temporary directory is not fit for the Scaleway profile of tofu, which holds the"
        " secret of the plan key, so nothing was written: its path is not a clean absolute"
        " path (on Windows one with a drive letter; UNC paths block), or on Linux or macOS it"
        " does not belong to you alone with mode 0700. Set TMPDIR (Linux, macOS) or TEMP and"
        " TMP (Windows) to a directory on a local disk with permissions or ACLs."
    )
    return Finding(
        source=SOURCE, severity="blocked", code=UNFIT, message=message, location=_where(directory)
    )


def _cleanup_finding(directory: Path) -> Finding:
    message = (
        "The temporary directory with the Scaleway profile of tofu could not be removed."
        " Remove it now: unless it is empty, it holds the secret of the plan key, valid for"
        " at most an hour."
    )
    return Finding(
        source=SOURCE,
        severity="warning",
        code=CLEANUP,
        message=message,
        location=_where(directory),
    )


def _owner_only(directory: Path) -> bool:
    """Set ``0o700`` and check it and the owner (POSIX; on Windows ``mkdtemp`` sets the ACL)."""
    fit = True
    if sys.platform != "win32":
        try:
            directory.chmod(0o700)
            status = directory.lstat()
        except OSError:
            return False
        fit = status.st_mode == stat.S_IFDIR | 0o700 and status.st_uid == os.geteuid()
    return fit


def _write_new(path: Path, data: bytes) -> None:
    """Create ``path`` (never overwrite) and write ``data`` once the mode is ``0o600``."""
    fd = os.open(path, _CREATE_FLAGS, 0o600)
    with os.fdopen(fd, "wb") as handle:
        if sys.platform != "win32":
            os.fchmod(fd, 0o600)
        handle.write(data)


def _remove(directory: Path) -> bool:
    """Remove the directory, retrying for a short while: on Windows a process that has just
    ended may still hold a file in it for a moment."""
    for attempt in range(_REMOVE_TRIES):
        try:
            shutil.rmtree(directory)
        except FileNotFoundError:
            return True
        except OSError:
            if attempt + 1 < _REMOVE_TRIES:
                time.sleep(_REMOVE_PAUSE)
            continue
        return True
    return False


class TempScwConfigStore:
    """``ScwConfigStore`` in the user's temporary directory."""

    def __init__(self, parent: Path | None = None, windows: bool = sys.platform == "win32") -> None:
        self._parent = parent
        self._windows = windows

    def _fit(self, paths: ScwToolPaths) -> bool:
        # W-I11: the guard's rule, on the very text that becomes SCW_CONFIG_PATH.
        chosen = config_paths({CONFIG_PATH: str(paths.config_file)}, self._windows)
        return _owner_only(paths.directory) and not isinstance(chosen, Finding)

    @contextmanager
    def materialize(self, config: ScwToolConfig) -> Iterator[MaterializedScwConfig]:
        directory = Path(tempfile.mkdtemp(prefix=PREFIX, dir=self._parent))
        materialized = MaterializedScwConfig(_unfit_finding(directory))
        try:
            paths = ScwToolPaths(directory, directory / FILE)
            if self._fit(paths):
                _write_new(paths.config_file, config.text.encode("ascii"))
                materialized.paths = paths
            yield materialized
        finally:
            try:
                removed = _remove(directory)
            except KeyboardInterrupt as exc:
                shutil.rmtree(directory, ignore_errors=True)
                if directory.exists():
                    raise LeftBehind(exc, _cleanup_finding(directory)) from exc
                raise
            if not removed:
                materialized.cleanup_findings.append(_cleanup_finding(directory))

    def tool_env(self, backend: ToolEnv, paths: ScwToolPaths, profile: str) -> ToolEnv:
        return scw_tool_env(backend, paths, profile)
