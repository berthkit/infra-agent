"""The directories of runs in the user's home directory: ``~/.infra/runs/<run_id>/``.

Three levels, each for its owner only. A missing level is made with ``os.mkdir(path, 0o700)``:
on Windows that gives a protected DACL (SYSTEM, administrators, the owner) with no window of
wider rights, on POSIX the mode is then set to ``0o700`` whatever the ``umask``. An existing
level is never changed, only checked: a link or a junction is ``RUN-DIR-001`` on every
system; on POSIX ``~/.infra`` must belong to the user without the right to write for the
group and others, and ``runs/`` and the directory of a run must belong to the user with
exactly ``0o700``. On Windows nothing checks the ACL of an existing directory, and a volume
without ACLs (FAT, exFAT, some network drives) is not detected; on POSIX such a volume fails
the ``chmod`` or the mode check (docs/formats/run.md).

The root must be an absolute path without ``..`` that is not the root of a file system, else
``RUN-WRITE-001`` before any call to the file system: a relative ``HOME`` or ``USERPROFILE``
would put the runs into the current directory, possibly a client repository. Reading uses
``RUN-WRITE-001`` too for that and for a level that cannot be checked (one code per cause).

A ``run_id`` turns into a path only in ``_run_path``, after the check of 16 lowercase hex
digits. ``report.json`` is created once (``O_EXCL``, ``0o600``) and read as a regular file of
at most ``MAX_REPORT_BYTES``. Nothing here removes or renames a file: a failed write leaves
what it made, and reading it later gives ``RUN-REPORT-001``.
"""

import os
import secrets
import stat
import sys
from pathlib import Path
from typing import Final

from infra.adapters.fs.files import NotRegularFileError, open_regular
from infra.adapters.fs.paths import is_link
from infra.domain.digests import HEX16
from infra.domain.results import Failed, Finding, Location
from infra.domain.run.report import (
    MAX_REPORT_BYTES,
    REPORT_FILE,
    RUNS_SHOWN,
    SOURCE,
    report_finding,
    run_place,
)
from infra.ports.runs import RunDir

RUN_ID: Final = "RUN-ID-001"
RUN_DIR: Final = "RUN-DIR-001"
RUN_WRITE: Final = "RUN-WRITE-001"
INFRA_SHOWN: Final = "~/.infra"

_CREATE_FLAGS: Final = (
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
)
_AGAIN = " Then start the run again."
_ID = (
    "The run identifier must be 16 lowercase hex digits. Copy it from the output of the"
    " command that started the run."
)
_HOME = (
    "The home directory is not known, not an absolute path, has a '..' part or is the root"
    " of a file system (HOME on Linux and macOS, USERPROFILE on Windows), so infra does not"
    " know where to keep its runs. Set it to the absolute path of your home directory." + _AGAIN
)
_UNFIT = (
    "This directory of infra is a link, a junction or not a directory, or on Linux and macOS"
    " it does not belong to you or has a mode that lets others in (~/.infra: no write for"
    " the group and others; ~/.infra/runs and the directory of a run: exactly 0700). infra"
    " changes nothing in it. Replace a link with a directory, correct the owner and the mode,"
    " or remove the directory." + _AGAIN
)
_CAUSE = (
    " Remove the cause (permissions, free space). On Windows a directory created from an"
    " elevated (administrator) shell may be usable only from an elevated shell: remove it"
    " there." + _AGAIN
)


def _failed(code: str, message: str, place: str) -> Failed:
    location = Location(field=place)
    return Failed(
        Finding(source=SOURCE, severity="error", code=code, message=message, location=location)
    )


def _not_written(what: str, place: str, exc: OSError | None = None) -> Failed:
    cause = "" if exc is None else f" ({type(exc).__name__})"
    return _failed(RUN_WRITE, f"{what}{cause}.{_CAUSE}", place)


def _fit(info: os.stat_result, *, exact: bool) -> bool:
    """A real directory; on POSIX of the user, with ``0o700`` (exact) or no write for others."""
    if is_link(info) or not stat.S_ISDIR(info.st_mode):
        return False
    fit = True
    if sys.platform != "win32":
        mode = stat.S_IMODE(info.st_mode)
        fit_mode = mode == 0o700 if exact else mode & 0o022 == 0
        fit = info.st_uid == os.geteuid() and fit_mode
    return fit


def _level(path: Path, place: str, *, exact: bool, create: bool) -> bool:
    """Check (and with ``create`` first make) one level; False when it is missing."""
    if create:
        try:
            path.mkdir(mode=0o700)
            if sys.platform != "win32":
                path.chmod(0o700)  # the umask may have taken the owner's bits
        except FileExistsError:
            pass
        except OSError as exc:
            raise _not_written("The directory could not be created", place, exc) from None
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if create:
            raise _not_written("The directory disappeared", place) from None
        return False
    except OSError as exc:
        raise _not_written("The directory could not be checked", place, exc) from None
    if not _fit(info, exact=exact):
        raise _failed(RUN_DIR, _UNFIT, place)
    return True


class HomeRunStore:
    """``RunStore`` in ``~/.infra/runs``; ``root`` (the ``runs`` directory) only for tests."""

    def __init__(self, root: Path | None = None) -> None:
        self._given = root

    def _root(self) -> Path:
        try:
            root = self._given or Path.home() / ".infra" / "runs"
        except RuntimeError:
            raise _failed(RUN_WRITE, _HOME, INFRA_SHOWN) from None
        home = root.parent.parent  # ".." could hide the root of a file system ("/..")
        if not root.is_absolute() or home == home.parent or ".." in root.parts:
            raise _failed(RUN_WRITE, _HOME, INFRA_SHOWN)
        return root

    def _run_path(self, run_id: object) -> Path:
        """The one place that turns a ``run_id`` into a path, after its check."""
        if type(run_id) is not str or not HEX16.fullmatch(run_id):
            raise _failed(RUN_ID, _ID, run_place(None))
        return self._root() / run_id

    def _existing(self, run_id: object) -> Path | None:
        path = self._run_path(run_id)
        places = ((path.parent.parent, INFRA_SHOWN, False), (path.parent, RUNS_SHOWN, True))
        for level, place, exact in places:
            if not _level(level, place, exact=exact, create=False):
                return None
        found = _level(path, run_place(path.name), exact=True, create=False)
        return path if found else None

    def create_run(self) -> RunDir:
        root = self._root()
        _level(root.parent, INFRA_SHOWN, exact=False, create=True)
        _level(root, RUNS_SHOWN, exact=True, create=True)
        path = self._run_path(secrets.token_hex(8))
        place = run_place(path.name)
        try:
            path.mkdir(mode=0o700)  # one try: a taken name is an error, never shared
            if sys.platform != "win32":
                path.chmod(0o700)
        except OSError as exc:
            raise _not_written(
                "The directory of the run could not be created", place, exc
            ) from None
        if not _level(path, place, exact=True, create=False):
            raise _not_written("The directory of the run disappeared", place)
        return RunDir(run_id=path.name, path=path)

    def write_report(self, run_id: str, data: bytes) -> None:
        path = self._existing(run_id)
        place = run_place(run_id, REPORT_FILE)
        if path is None:
            raise _not_written("The directory of the run does not exist", place)
        report = path / REPORT_FILE
        try:
            os.lstat(report)  # O_EXCL alone follows a dangling link on Windows
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise _not_written("The report could not be checked", place, exc) from None
        else:
            raise _not_written(
                "The report of this run already exists; infra never replaces it", place
            )
        try:
            fd = os.open(report, _CREATE_FLAGS, 0o600)
            with os.fdopen(fd, "wb") as handle:
                if sys.platform != "win32":
                    os.fchmod(fd, 0o600)
                handle.write(data)
        except OSError as exc:
            raise _not_written("The report could not be written", place, exc) from None

    def read_report(self, run_id: str) -> bytes | None:
        path = self._existing(run_id)
        if path is None:
            return None
        report = path / REPORT_FILE
        try:
            named = os.lstat(report)
            if is_link(named):
                raise NotRegularFileError(str(report))
            with open_regular(report) as handle:
                opened = os.fstat(handle.fileno())
                raw = handle.read(MAX_REPORT_BYTES + 1)
        except FileNotFoundError:
            return None
        except NotRegularFileError:
            message = "The report of the run is not a regular file."
            raise Failed(report_finding(message + _AGAIN, run_id)) from None
        except OSError as exc:
            message = f"The report of the run cannot be read ({type(exc).__name__})."
            raise Failed(report_finding(message + _CAUSE, run_id)) from None
        if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
            message = "The report of the run changed while it was being read."
            raise Failed(report_finding(message + _AGAIN, run_id))
        if len(raw) > MAX_REPORT_BYTES:
            message = "The report of the run is larger than 1 MiB."
            raise Failed(report_finding(message + _AGAIN, run_id))
        return raw
