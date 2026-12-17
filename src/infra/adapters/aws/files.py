"""The user's AWS files and the generated configuration on disk (plan Z1.2.4, D16, D17, S7).

Reading: the paths the SDKs use (``AWS_CONFIG_FILE`` and ``AWS_SHARED_CREDENTIALS_FILE``
of infra's environment, otherwise ``<home>/.aws/config`` and ``/credentials``; a leading
``~/`` is the home directory, and a value the AWS CLI would expand further, with ``$``,
``%`` on Windows or ``~user``, is ``GUARD-PROFILE-001``). A file is
opened first (``O_NONBLOCK`` on POSIX, so a named pipe does not wait for a writer) and then
checked with ``fstat`` on the open descriptor: only a regular file is read, at most
1 MiB + 1 byte. A missing file is no file; anything else that cannot be read is
``GUARD-PROFILE-001``.

Writing: ``tempfile.mkdtemp`` gives a directory for its owner only (``0o700`` on POSIX; on
Windows with Python 3.13 or later an ACL for SYSTEM, administrators and the owner, R13).
The files are created with ``O_EXCL`` and ``0o600`` and hold no secrets (H9). The directory
is removed when the ``with`` block ends; a failure is ``GUARD-CLEANUP-001`` in
``cleanup_findings``.
"""

import os
import shutil
import stat
import sys
import tempfile
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Final

from infra.adapters.aws.env import aws_tool_env
from infra.domain.guard.aws_ini import MAX_BYTES, FileKind, format_finding, where
from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.results import Finding, Location, sanitize_text
from infra.ports.aws_identity import IsolatedPaths, MaterializedConfig, ToolEnv, UserAwsFiles

SOURCE: Final = "guard"
UNREADABLE: Final = "GUARD-PROFILE-001"
CLEANUP: Final = "GUARD-CLEANUP-001"
PREFIX: Final = "infra-aws-"

_READ_FLAGS: Final = (
    os.O_RDONLY
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_NOCTTY", 0)
    | getattr(os, "O_BINARY", 0)
)
_CREATE_FLAGS: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
_CHUNK: Final = 1 << 16
_REMOVE_TRIES: Final = 20
_REMOVE_PAUSE: Final = 0.1
_VARIABLES: Final[dict[FileKind, str]] = {
    "config": "AWS_CONFIG_FILE",
    "credentials": "AWS_SHARED_CREDENTIALS_FILE",
}


def _unreadable(kind: FileKind, message: str) -> Finding:
    advice = " Point the variable at a regular file, or fix the file's permissions."
    return Finding(
        source=SOURCE,
        severity="error",
        code=UNREADABLE,
        message=message + advice,
        location=where(kind),
    )


def _expanded(kind: FileKind) -> Finding:
    variable = _VARIABLES[kind]
    message = (
        f"{variable} holds $, % or ~user: the AWS CLI expands environment variables and"
        " ~user there and the tool does not, so they would read different files. Give the"
        " full path without them (a leading ~/ is fine)."
    )
    return Finding(
        source=SOURCE, severity="error", code=UNREADABLE, message=message, location=where(kind)
    )


def _value(environ: Mapping[str, str], name: str, windows: bool) -> str | None:
    for key, value in environ.items():
        if (key.upper() if windows else key) == name:
            return value
    return None


def _home_prefixes(windows: bool) -> tuple[str, ...]:
    # expanduser: "~" before a separator of the system is the home directory.
    return ("~/", "~\\") if windows else ("~/",)


def expanded_by_the_cli(value: str, windows: bool) -> bool:
    """Whether botocore (the AWS CLI) would read another path than ``value`` itself.

    botocore passes these variables through ``os.path.expanduser`` and
    ``os.path.expandvars``: ``~user``, ``$NAME`` and ``${NAME}``, on Windows also
    ``%NAME%``. infra does not repeat that expansion, so such a value is a finding
    instead of a silent read of another file (impl-rv Z1.2.4b r1, note 5).
    """
    if "$" in value or (windows and "%" in value):
        return True
    return value.startswith("~") and value != "~" and not value.startswith(_home_prefixes(windows))


def user_file_path(environ: Mapping[str, str], kind: FileKind, windows: bool) -> Path | None:
    """Where the SDKs look for ``kind``; ``None`` when the home directory is unknown."""
    home = _value(environ, "USERPROFILE" if windows else "HOME", windows)
    explicit = _value(environ, _VARIABLES[kind], windows)
    if explicit:
        if explicit == "~" or explicit.startswith(_home_prefixes(windows)):
            # Joined as text, like expanduser: Path(home) / "/etc/hosts" would drop the home
            # directory, while the AWS CLI reads <home>//etc/hosts (impl-rv Z1.2.4b r2, 1).
            separators = "/\\" if windows else "/"
            return None if not home else Path(home.rstrip(separators) + explicit[1:])
        return Path(explicit)
    return None if not home else Path(home) / ".aws" / kind


def read_regular(path: Path, kind: FileKind) -> bytes | Finding | None:
    """The bytes of a regular file (at most ``MAX_BYTES`` + 1), ``None`` if it is missing."""
    try:
        fd = os.open(path, _READ_FLAGS)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return _unreadable(kind, f"The AWS {kind} file cannot be opened ({type(exc).__name__}).")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return _unreadable(kind, f"The AWS {kind} file is not a regular file.")
        chunks: list[bytes] = []
        size = 0
        while size <= MAX_BYTES and (chunk := os.read(fd, _CHUNK)):
            chunks.append(chunk)
            size += len(chunk)
    except OSError as exc:
        return _unreadable(kind, f"The AWS {kind} file cannot be read ({type(exc).__name__}).")
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > MAX_BYTES:
        return format_finding(kind, None, "The file is larger than 1 MiB.")
    return data


class UserFilesReader:
    """``AwsUserFiles`` on the local disk."""

    def __init__(self, windows: bool = sys.platform == "win32") -> None:
        self._windows = windows

    def read_user_files(self, environ: Mapping[str, str]) -> UserAwsFiles:
        found: list[Finding] = []
        data: dict[FileKind, bytes | None] = {}
        for kind in ("config", "credentials"):
            explicit = _value(environ, _VARIABLES[kind], self._windows)
            if explicit and expanded_by_the_cli(explicit, self._windows):
                found.append(_expanded(kind))
                data[kind] = None
                continue
            path = user_file_path(environ, kind, self._windows)
            if path is None:
                message = f"The AWS {kind} file cannot be found without a home directory."
                found.append(_unreadable(kind, message))
                data[kind] = None
                continue
            result = read_regular(path, kind)
            if isinstance(result, Finding):
                found.append(result)
                data[kind] = None
            else:
                data[kind] = result
        return UserAwsFiles(data["config"], data["credentials"], tuple(found))


def write_new(path: Path, data: bytes) -> None:
    """Create ``path`` (never overwrite), owner-only on POSIX, and write ``data``."""
    fd = os.open(path, _CREATE_FLAGS, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _cleanup_finding(directory: Path) -> Finding:
    message = (
        "The temporary directory with the generated AWS configuration could not be removed;"
        " remove it by hand (it holds no secrets)."
    )
    return Finding(
        source=SOURCE,
        severity="warning",
        code=CLEANUP,
        message=message,
        # The path comes from TMP or TMPDIR: untrusted text (impl-rv r1).
        location=Location(field=sanitize_text(str(directory))),
    )


def _remove(directory: Path) -> bool:
    """Remove the directory, retrying for a short while: on Windows a process the runner
    has just killed may still hold it as its working directory for a moment."""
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


class TempConfigStore:
    """``AwsConfigStore`` in the user's temporary directory."""

    def __init__(self, parent: Path | None = None) -> None:
        self._parent = parent

    @contextmanager
    def materialize(self, config: IsolatedAwsConfig) -> Iterator[MaterializedConfig]:
        directory = Path(tempfile.mkdtemp(prefix=PREFIX, dir=self._parent))
        paths = IsolatedPaths(directory, directory / "config", directory / "credentials")
        materialized = MaterializedConfig(paths)
        try:
            write_new(paths.config_file, config.config_text.encode("ascii"))
            write_new(paths.credentials_file, config.credentials_text.encode("ascii"))
            yield materialized
        finally:
            if not _remove(directory):
                materialized.cleanup_findings.append(_cleanup_finding(directory))

    def tool_env(self, paths: IsolatedPaths) -> ToolEnv:
        return aws_tool_env(paths)
