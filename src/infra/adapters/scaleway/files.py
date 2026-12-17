"""The user's Scaleway configuration file on disk (plan Z1.2.5k, K2, K9; W-P9, W-K7).

Read like the AWS guard reads the user's AWS files, in its own code (K9): opened first
(``O_NONBLOCK`` on POSIX, so a named pipe does not wait for a writer) through links, as the
SDK reads it, then checked with ``fstat`` on the open descriptor; only a regular file is
read, at most 1 MiB + 1 byte. ``None`` (no file) only where the SDK's ``os.IsNotExist``
says so; any other problem is ``GUARD-PROFILE-001``, a file over 1 MiB ``GUARD-PROFILE-005``,
never an exception and never the path in a message.

Windows (W-K7): ``os.open`` goes through the C runtime, whose ``ENOENT`` (so
``FileNotFoundError``) covers eight system errors (CPython ``PC/errmap.h``), while Go's
``ErrNotExist`` covers three (``syscall.Errno.Is`` in ``syscall_windows.go``, Go master
``747bcf6f``, 2026-12-08). A missing file is confirmed with ``Path.stat``, which keeps the
system error: only those three are no file. A path of ``MAX_PATH`` UTF-16 units or more is
``GUARD-PROFILE-001``: Go reads it with a ``\\\\?\\`` prefix, Python may not, and a missing
``config.yaml`` there must not turn into a read of the shorter ``config.yml``.
"""

import os
import stat
import sys
from pathlib import Path
from typing import Final

from infra.domain.guard.scw_profile import MAX_BYTES, format_finding, unreadable_finding
from infra.domain.results import Finding

_READ_FLAGS: Final = (
    os.O_RDONLY
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_NOCTTY", 0)
    | getattr(os, "O_BINARY", 0)
)
_CHUNK: Final = 1 << 16
# ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_BAD_NETPATH: Go's ErrNotExist.
GO_NOT_EXIST: Final = frozenset({2, 3, 53})
MAX_PATH: Final = 260  # with the terminating NUL


def _utf16_units(path: str) -> int:
    return len(path.encode("utf-16-le", "surrogatepass")) // 2


def _missing_on_windows(path: str) -> Finding | None:
    """``None`` when Go would see no file either, else ``GUARD-PROFILE-001``."""
    try:
        Path(path).stat()
    except (OSError, ValueError) as exc:
        if getattr(exc, "winerror", None) in GO_NOT_EXIST:
            return None
        return unreadable_finding(
            f"The Scaleway configuration file cannot be found ({type(exc).__name__})."
        )
    return unreadable_finding("The Scaleway configuration file changed while it was read.")


class ScwConfigReader:
    """``ScwUserFiles`` on the local disk."""

    def __init__(self, windows: bool = sys.platform == "win32") -> None:
        self._windows = windows

    def read_config(self, path: str) -> bytes | Finding | None:
        if self._windows and _utf16_units(path) >= MAX_PATH:
            return unreadable_finding(
                "The path of the Scaleway configuration file is longer than the Windows path"
                f" limit of {MAX_PATH - 1} characters."
            )
        try:
            fd = os.open(path, _READ_FLAGS)
        except FileNotFoundError:
            return _missing_on_windows(path) if self._windows else None
        except (OSError, ValueError) as exc:
            # ValueError: a NUL or, on POSIX, a lone surrogate in the path (FK4).
            return unreadable_finding(
                f"The Scaleway configuration file cannot be opened ({type(exc).__name__})."
            )
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return unreadable_finding("The Scaleway configuration file is not a regular file.")
            chunks: list[bytes] = []
            size = 0
            while size <= MAX_BYTES and (chunk := os.read(fd, _CHUNK)):
                chunks.append(chunk)
                size += len(chunk)
        except OSError as exc:
            return unreadable_finding(
                f"The Scaleway configuration file cannot be read ({type(exc).__name__})."
            )
        finally:
            os.close(fd)
        data = b"".join(chunks)
        if len(data) > MAX_BYTES:
            return format_finding("The Scaleway configuration file is larger than 1 MiB.")
        return data
