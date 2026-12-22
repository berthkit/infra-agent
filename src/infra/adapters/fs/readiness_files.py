"""``readiness.yaml`` and the report beside it (plan Z2.7b.2a, part c).

The directory of the file is resolved once, like the root of a client repository, and both
names lie directly in it: the report goes where the data was read from, also when the human
named the directory by a link. Reading has the limits of every human's file: 1 MiB, UTF-8, no
link and no hard link.

``repo_files.create_new`` never replaces a file, so the write has a pattern of its own: a new
temporary file with a random name, readable by its owner only, then ``os.replace``. That call
changes the name and never the old file, so a link or a second name that somebody put there
leads nowhere. What stands at the name is checked before the write and again before the
replacement. A file of someone else that appears between that check and the replacement is
lost: no call replaces a file only when it is still the one that was checked.
"""

import os
import secrets
import stat
from pathlib import Path, PurePosixPath
from typing import Final

from infra.adapters.fs.files import open_regular, read_text
from infra.adapters.fs.paths import RepoRoot, check_opened, is_link
from infra.adapters.fs.repo_files import TEMP_SUFFIX
from infra.domain.readiness.html import HEADER
from infra.domain.results import Failed, Finding, Location
from infra.domain.yaml_input import READ

WRITE_CODE: Final = "READINESS-WRITE-001"
_NEW = (
    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
)


def _failure(code: str, message: str, name: str | None = None) -> Failed:
    location = None if name is None else Location(path=name)
    source = "input" if code == READ else "readiness"
    return Failed(
        Finding(source=source, severity="error", code=code, message=message, location=location)
    )


class ReadinessFiles:
    """The file ``path`` of a human and the report with the same name and ``.html``."""

    def __init__(self, path: Path) -> None:
        try:
            self._root = RepoRoot.resolve(path.parent)
        except OSError:
            raise _failure(READ, "The directory of the file does not exist.") from None
        self.source = PurePosixPath(path.name)
        self.result = self.source.with_suffix(".html")

    def read(self) -> str:
        return read_text(self._root, self.source)

    def write(self, data: bytes) -> None:
        """Create the report, or replace an older one; every failure leaves the old state."""
        target = self._root.path / self.result.name
        rel = PurePosixPath(f".{self.result.name}{TEMP_SUFFIX}{secrets.token_hex(8)}")
        temp = self._root.path / rel.name
        try:
            self._check_replaceable(target)
            descriptor = os.open(temp, _NEW, 0o600)
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    check_opened(self._root, rel, temp, handle.fileno(), single_link=True)
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                self._check_replaceable(target)
                temp.replace(target)
            except BaseException:
                temp.unlink(missing_ok=True)
                raise
        except OSError as exc:
            message = (
                f"The report could not be written ({type(exc).__name__}). Check the permissions "
                "and the free space, then run the command again."
            )
            raise _failure(WRITE_CODE, message, self.result.name) from None

    def _check_replaceable(self, target: Path) -> None:
        """Nothing at the name, or a regular file that starts like a report. The type is
        checked before the file is opened, so a pipe cannot hold the command."""
        try:
            info = target.lstat()
        except FileNotFoundError:
            return
        start = b""
        if stat.S_ISREG(info.st_mode) and not is_link(info):
            with open_regular(target) as handle:
                start = handle.read(len(HEADER))
        if start != HEADER.encode("ascii"):
            message = (
                "Something else than a report of infra stands at the name of the report. It was "
                "not changed. Move it away, or rename the readiness file."
            )
            raise _failure(WRITE_CODE, message, self.result.name)
