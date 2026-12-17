"""Port of ``generated/names.lock.yaml`` of a stage, as bytes (plan Z1.11.7h, D6)."""

from pathlib import PurePosixPath
from typing import Protocol


class NamesLockFiles(Protocol):
    def names_lock(self, stage: PurePosixPath) -> bytes | None:
        """The bytes of the lock in the directory ``stage`` (relative to the root of the
        client repository), not interpreted; None when there is no such file. ``Failed`` for
        a link, a file over the limit or one that cannot be read, and for a level of the path
        spelled otherwise on disk, so the answer is the same on every system."""
        ...
