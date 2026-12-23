"""Port of ``generated/modules.yaml`` of a stage, as bytes (plan Z1.5.1b, D3)."""

from pathlib import PurePosixPath
from typing import Protocol


class StageModulesFiles(Protocol):
    def stage_modules(self, stage: PurePosixPath) -> bytes | None:
        """The bytes of the manifest in the directory ``stage`` (relative to the root of the
        client repository), not interpreted; None only when there is no such file, never for an
        empty one. ``Failed`` as in ``NamesLockFiles.names_lock``."""
        ...
