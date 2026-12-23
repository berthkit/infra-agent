"""Port of the files of ``generated/`` of a stage, written by ``infra render`` (plan Z1.5.9c,
D2)."""

from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Protocol


class GeneratedFiles(Protocol):
    def replace_generated(
        self, directory: PurePosixPath, files: Mapping[str, bytes], lock_before: bytes | None
    ) -> None:
        """Write ``files`` into ``directory`` (``projects/<p>/envs/<e>/stages/<s>/generated``,
        relative to the root of the client repository); the adapter alone fixes the order
        (``names.lock.yaml`` first, then the others by name, ``modules.yaml`` last: a write that
        stops earlier leaves the old manifest, so the next render reports a changed module
        again). ``lock_before`` is the lock of
        names as the render read it, None without the file. Raises ``Failed``. Without
        ``RENDER-WRITE-001`` among its findings nothing changed on disk; every failure after
        the first replacement carries ``RENDER-WRITE-001`` (also next to ``INPUT-PATH-001``)."""
        ...
