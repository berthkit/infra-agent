"""The files of one environment of one project: read by ``infra validate`` and ``infra
blueprint expand``, written by the latter (plan Z1.3.10c, D2, D7, D8; plan Z1.3.9, D8)."""

from collections.abc import Sequence
from pathlib import PurePosixPath
from typing import Protocol

from infra.domain.spec.layout import StageListing


class EnvironmentReader(Protocol):
    """``projects/<project>/envs/<environment>/``, read only. Every method raises ``Failed``
    for a path the guard rejects."""

    def entries(self) -> StageListing:
        """The entries of ``stages/`` with their spelling on disk and the findings of the
        listing; no ``stages/`` (or no environment directory) is an empty listing."""
        ...

    def read(self, stage: str) -> str:
        """The text of ``stages/<stage>/spec.yaml``; ``Failed`` as any read of a human's file."""
        ...


class EnvironmentFiles(EnvironmentReader, Protocol):
    """The same directory, also written."""

    def create(self, files: Sequence[tuple[str, bytes]]) -> tuple[PurePosixPath, ...]:
        """Create the directories that are missing, each ``stages/<stage>/`` and its spec.yaml
        with the bytes, all or nothing; the paths created, in the order of creation.

        ``Failed`` after removing what this call created: ``BLUEPRINT-STAGE-002`` (without a
        field) when a stage's directory appeared meanwhile, ``BLUEPRINT-WRITE-001`` or
        ``INPUT-PATH-001`` for the write, and ``BLUEPRINT-CLEANUP-001`` for each entry left.
        """
        ...
