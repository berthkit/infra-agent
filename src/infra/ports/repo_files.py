"""Files in the client repository, as ``infra init`` sees them (plan Z1.2.2, D4)."""

from pathlib import PurePosixPath
from typing import Protocol

from infra.domain.client_repo import IgnoreScan


class RepoFiles(Protocol):
    """One client repository. Every method raises ``Failed`` for a path the guard rejects."""

    def read_existing(self, rel: PurePosixPath) -> str | None:
        """The text of the file, or None when it does not exist."""
        ...

    def exists(self, rel: PurePosixPath) -> bool:
        """Whether the file exists, without reading it."""
        ...

    def create_new(self, rel: PurePosixPath, data: bytes) -> bool:
        """Create the file with ``data``; False (and no change) when it already exists."""
        ...

    def scan_nested_gitignores(self) -> IgnoreScan:
        """The .gitignore files below the root, without .git and .terraform."""
        ...

    def has_client_file(self) -> bool:
        """Whether client.yaml exists in the root."""
        ...

    def parent_client_level(self) -> int | None:
        """How many levels above the root the nearest client.yaml is, or None."""
        ...

    def remove_stale_temp_files(self) -> list[PurePosixPath]:
        """Remove what an interrupted run left behind; returns what was removed, sorted."""
        ...
