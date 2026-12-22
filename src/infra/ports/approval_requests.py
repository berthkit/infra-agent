"""``approvals.yaml`` of one stage in the client repository (plan Z1.8.3e, D1, W7, W10).

The adapter puts the path together only from identifiers: an argument that is not one (a
separator, ``..``, an empty or absolute path) is a stage that is not in this repository.
"""

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class StageRequests:
    """The file of a stage: its repository-relative POSIX path and its text (None: no file)."""

    shown: str
    text: str | None


class RequestFiles(Protocol):
    def read(self, project: str, environment: str | None, stage: str) -> StageRequests | None:
        """The file of the stage (``environment`` None for the project's ``bootstrap``), or
        None when the stage is not in this repository or a directory on its path is in other
        letter case (nothing is read). ``Failed``: ``INPUT-READ-001``, ``INPUT-PATH-001`` (a
        link, a junction, a hard link), ``CONTEXT-PATH-001`` (the file in other letter case)."""
        ...
