"""The directories of runs outside the client repository (``~/.infra/runs/<run_id>/``).

Only the adapter puts a path together from a ``run_id``; a consumer that needs the directory
of an existing run gets it from a new method of this port, never by joining paths itself.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True)
class RunDir:
    """A new run: its identifier (16 lowercase hex digits) and its directory, owner only."""

    run_id: str
    path: Path


class RunStore(Protocol):
    """The runs of one user. Every error is ``Failed`` with one ``error`` finding:
    ``RUN-ID-001``, ``RUN-DIR-001``, ``RUN-WRITE-001`` or ``RUN-REPORT-001``."""

    def create_run(self) -> RunDir:
        """A new directory of a run with a new ``run_id``."""
        ...

    def write_report(self, run_id: str, data: bytes) -> None:
        """Create ``report.json`` of an existing run; never overwrites one."""
        ...

    def read_report(self, run_id: str) -> bytes | None:
        """The bytes of ``report.json``. None means "no such run or report": for a consumer
        that needs the report this is an error, never an empty list of requirements."""
        ...
