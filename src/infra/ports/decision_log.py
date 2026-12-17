"""The decision log of one project of one client (ADR-017; plan Z1.11.7a, D10).

Names are neutral towards S3 (P11): the adapters are the local queue (Z1.11.7d), S3 with
Object Lock (Z1.11.7b) and later a backend in the EU. ``create`` never overwrites; the
idempotence of a write lives once, in ``infra.app.decision_log``.

Three protocols, so the type says what a caller may do (plan Z1.11.7f, D2): a log opened for
reading is ``DecisionLogReader``, ``DecisionLog`` adds ``create``, and only the local queue
(``DecisionQueue``) removes, a copy whose bytes are already in the log bucket.
"""

from enum import Enum
from typing import Protocol

from infra.domain.log.chain import Listing
from infra.domain.log.keys import ChainRef


class CreateOutcome(Enum):
    CREATED = "created"
    EXISTS = "exists"  # the key existed already; nothing was overwritten
    UNKNOWN = "unknown"  # the outcome is unknown (a lost response, 409 in S3)


class DecisionLogReader(Protocol):
    """The log of one project of one client, without writing. Every method raises ``Failed``
    for a failure after which nothing was written; a chain of another project is a
    ValueError (a bug in infra)."""

    @property
    def local_queue(self) -> bool:
        """Whether entries go to the local queue before bootstrap (``queued`` in the entry)."""
        ...

    def list_chain(self, chain: ChainRef) -> Listing:
        """The entries of ``chain`` and foreign names under its prefix, without contents."""
        ...

    def list_project(self) -> Listing:
        """The entries of every chain of the project and foreign names under its prefix."""
        ...

    def read(self, chain: ChainRef, seq: int) -> bytes | None:
        """The bytes of one entry, or None when there is no object; ``Failed`` above
        ``MAX_ENTRY_BYTES``."""
        ...


class DecisionLog(DecisionLogReader, Protocol):
    def create(self, chain: ChainRef, seq: int, data: bytes) -> CreateOutcome:
        """Create the entry's object only if the key is free."""
        ...


class DecisionQueue(DecisionLog, Protocol):
    """The local queue before bootstrap (``local_queue`` is true)."""

    def remove(self, chain: ChainRef, seq: int, data: bytes) -> None:
        """Remove the copy of entry ``seq``, whose bytes ``data`` the caller has read back
        from the log bucket. No file is a success; ``Failed``, with the file kept, when it
        holds other bytes, has another link or cannot be removed."""
        ...
