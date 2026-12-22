"""Port of the decision log's backend on AWS (plan Z1.11.7g, D8).

The application decides between the bucket and the local queue (``infra.app.log_backend``);
the adapter answers the bootstrap's probe and opens the log on the bucket. Both run the log
mode of the AWS subprocess with the guard's ``WorkerAccess``, so every run repeats the
guard's check. The name says AWS because the probe is ``HeadBucket`` and the protection is
S3 Object Lock (ADR-017); the EU backend gets its own port with its ADR (ADR-023, ADR-027).
"""

from dataclasses import dataclass
from typing import Protocol

from infra.domain.guard.aws_log_lock import EntryLock
from infra.domain.guard.aws_log_protocol import LockResult, LogTarget
from infra.domain.log.keys import ChainRef
from infra.ports.aws_identity import WorkerAccess
from infra.ports.decision_log import DecisionLog, DecisionLogReader


@dataclass(frozen=True)
class LockedEntry:
    data: bytes
    lock: EntryLock


class LockedLog(DecisionLogReader, Protocol):
    """The bucket's log for a check of its protection; it has no way to write."""

    @property
    def runs(self) -> int:
        """The runs of the subprocess so far by the backend that opened this log, its
        ``bucket_lock`` included (plan Z1.11.7i, D6)."""
        ...

    def read_locked(self, chain: ChainRef, seq: int) -> LockedEntry | None:
        """``read`` with the entry's retention from the same answer of S3, so both together
        cost no more runs than one of them."""
        ...


class AwsLogBackend(Protocol):
    def probe_bucket(self, access: WorkerAccess, target: LogTarget) -> bool:
        """``True``: the bucket answers in the backend's region; ``False``: 404 only;
        ``Failed`` for anything else (a refusal, another region, a bad answer)."""
        ...

    def bucket_lock(self, access: WorkerAccess, target: LogTarget) -> LockResult:
        """The facts of the bucket's Object Lock configuration, not judged; ``Failed`` for
        anything else, a missing bucket included."""
        ...

    def open_log(
        self, access: WorkerAccess, target: LogTarget, client: str, project: str
    ) -> DecisionLog:
        """The log of one project on the bucket of ``target``; starts nothing."""
        ...

    def open_locked(
        self, access: WorkerAccess, target: LogTarget, client: str, project: str
    ) -> LockedLog:
        """``open_log`` for reading with the retention of the entries; starts nothing."""
        ...
