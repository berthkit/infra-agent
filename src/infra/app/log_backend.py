"""Where a stage's decision log goes: the bucket or the local queue (plan Z1.11.7g, D8, D9;
plan Z1.11.7f, D3).

``log_target`` builds the log's target from ``project.yaml`` and the guard's request: the
``writer`` chain in the mode ``plan``, the ``plan-writer`` chain through ``infra-plan`` of
the backend account in the mode ``human-bootstrap`` (ADR-006).

A log opens for writing (``open_log_for_write``) or for reading (``open_log_for_read``),
never by an argument with a default. Both probe the bucket only for the chain ``bootstrap``
in the mode ``human-bootstrap``: 404 there is the only way to the local queue (ADR-017).
Everywhere else the log opens on the bucket without a probe, and a missing bucket is
``LOG-BUCKET-003`` in the operation itself. A failed probe (a refusal of the role, 403,
another region, a bad answer) is ``Failed``, never the queue.

When the bucket is there and the queue of the chain ``bootstrap`` is not empty, only the
opening for writing sends it, before anything else is written (ADR-006 "Plan B"); opening
for reading stops. Another chain never looks at the queue: its numbers are its own.

An anchor of the caller holds in every state of the queue and the bucket (plan Z1.11.7h,
D5): with an empty queue the bucket must have its entry, and without a bucket the queue.
"""

from collections.abc import Callable
from dataclasses import dataclass

from pydantic import ValidationError

from infra.app.log_queue import require_anchor, send_queue, unsent_findings
from infra.domain.guard.aws_log_protocol import LogTarget
from infra.domain.log.chain import Anchor, Listing
from infra.domain.log.keys import ChainRef
from infra.domain.results import Blocked
from infra.domain.tenancy.check import Tenancy
from infra.ports.aws_identity import WorkerAccess
from infra.ports.aws_log import AwsLogBackend, LockedLog
from infra.ports.decision_log import (
    CreateOutcome,
    DecisionLog,
    DecisionLogReader,
    DecisionQueue,
)

QueueFactory = Callable[[str, str], DecisionQueue]


def log_target(tenancy: Tenancy, access: WorkerAccess, bucket: str, op_id: str) -> LogTarget:
    """The log's target for one command (D9). ``bucket`` is the answer of ``log_bucket``
    (``infra.app.log_bucket``), never a computed name; ``op_id`` is the caller's, one per
    command and the same as in the entries' drafts (ADR-017).

    Raises ``ValueError`` for a backend other than S3, a bucket name S3 would refuse, a
    backend region outside the stage's partition and an ``op_id`` that is no 16 hex digits;
    nothing runs then.
    """
    backend = tenancy.project.backend
    kind: str = backend.type  # a union of one today; the EU backend joins with its ADR
    if kind != "s3":
        msg = f"the decision log needs an S3 backend, not {kind}"
        raise ValueError(msg)
    bootstrap = access.request.mode == "human-bootstrap"
    try:
        return LogTarget(
            bucket=bucket,
            backend_account=backend.account,
            backend_region=backend.region,
            partition=access.request.stage_partition,
            shape="plan-writer" if bootstrap else "writer",
            plan_account=backend.account if bootstrap else None,
            op_id=op_id,
        )
    except ValidationError as exc:
        fields = sorted({".".join(map(str, error["loc"])) or "target" for error in exc.errors()})
        msg = f"the decision log's target is invalid: {', '.join(fields)}"
        raise ValueError(msg) from None


@dataclass(frozen=True)
class OpenedLog:
    """A log open for writing. ``removed``: the files of the queue removed because their
    entries are in the bucket now; the command tells the human to commit that change."""

    log: DecisionLog
    removed: int


class _StageLog:
    """The bucket's log opened for a stage with an environment: it refuses to write to the
    chain ``bootstrap``, whose queue this opening did not check. An entry there before the
    queue is sent would take a number of the queue for the whole retention."""

    def __init__(self, log: DecisionLog) -> None:
        self._log = log

    @property
    def local_queue(self) -> bool:
        return self._log.local_queue

    def list_chain(self, chain: ChainRef) -> Listing:
        return self._log.list_chain(chain)

    def list_project(self) -> Listing:
        return self._log.list_project()

    def read(self, chain: ChainRef, seq: int) -> bytes | None:
        return self._log.read(chain, seq)

    def create(self, chain: ChainRef, seq: int, data: bytes) -> CreateOutcome:
        if chain.environment is None:
            msg = "this log was opened for another stage; open the log of the stage bootstrap"
            raise ValueError(msg)
        return self._log.create(chain, seq, data)


def _without_bucket(access: WorkerAccess, target: LogTarget, backend: AwsLogBackend) -> bool:
    """Whether the bootstrap's probe answered 404; the other modes never ask."""
    return access.request.mode == "human-bootstrap" and not backend.probe_bucket(access, target)


def open_log_for_write(
    access: WorkerAccess,
    target: LogTarget,
    chain: ChainRef,
    backend: AwsLogBackend,
    queue: QueueFactory,
    *,
    anchor: Anchor | None,
) -> OpenedLog:
    """The log for an operation that writes to ``chain``; ``queue(client, project)`` builds
    the local queue. For the chain ``bootstrap`` a queue that is not empty is sent to the
    bucket first (``send_queue``, with its errors), so no own entry can take its numbers.

    ``anchor`` is the last entry of the queue as the bootstrap package's manifest knows it
    (ADR-017): the queue, or the bucket it was sent to, must hold that entry before anything
    is written. Only the chain ``bootstrap`` has such a manifest; ``ValueError`` for another
    one. ``None`` needs a reason in the caller's plan. Open for writing before the first
    reading of the status: opening for reading stops at a queue that is not sent.

    A queue that is not empty is sent only to a bucket with S3 Object Lock and a default
    retention (``GUARD-LOG-002``); with an empty one nothing here checks the protection."""
    if chain.environment is not None:
        if anchor is not None:
            msg = "an anchor belongs to the chain bootstrap"
            raise ValueError(msg)
        opened = backend.open_log(access, target, chain.client, chain.project)
        return OpenedLog(_StageLog(opened), 0)
    missing = _without_bucket(access, target, backend)
    local = queue(chain.client, chain.project)
    if missing:
        if anchor is not None:
            require_anchor(local, chain, anchor)
        return OpenedLog(local, 0)
    log = backend.open_log(access, target, chain.client, chain.project)
    removed = send_queue(local, log, chain, anchor, lambda: backend.bucket_lock(access, target))
    return OpenedLog(log, removed)


def open_log_for_read(
    access: WorkerAccess,
    target: LogTarget,
    chain: ChainRef,
    backend: AwsLogBackend,
    queue: QueueFactory,
) -> DecisionLogReader:
    """The log for an operation that only reads ``chain``: nothing is ever sent or removed.
    For the chain ``bootstrap`` a queue that is not empty is ``Blocked`` (``LOG-QUEUE-001``,
    or the foreign names in it), because the bucket's log may be behind it."""
    if chain.environment is None:
        missing = _without_bucket(access, target, backend)
        local = queue(chain.client, chain.project)
        if missing:
            return local
        unsent = unsent_findings(chain, local.list_chain(chain))
        if unsent:
            raise Blocked(*unsent)
    return backend.open_log(access, target, chain.client, chain.project)


def open_log_for_verify(
    access: WorkerAccess,
    target: LogTarget,
    chain: ChainRef,
    backend: AwsLogBackend,
    queue: QueueFactory,
) -> LockedLog:
    """The bucket's log of ``chain`` for a check of its protection (plan Z1.11.7i, D5): a
    queue of the chain ``bootstrap`` that is not empty is ``Blocked`` as in
    ``open_log_for_read``. Nothing is probed, sent or removed, and the log cannot write."""
    if chain.environment is None:
        unsent = unsent_findings(chain, queue(chain.client, chain.project).list_chain(chain))
        if unsent:
            raise Blocked(*unsent)
    return backend.open_locked(access, target, chain.client, chain.project)
