"""Builders of decision log entries and the in-memory fake of the port (plan Z1.11.7a, D14).

A helper module like ``fs_links``: tests of other tasks (Z1.7.1, Z1.5.9, Z1.8.3a) import it.
Values are examples only: account ``123456789012`` and hashes of one repeated digit.
"""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from infra.domain.approval.document import (
    ApprovalDocument,
    BootstrapException,
    MfaSetting,
    document_hash,
)
from infra.domain.log.chain import Listed, Listing
from infra.domain.log.codec import MAX_ENTRY_BYTES, encode, entry_hash
from infra.domain.log.entry import (
    Approval,
    ApprovalDraft,
    AwsRoleActor,
    Entry,
    EntryDraft,
    TransitionDraft,
    complete,
)
from infra.domain.log.keys import ChainRef, object_key, parse_object_key, project_prefix
from infra.domain.results import Failed, Finding
from infra.domain.stage import Status, state_key
from infra.ports.decision_log import CreateOutcome

CLIENT, PROJECT = "acme", "shop"
PROD = ChainRef(CLIENT, PROJECT, "prod", "data")
BOOT = ChainRef(CLIENT, PROJECT, None, "bootstrap")
ACTOR = AwsRoleActor(
    kind="aws-role",
    account="123456789012",
    role_arn="arn:aws:iam::123456789012:role/infra-plan",
)
TIME = "2026-12-01T10:00:00Z"
STORED_AT = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


def op_id(n: int) -> str:
    return f"{n:016x}"


def _common(chain: ChainRef, op: int) -> dict[str, Any]:
    return {
        "client": chain.client,
        "project": chain.project,
        "environment": chain.environment,
        "stage": chain.stage,
        "state_key": state_key(chain.project, chain.environment, chain.stage),
        "actor": ACTOR,
        "run_id": None,
        "op_id": op_id(op),
        "tool_version": "0.1.0",
        "mfa": "not-applicable",
        "time": TIME,
    }


def transition(
    chain: ChainRef = PROD,
    *,
    from_: Status = "spec-approved",
    to: Status = "package-ready",
    op: int = 1,
    **changes: Any,
) -> TransitionDraft:
    fields: dict[str, Any] = _common(chain, op) | {
        "kind": "transition",
        "from_": from_,
        "to": to,
        "spec_hash": "1" * 64,
        "render_hash": "2" * 64,
        "plan_hash": None,
        "lineage": None,
        "serial": None,
        "policy_codes": (),
        "approvals": (),
    }
    return TransitionDraft(**(fields | changes))


def _envelope(chain: ChainRef, op: int) -> dict[str, Any]:
    return {
        "schema": "infra.approval/v0",
        "client": chain.client,
        "project": chain.project,
        "environment": chain.environment,
        "stage": chain.stage,
        "op_id": op_id(op),
        "plan_hash": None,
    }


def exception_document(
    chain: ChainRef = BOOT, *, op: int = 2, spec: str = "3" * 64, **changes: Any
) -> BootstrapException:
    """The approval of a plan on a human's credentials in the bootstrap stage ``chain``."""
    fields = _envelope(chain, op) | {
        "kind": "bootstrap-exception",
        "spec_hash": spec,
        "account": "123456789012",
    }
    return BootstrapException(**(fields | changes))


def mfa_document(chain: ChainRef = BOOT, *, op: int = 2, **changes: Any) -> MfaSetting:
    fields = _envelope(chain, op) | {
        "kind": "mfa-setting",
        "spec_hash": None,
        "identity_source": "identity-center",
    }
    return MfaSetting(**(fields | changes))


def approval(
    chain: ChainRef = BOOT,
    *,
    op: int = 2,
    spec: str = "3" * 64,
    document: ApprovalDocument | None = None,
) -> ApprovalDraft:
    """An approval entry of ``chain``, a bootstrap stage (condition 15)."""
    shown = exception_document(chain, op=op, spec=spec) if document is None else document
    body = Approval(
        document=shown, document_hash=document_hash(shown), method="tty", proof_hash="4" * 64
    )
    return ApprovalDraft(**(_common(chain, op) | {"kind": "approval", "approval": body}))


def chain_bytes(drafts: list[EntryDraft], *, queued: bool = False) -> list[bytes]:
    """The bytes of a valid chain of ``drafts``, entry 1 first."""
    result: list[bytes] = []
    for seq, draft in enumerate(drafts, start=1):
        prev = entry_hash(result[-1]) if result else None
        result.append(encode(complete(draft, seq, prev, queued)))
    return result


def entry_bytes(draft: EntryDraft, seq: int, prev: bytes | None, *, queued: bool = False) -> bytes:
    entry: Entry = complete(draft, seq, None if prev is None else entry_hash(prev), queued)
    return encode(entry)


def listing_of(chain: ChainRef, count: int) -> Listing:
    """A clean listing of entries 1..count of ``chain``."""
    return Listing(
        entries=tuple(Listed(chain, seq, 1, False, STORED_AT) for seq in range(1, count + 1)),
        foreign=(),
    )


# --- the fake of the port ------------------------------------------------------------

Fault = Callable[["MemoryDecisionLog", ChainRef, int, bytes], CreateOutcome | None]
FAKE_CODE = "FAKE-LOG-001"


def port_failure() -> Finding:
    return Finding(source="fake", severity="error", code=FAKE_CODE, message="the fake failed")


def deny() -> Fault:
    """``create`` fails before writing anything."""

    def fault(_log: MemoryDecisionLog, _chain: ChainRef, _seq: int, _data: bytes) -> None:
        raise Failed(port_failure())

    return fault


def lose_response() -> Fault:
    """The object is written, the response lost."""

    def fault(log: MemoryDecisionLog, chain: ChainRef, seq: int, data: bytes) -> CreateOutcome:
        log.put(chain, seq, data)
        return CreateOutcome.UNKNOWN

    return fault


def outcome_only(outcome: CreateOutcome) -> Fault:
    """``create`` reports ``outcome`` and writes nothing."""

    def fault(_log: MemoryDecisionLog, _chain: ChainRef, _seq: int, _data: bytes) -> CreateOutcome:
        return outcome

    return fault


def race(other: bytes) -> Fault:
    """Another writer creates the key with ``other`` just before this ``create``."""

    def fault(log: MemoryDecisionLog, chain: ChainRef, seq: int, _data: bytes) -> None:
        log.put(chain, seq, other)

    return fault


class MemoryDecisionLog:
    """The port in memory, with injected faults, tampering and counters of calls."""

    def __init__(
        self, client: str = CLIENT, project: str = PROJECT, *, local_queue: bool = False
    ) -> None:
        self.client, self.project = client, project
        self.local_queue = local_queue
        self.objects: dict[str, list[bytes | None]] = {}  # key -> versions; None: delete marker
        self.order: dict[str, int] = {}
        self.create_faults: list[Fault] = []
        self.fail_lists = False
        self.fail_reads = False
        self.reads = 0
        self.creates = 0

    def _check(self, chain: ChainRef) -> None:
        if (chain.client, chain.project) != (self.client, self.project):
            msg = "the chain belongs to another project"
            raise ValueError(msg)

    def put_raw(self, key: str, data: bytes | None) -> None:
        """A new version of any key (a delete marker for None), as tampering would."""
        self.order.setdefault(key, len(self.order))
        self.objects.setdefault(key, []).append(data)

    def put(self, chain: ChainRef, seq: int, data: bytes | None) -> None:
        self.put_raw(object_key(chain, seq), data)

    def _listing(self, prefix: str, chain: ChainRef | None) -> Listing:
        if self.fail_lists:
            raise Failed(port_failure())
        entries: list[Listed] = []
        foreign: list[str] = []
        for key in sorted(k for k in self.objects if k.startswith(prefix)):
            versions = self.objects[key]
            parsed = parse_object_key(self.client, self.project, key)
            if parsed is None:
                foreign.append(key)
            elif chain is None or parsed[0] == chain:
                stored = STORED_AT + timedelta(seconds=self.order[key])
                entries.append(
                    Listed(parsed[0], parsed[1], len(versions), versions[-1] is None, stored)
                )
        entries.sort(key=lambda item: (item.chain.sort_key(), item.seq))
        return Listing(tuple(entries), tuple(foreign))

    def list_chain(self, chain: ChainRef) -> Listing:
        self._check(chain)
        return self._listing(chain.prefix(), chain)

    def list_project(self) -> Listing:
        return self._listing(project_prefix(self.client, self.project), None)

    def read(self, chain: ChainRef, seq: int) -> bytes | None:
        self._check(chain)
        self.reads += 1
        if self.fail_reads:
            raise Failed(port_failure())
        versions = self.objects.get(object_key(chain, seq))
        data = versions[-1] if versions else None
        if data is not None and len(data) > MAX_ENTRY_BYTES:
            raise Failed(port_failure())
        return data

    def create(self, chain: ChainRef, seq: int, data: bytes) -> CreateOutcome:
        self._check(chain)
        self.creates += 1
        if self.create_faults:
            outcome = self.create_faults.pop(0)(self, chain, seq, data)
            if outcome is not None:
                return outcome
        key = object_key(chain, seq)
        if key in self.objects:
            return CreateOutcome.EXISTS
        self.put(chain, seq, data)
        return CreateOutcome.CREATED
