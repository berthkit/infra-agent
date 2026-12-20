"""Writing to the decision log as a condition of an operation, and queries about the end of a
stage's chain (ADR-017; plan Z1.11.7a, D10-D13).

``append_entry`` lists the chain (a broken listing blocks the write), reads its end back to
the last entry of status when the operation rests on it, checks that the operation is still
valid, serializes the entry once and creates its object. After ``EXISTS`` or ``UNKNOWN`` it
reads the key: the same bytes are a success, no object after ``UNKNOWN`` is one retry of the
same bytes, other bytes are another writer's entry, after which the operation is checked
again and the entry goes to the next number with ``prev_hash`` from those bytes. There is at
most one additional ``create``; otherwise ``LOG-WRITE-001`` (or ``LOG-WRITE-002`` when the
operation is no longer valid), both exit code 1.

``record_then`` runs the local update (``stage.yaml``) only after a confirmed write
(ADR-017: the entry before the file). The queries read contents from the newest entry back
to the first match and check the links of what they read (D12); a full check of the chain's
contents is ``infra log verify`` (Z1.11.7d, Z1.11.7b). An entry this version cannot
interpret ends a query and a write with ``LOG-ENTRY-001`` (condition 5): it is never
skipped, and no entry is appended after it, also by a write that does not rest on the
status (plan Z1.8.3a, D6: the newest entry and another operation's entry found at a
conflict are interpreted).
"""

import secrets
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from pydantic import ValidationError

from infra.domain.log.chain import Listing, check_link, check_listing, guard_at
from infra.domain.log.codec import GUARD_LOG, LOG_ENTRY, SOURCE, decode, encode, entry_hash
from infra.domain.log.entry import Entry, EntryDraft, TransitionEntry, complete
from infra.domain.log.keys import ChainRef, object_key
from infra.domain.results import Blocked, Failed, Finding, Location
from infra.ports.decision_log import CreateOutcome, DecisionLog, DecisionLogReader

LOG_WRITE: Final = "LOG-WRITE-001"
LOG_STALE: Final = "LOG-WRITE-002"


@dataclass(frozen=True)
class Recorded:
    """An entry whose write is confirmed."""

    chain: ChainRef
    seq: int
    entry_hash: str
    data: bytes


@dataclass(frozen=True)
class Found:
    """An entry found by a query, with the links up to the chain's end checked."""

    entry: Entry
    data: bytes
    seq: int
    stored_at: datetime | None


@dataclass(frozen=True)
class LastStatus:
    """The operation rests on the last entry of status: the hash of the last ``transition``
    entry, or None when the chain has none."""

    entry_hash: str | None


@dataclass(frozen=True)
class Independent:
    """The entry does not depend on the status (e.g. an approval)."""


Basis = LastStatus | Independent


def new_op_id() -> str:
    """The identifier of one operation: 16 lowercase hex digits (ADR-017)."""
    return secrets.token_hex(8)


def _error(code: str, chain: ChainRef, seq: int | None, message: str) -> Finding:
    address = chain.prefix() if seq is None else object_key(chain, seq)
    return Finding(
        source=SOURCE,
        severity="error",
        code=code,
        message=message,
        location=Location(address=address),
    )


def _stale(chain: ChainRef, seq: int) -> Failed:
    return Failed(
        _error(
            LOG_STALE,
            chain,
            seq,
            "another status entry was written to the stage's log during the operation; "
            "the operation changed no status",
        )
    )


def entries_of(chain: ChainRef, listing: Listing) -> int:
    """The number of entries of ``chain``; ``GUARD-LOG-001`` for a broken listing."""
    findings = check_listing(chain, listing)
    if findings:
        raise Blocked(*findings)
    return len(listing.of(chain))


Read = Callable[[ChainRef, int], bytes | None]


def _walk_back(read: Read, chain: ChainRef, count: int) -> Iterator[tuple[int, bytes]]:
    """The bytes of entries ``count`` down to 1, each with its header, format and link to
    the newer entry checked before it is yielded."""
    newer: bytes | None = None
    for seq in range(count, 0, -1):
        data = read(chain, seq)
        if data is None:
            raise Blocked(guard_at(chain, seq, "the listed entry has no object"))
        findings = check_link(chain, seq, data, None)
        if newer is not None:
            findings.extend(check_link(chain, seq + 1, newer, data))
        if findings:
            raise Blocked(*findings)
        yield seq, data
        newer = data


def _interpret(chain: ChainRef, seq: int, data: bytes) -> Entry:
    """The entry of linked bytes; ``LOG-ENTRY-001`` when this version cannot read it."""
    entry = decode(data)
    if isinstance(entry, Finding):
        if entry.code == GUARD_LOG:
            raise Blocked(guard_at(chain, seq, entry.message))
        raise Failed(_error(LOG_ENTRY, chain, seq, entry.message))
    return entry


def find_listed(
    log: DecisionLogReader, chain: ChainRef, listing: Listing, match: Callable[[Entry], bool]
) -> Found | None:
    """``find_last`` on a listing the caller already has, e.g. one ``list_project`` for
    every chain of a project (plan Z1.8.3b, R2-1)."""
    count = entries_of(chain, listing)
    stored = {item.seq: item.stored_at for item in listing.of(chain)}
    for seq, data in _walk_back(log.read, chain, count):
        entry = _interpret(chain, seq, data)
        if match(entry):
            return Found(entry=entry, data=data, seq=seq, stored_at=stored[seq])
    return None


def find_last(
    log: DecisionLogReader, chain: ChainRef, match: Callable[[Entry], bool]
) -> Found | None:
    """The newest entry of ``chain`` that ``match`` accepts (D12)."""
    return find_listed(log, chain, log.list_chain(chain), match)


def last_entry(log: DecisionLogReader, chain: ChainRef) -> Found | None:
    return find_last(log, chain, lambda _: True)


def _is_status(entry: Entry) -> bool:
    return isinstance(entry, TransitionEntry)


def last_status_entry(log: DecisionLogReader, chain: ChainRef) -> Found | None:
    """The newest ``transition`` entry: kinds without a change of status are skipped."""
    return find_last(log, chain, _is_status)


def last_verified_entry(log: DecisionLogReader, chain: ChainRef) -> Found | None:
    """The newest ``transition`` to ``verified`` from outside the local queue (D13): the
    reference point of bootstrap (Z1.5.8a), never an entry from the client's repository."""
    return find_last(
        log,
        chain,
        lambda entry: (
            isinstance(entry, TransitionEntry) and entry.to == "verified" and not entry.queued
        ),
    )


class Writing:
    """The port during a write, also of the queue's entries (``infra.app.log_queue``, with
    ``note`` at the message's end): its failures become ``LOG-WRITE-001`` with the adapter's
    findings after it (condition 7). After ``EXISTS`` or ``UNKNOWN`` the message is uncertain
    until the key is read and holds another entry: a retry inside the adapter can answer
    ``EXISTS`` on this write's own object (plan Z1.11.7f, D1 f). ``checking`` is the message
    of a caller that only checks so far: nothing of its own can be unwritten yet."""

    def __init__(self, log: DecisionLog, chain: ChainRef, note: str = "") -> None:
        self.log, self.chain, self.note = log, chain, note
        self.uncertain = False
        self.checking: str | None = None

    def failed(self, seq: int | None, *cause: Finding) -> Failed:
        if self.checking is not None:
            message = self.checking
        elif self.uncertain:
            message = (
                "the decision log did not confirm the entry, and it may have been written; "
                "the operation changed no status"
            )
        else:
            message = "the decision log entry was not written; the operation changed no status"
        return Failed(_error(LOG_WRITE, self.chain, seq, message + self.note), *cause)

    def list_chain(self) -> Listing:
        try:
            return self.log.list_chain(self.chain)
        except Failed as error:
            raise self.failed(None, *error.findings) from error

    def read(self, chain: ChainRef, seq: int) -> bytes | None:
        try:
            return self.log.read(chain, seq)
        except Failed as error:
            raise self.failed(seq, *error.findings) from error

    def create(self, seq: int, data: bytes) -> CreateOutcome:
        try:
            outcome = self.log.create(self.chain, seq, data)
        except Failed as error:
            raise self.failed(seq, *error.findings) from error
        self.uncertain = outcome is not CreateOutcome.CREATED
        return outcome


def _tail(read: Read, chain: ChainRef, count: int, basis: Basis) -> bytes | None:
    """The bytes of the chain's last entry, after the check that the operation is valid."""
    if count == 0:
        if isinstance(basis, LastStatus) and basis.entry_hash is not None:
            raise _stale(chain, 1)
        return None
    tail: bytes | None = None
    status: bytes | None = None
    for seq, data in _walk_back(read, chain, count):
        tail = data if tail is None else tail
        entry = _interpret(chain, seq, data)  # never after an entry this version cannot read
        if isinstance(basis, Independent):
            break
        if _is_status(entry):
            status = data
            break
    if isinstance(basis, LastStatus):
        current = None if status is None else entry_hash(status)
        if current != basis.entry_hash:
            raise _stale(chain, count + 1)
    return tail


def _bytes(chain: ChainRef, draft: EntryDraft, seq: int, prev: bytes | None, queued: bool) -> bytes:
    """The entry's bytes; ``LOG-WRITE-001`` when the draft gives no valid entry at ``seq``
    (the last number taken, a value out of range; impl-rv Z1.11.7a r1, 6)."""
    try:
        entry = complete(draft, seq, None if prev is None else entry_hash(prev), queued)
    except ValidationError:
        message = (
            "the decision log entry cannot be built (a number or a field is out of range); "
            "the operation changed no status"
        )
        raise Failed(_error(LOG_WRITE, chain, None, message)) from None
    return encode(entry)


def append_entry(log: DecisionLog, draft: EntryDraft, basis: Basis) -> Recorded:
    """Write the entry of ``draft`` at the end of its chain (D11).

    Raises ``Blocked`` (``GUARD-LOG-001``) for a broken chain, ``Failed`` with
    ``LOG-WRITE-001`` for an unwritten or unconfirmed entry and for one that cannot be
    built (the last number taken, a value out of range), ``LOG-WRITE-002`` for an
    operation that is no longer valid and ``LOG-ENTRY-001`` for an entry this version
    cannot interpret: the chain's end, another operation's entry or one before the
    last entry of status (D6: never written after, an approval included).
    """
    chain = draft.chain()
    writing = Writing(log, chain)
    count = entries_of(chain, writing.list_chain())
    tail = _tail(writing.read, chain, count, basis)
    seq = count + 1
    data = _bytes(chain, draft, seq, tail, log.local_queue)
    retried = False
    while True:
        outcome = writing.create(seq, data)
        if outcome is CreateOutcome.CREATED:
            break
        found = writing.read(chain, seq)
        if found == data:
            break
        if found is not None:
            writing.uncertain = False  # another entry is at the number, so ours is not
        if retried or (found is None and outcome is CreateOutcome.EXISTS):
            raise writing.failed(seq)
        retried = True
        if found is None:  # UNKNOWN and nothing there: the same bytes once more
            continue
        findings = check_link(chain, seq, found, tail)
        if findings:
            raise Blocked(*findings)
        entry = _interpret(chain, seq, found)  # the new end must be readable too (D6)
        if isinstance(basis, LastStatus) and _is_status(entry):
            raise _stale(chain, seq)
        tail, seq = found, seq + 1
        data = _bytes(chain, draft, seq, tail, log.local_queue)
    return Recorded(chain=chain, seq=seq, entry_hash=entry_hash(data), data=data)


def record_then[T](
    log: DecisionLog, draft: EntryDraft, basis: Basis, then: Callable[[Recorded], T]
) -> T:
    """``then`` (the local update) only after the entry's write is confirmed."""
    return then(append_entry(log, draft, basis))
