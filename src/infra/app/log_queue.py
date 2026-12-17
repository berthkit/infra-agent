"""The queue before bootstrap as a whole: its full check and its sending to the log bucket
(ADR-006 "Plan B", ADR-013, ADR-017; plan Z1.11.7f, D4-D9).

``check_queue`` is one check for ``infra log verify`` and for the sending (D9), so the command
says offline what the sending will say: the whole chain through ``verify_chain``, foreign
names, and ``queued: true`` in every entry this version can interpret (D6). An entry with
``queued: false`` from a file of the client's repository would become the trusted reference
point of bootstrap in the bucket (``last_verified_entry``). Findings name files and numbers,
never values of an entry.

``send_queue`` is the only way from the queue to the bucket, and only ``open_log_for_write``
calls it (D3). An entry in the bucket stays until the end of its retention, so everything
that can be wrong is checked before the first ``create``: the whole queue and the entries
both sides have. Entries go one by one with the bytes of that one reading and their own
numbers; every file is then compared with what the bucket gives back, and only after that
the copies are removed, from the last one, so an interruption at any point leaves a valid
beginning of the chain and the next run goes on from there. A stop is never retried here.

The last check before the first ``create`` is the bucket's Object Lock (plan Z1.11.7h, D4):
its default retention covers only objects written after it was set, so an entry sent too
early would stay without one. It runs also when only the removal is left, and never with an
empty queue: an ordinary write does not check the protection, the verification of the log
does (ADR-017). Until the project can declare its retention (Z1.4.2), "protected" means
Object Lock with any mode and period, not those of the project.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Final

from infra.app.decision_log import Writing, entries_of
from infra.domain.guard.aws_log_lock import judge_bucket_lock
from infra.domain.guard.aws_log_protocol import LockResult
from infra.domain.log.chain import MAX_FOREIGN, MAX_NAME, Anchor, Listing, verify_chain
from infra.domain.log.codec import GUARD_LOG, SOURCE, decode, entry_hash
from infra.domain.log.keys import ChainRef, object_key
from infra.domain.log.local import queue_chain_dir, queue_path, queue_project_dir
from infra.domain.results import Blocked, Failed, Finding, Location
from infra.ports.decision_log import CreateOutcome, DecisionLog, DecisionLogReader, DecisionQueue

_CRLF: Final = (
    " The file has CRLF line endings, which change its bytes: add '* text=auto eol=lf' to "
    ".gitattributes (infra init writes it) and run 'git add --renormalize .'."
)
_FOREIGN: Final = (
    "a name outside the queue's scheme is in the queue; remove it if it is not an entry"
)
_NOT_QUEUED: Final = (
    "an entry of the queue must have 'queued' true; this one claims to come from the log bucket"
)

LOG_FILE: Final = "LOG-FILE-001"
LOG_QUEUE: Final = "LOG-QUEUE-001"
_UNSENT: Final = (
    "the queue of the stage bootstrap has entries that are not confirmed in the log bucket, so"
    " the log there may be incomplete. If someone has sent the queue already, update your"
    " branch; otherwise run the operation that changes the status of the stage bootstrap"
    " (usually infra verify of the bootstrap): it sends the queue first"
)
_OTHER_ENTRY: Final = (
    "the log bucket has another entry at the number of this entry of the queue; nothing was"
    " removed, and no further entry is sent"
)
_CHANGED: Final = (
    "The queue changed while its entries were being sent; no file was removed. Run the command"
    " again: the sending goes on from there."
)
_RESUME: Final = "; the files of the queue stay, and the next run goes on with the sending"
# Before the first ``create`` of a run: an entry of the queue may be in the bucket already, so
# the message speaks of this run only (impl-rv Z1.11.7f r1, 1).
_CHECKING: Final = (
    "the log bucket could not be checked before the sending of the queue, so this run sent"
    " nothing; the operation changed no status"
)
_NO_OBJECT: Final = "the listed entry has no object in the log bucket"
_CHECKING_ANCHOR: Final = (
    "the log bucket could not be checked for the last entry the bootstrap package knows, so"
    " nothing was written; the operation changed no status"
)
_RESTORE: Final = (
    ". Restore the files of the queue from the history of the repository; without them the"
    " bootstrap has to start anew (ADR-006, ADR-013)"
)
_UNTOUCHED: Final = " This run sent nothing, and the files of the queue are untouched."


@dataclass(frozen=True)
class CheckedQueue:
    """One reading of the queue: each file's bytes once (plan-rv Z1.11.7f r1, note 3)."""

    contents: dict[int, bytes]
    findings: tuple[Finding, ...]  # all blocked, sorted; empty for an intact queue


def _blocked(message: str, path: PurePosixPath, address: str | None = None) -> Finding:
    location = Location(path=path.as_posix(), address=address)
    return Finding(
        source=SOURCE, severity="blocked", code=GUARD_LOG, message=message, location=location
    )


def foreign_findings(project: str, names: tuple[str, ...]) -> list[Finding]:
    """Names relative to the project's queue directory, already sanitized by the adapter;
    the directory in ``path``, the name in ``address`` (plan Z1.11.7d, condition 9)."""
    project_dir = queue_project_dir(project)
    found: list[Finding] = []
    for name in names[:MAX_FOREIGN]:
        parent, _, base = name.rpartition("/")
        directory = project_dir / parent if parent else project_dir
        found.append(_blocked(_FOREIGN, directory, base[:MAX_NAME] or "?"))
    if len(names) > MAX_FOREIGN:
        more = f"{len(names) - MAX_FOREIGN} more names outside the queue's scheme"
        found.append(_blocked(more, project_dir))
    return found


def _at_files(
    chain: ChainRef, seqs: Iterable[int], findings: list[Finding], crlf: set[int]
) -> list[Finding]:
    """Findings of ``verify_chain`` moved from the object key to the entry's file (plan
    Z1.11.7d, D10), with the advice on CRLF for a file that has it (D13). The keys are built
    here from numbers, so no name from the disk is parsed."""
    by_key = {object_key(chain, seq): seq for seq in seqs}
    moved: list[Finding] = []
    for finding in findings:
        address = "" if finding.location is None else finding.location.address or ""
        seq = by_key.get(address)
        path = queue_chain_dir(chain) if seq is None else queue_path(chain, seq)
        moved.append(_blocked(finding.message + (_CRLF if seq in crlf else ""), path))
    return moved


def check_queue(
    queue: DecisionLogReader, chain: ChainRef, listing: Listing, anchor: Anchor | None
) -> CheckedQueue:
    """Every check of the listed queue of ``chain``, with the bytes it read."""
    contents: dict[int, bytes] = {}
    findings = foreign_findings(chain.project, listing.foreign)
    for item in listing.of(chain):
        data = queue.read(chain, item.seq)
        if data is None:  # dropped from the listing too, so the chain reports the gap
            gone = "the listed entry's file went away during the check"
            findings.append(_blocked(gone, queue_path(chain, item.seq)))
            continue
        contents[item.seq] = data
        entry = decode(data)
        if not isinstance(entry, Finding) and not entry.queued:
            findings.append(_blocked(_NOT_QUEUED, queue_path(chain, item.seq)))
    entries = tuple(item for item in listing.entries if item.seq in contents)
    checked = verify_chain(chain, Listing(entries, ()), contents, anchor)
    crlf = {seq for seq, data in contents.items() if b"\r\n" in data}
    seqs = contents.keys() | ({anchor.seq} if anchor is not None else set())
    findings.extend(_at_files(chain, seqs, checked, crlf))
    return CheckedQueue(contents, tuple(sorted(findings, key=Finding.sort_key)))


def require_anchor(queue: DecisionLogReader, chain: ChainRef, anchor: Anchor) -> None:
    """Before the queue takes an own entry because there is no bucket yet: ``Blocked`` unless
    it is intact and holds ``anchor``. A queue that is gone or cut short would give the number
    of a lost entry to another one (plan Z1.11.7h, D5). A bucket deleted after the sending
    looks the same from here, and the stop is as right."""
    findings = check_queue(queue, chain, queue.list_chain(chain), anchor).findings
    at = Location(path=queue_path(chain, anchor.seq).as_posix())
    if findings:
        raise Blocked(
            *(
                item.model_copy(update={"message": item.message + _RESTORE})
                if item.location == at and not item.message.endswith(_CRLF)
                else item
                for item in findings
            )
        )


def unsent_findings(chain: ChainRef, listing: Listing) -> list[Finding]:
    """Why the bucket's log of ``chain`` cannot be read yet: ``LOG-QUEUE-001`` for entries in
    the queue, and each foreign name as ``infra log verify`` reports it (D7, D8)."""
    findings = foreign_findings(chain.project, listing.foreign)
    if listing.entries:
        findings.append(
            Finding(
                source=SOURCE,
                severity="blocked",
                code=LOG_QUEUE,
                message=_UNSENT,
                location=Location(path=queue_chain_dir(chain).as_posix()),
            )
        )
    return sorted(findings, key=Finding.sort_key)


def _unreadable(chain: ChainRef, contents: dict[int, bytes]) -> list[Finding]:
    """``LOG-ENTRY-001`` at the file of every entry this version cannot interpret."""
    found: list[Finding] = []
    for seq, data in sorted(contents.items()):
        entry = decode(data)
        if isinstance(entry, Finding):
            location = Location(path=queue_path(chain, seq).as_posix())
            found.append(entry.model_copy(update={"location": location}))
    return found


def _compare(writing: Writing, contents: dict[int, bytes], last: int) -> None:
    """Entries ``last`` down to 1 of the bucket are the queue's, byte for byte; downwards,
    because the adapter reads a batch of older entries in one run."""
    for seq in range(last, 0, -1):
        found = writing.read(writing.chain, seq)
        if found is None:
            path, key = queue_path(writing.chain, seq), object_key(writing.chain, seq)
            raise Blocked(_blocked(_NO_OBJECT, path, key))
        if found != contents[seq]:
            raise Blocked(_other_entry(writing.chain, seq))


def _find_anchor(writing: Writing, anchor: Anchor, stored: int) -> None:
    """``anchor``, past the end of the queue, is an entry of the bucket: the whole queue was
    sent once. Otherwise the end of the queue, or all of it, is lost, and nothing is sent."""
    found = writing.read(writing.chain, anchor.seq) if anchor.seq <= stored else None
    if found is None or entry_hash(found) != anchor.entry_hash:
        message = "neither the queue nor the log bucket has the anchor's entry at its position"
        path, key = queue_path(writing.chain, anchor.seq), object_key(writing.chain, anchor.seq)
        raise Blocked(_blocked(message + _RESTORE, path, key))


def _require_lock(writing: Writing, lock: Callable[[], LockResult]) -> None:
    """The bucket keeps what is sent to it; otherwise ``Blocked`` (``GUARD-LOG-002``)."""
    try:
        facts = lock()
    except Failed as error:
        raise writing.failed(None, *error.findings) from error
    found = judge_bucket_lock(facts, None).findings
    if found:
        raise Blocked(
            *(item.model_copy(update={"message": item.message + _UNTOUCHED}) for item in found)
        )


def _other_entry(chain: ChainRef, seq: int) -> Finding:
    return _blocked(_OTHER_ENTRY, queue_path(chain, seq), object_key(chain, seq))


def _send(writing: Writing, seq: int, data: bytes) -> None:
    """One ``create``; any outcome but ``CREATED`` is settled by reading the key."""
    if writing.create(seq, data) is CreateOutcome.CREATED:
        return
    found = writing.read(writing.chain, seq)
    if found is None:
        raise writing.failed(seq)
    if found != data:
        raise Blocked(_other_entry(writing.chain, seq))


def send_queue(
    queue: DecisionQueue,
    log: DecisionLog,
    chain: ChainRef,
    anchor: Anchor | None,
    lock: Callable[[], LockResult],
) -> int:
    """Send the queue of ``chain`` to ``log`` and remove its files; how many were removed.
    ``lock`` reads the Object Lock configuration of the bucket behind ``log``. An empty queue
    sends nothing, but the bucket must still have the ``anchor``.

    Raises ``Blocked`` (``GUARD-LOG-001``) for a broken queue, an ``anchor`` that neither the
    queue nor the bucket holds, a broken listing of the bucket and another entry at a number
    of the queue, and (``GUARD-LOG-002``) for a bucket without protection; ``Failed`` with
    ``LOG-ENTRY-001`` for an entry this version cannot interpret, ``LOG-WRITE-001`` for an
    entry that is not written or not confirmed and for a failed check of the bucket, and
    ``LOG-FILE-001`` for a file that cannot be read or removed and for a queue changed
    meanwhile.
    """
    listing = queue.list_chain(chain)
    empty = not listing.entries and not listing.foreign
    if empty and anchor is None:
        return 0
    # The anchor's copy may be gone already after an interrupted removal: the entry is then
    # looked for in the bucket, before anything is sent or removed.
    beyond = anchor if anchor is not None and anchor.seq > len(listing.entries) else None
    checked = check_queue(queue, chain, listing, anchor if beyond is None else None)
    if checked.findings:
        raise Blocked(*checked.findings)
    contents, last = checked.contents, len(checked.contents)
    unreadable = _unreadable(chain, contents)
    if unreadable:
        raise Failed(*unreadable)
    writing = Writing(log, chain, "" if empty else _RESUME)
    writing.checking = _CHECKING_ANCHOR if empty else _CHECKING
    stored = entries_of(chain, writing.list_chain())
    if beyond is not None:
        _find_anchor(writing, beyond, stored)
    if empty:
        return 0
    _compare(writing, contents, min(stored, last))
    _require_lock(writing, lock)
    writing.checking = None
    if stored < last:
        for seq in range(stored + 1, last + 1):
            _send(writing, seq, contents[seq])
        writing.uncertain = True  # from here on entries of this run are in the bucket
        if entries_of(chain, writing.list_chain()) < last:
            raise writing.failed(last)
        _compare(writing, contents, last)
    if queue.list_chain(chain) != listing:
        raise Failed(
            Finding(
                source=SOURCE,
                severity="error",
                code=LOG_FILE,
                message=_CHANGED,
                location=Location(path=queue_chain_dir(chain).as_posix()),
            )
        )
    for seq in range(last, 0, -1):
        queue.remove(chain, seq, contents[seq])
    return last
