"""``infra log verify-bucket``: the chain of one stage in the log bucket and its protection
(ADR-017, the integrity at reading and the protection; plan Z1.11.7i, D4, D5, D7, D8).

The chain is the stage of the current directory; the bucket only the frozen name of
``names.lock.yaml`` (``log_bucket``). Behind the account guard, with its ``WorkerAccess``:
the bucket's Object Lock configuration, the listing, then every entry read back from the end
with its retention, 2 + ⌈n/16⌉ runs of the subprocess for a clean chain.

Every finding comes at once: ``GUARD-LOG-001`` for the chain, ``GUARD-LOG-002`` for the
protection, against the bucket's own default retention, because no project declares one yet
(``expectation`` is ``unchecked`` until Z1.4.2). A listed entry without contents (a delete
marker, or no object at the read) is a finding under its key, never skipped, and so is an
anchor on it. The findings of the listing and of the entries' retention are cut to
``MAX_SHOWN`` and one with the number of the rest. A failed run is ``Failed`` (exit code 1),
never a result; findings are ``Blocked`` with the whole data, a stop before the first run of
the log without it.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from pydantic import JsonValue

from infra.app.decision_log import new_op_id
from infra.app.guard import GuardedSession
from infra.app.log_backend import QueueFactory, log_target, open_log_for_verify
from infra.app.log_bucket import log_bucket
from infra.app.log_verify import LOG_VERIFY
from infra.domain.catalog.models import Catalog
from infra.domain.guard.aws_log_lock import (
    YEAR_DAYS,
    Expectation,
    entry_lock_findings,
    judge_bucket_lock,
)
from infra.domain.guard.aws_log_protocol import LockResult
from infra.domain.log.chain import Anchor, check_listing, guard_at, verify_chain
from infra.domain.log.codec import SOURCE
from infra.domain.log.keys import ChainRef, object_key
from infra.domain.results import Blocked, Failed, Finding
from infra.ports.aws_log import AwsLogBackend
from infra.ports.names_lock import NamesLockFiles

MAX_SHOWN: Final = 10
_NO_STAGE: Final = (
    "infra log verify-bucket checks the decision log of one stage, and this directory has no"
    " stage: change to the directory of the stage (or of the project's bootstrap)."
)
_PARTITION: Final = "the region of the backend in project.yaml must be in the stage's partition"
_NO_OBJECT: Final = "the listed entry has no object"  # as app/decision_log.py (A13)
_ANCHOR_UNREAD: Final = "the entry at the anchor's position has no contents to compare"
_UNCHECKED: Final = "The expected mode and period were not checked: project.yaml declares none yet."
_NO_ANCHOR: Final = "Without --anchor the check cannot see an end cut off or a whole chain deleted."


@dataclass(frozen=True)
class BucketVerifyResult:
    chain: ChainRef
    bucket: str
    entries: int
    anchor: bool  # whether an anchor was given and checked
    runs: int
    lock: LockResult
    expectation: Expectation

    def _days(self) -> int | None:
        return self.lock.years * YEAR_DAYS if self.lock.years is not None else self.lock.days

    def data(self) -> dict[str, JsonValue]:
        return {
            "project": self.chain.project,
            "environment": self.chain.environment,
            "stage": self.chain.stage,
            "bucket": self.bucket,
            "entries": self.entries,
            "anchor": self.anchor,
            "runs": self.runs,
            "object_lock": {
                "enabled": self.lock.enabled,
                "mode": self.lock.mode,
                "days": self._days(),
                "event_hold": self.lock.event_hold,
            },
            "expectation": self.expectation,
        }

    def text(self) -> str:
        chain = self.chain
        name = chain.stage if chain.environment is None else f"{chain.environment}/{chain.stage}"
        noun = "entry" if self.entries == 1 else "entries"
        runs = "run" if self.runs == 1 else "runs"
        days = self._days()  # only at exit code 0: a mode and a period, no event hold
        lines = [
            f"log bucket {self.bucket}\n",
            f"chain {name}: {self.entries} {noun}, {self.runs} {runs} of the subprocess\n",
            f"Object Lock: {self.lock.mode}, {days} day{'' if days == 1 else 's'}\n",
            f"{_UNCHECKED}\n",
        ]
        if not self.anchor:
            lines.append(f"{_NO_ANCHOR}\n")
        return "".join(lines)


def _capped(findings: Sequence[Finding], what: str) -> list[Finding]:
    """At most ``MAX_SHOWN`` findings in their order, then one with the number of the rest."""
    if len(findings) <= MAX_SHOWN:
        return list(findings)
    rest = f"{len(findings) - MAX_SHOWN} more {what}"
    return [
        *findings[:MAX_SHOWN],
        findings[0].model_copy(update={"message": rest, "location": None}),
    ]


def verify_log_bucket(
    session: GuardedSession,
    locks: NamesLockFiles,
    queue: QueueFactory,
    backend: AwsLogBackend,
    catalog: Catalog,
    anchor: Anchor | None,
) -> BucketVerifyResult:
    """The result of a clean chain; raises ``Blocked`` (2) with its findings and ``Failed`` (1).

    ``catalog`` is the one of AWS; the tenancy and the context come only from ``session``."""
    context, tenancy, access = session.context, session.tenancy, session.worker
    if context.project is None or context.stage is None:
        raise Failed(Finding(source=SOURCE, severity="error", code=LOG_VERIFY, message=_NO_STAGE))
    chain = ChainRef(context.client, context.project, context.environment, context.stage)
    bucket = log_bucket(tenancy, locks, catalog)
    try:
        target = log_target(tenancy, access, bucket, new_op_id())
    except ValueError as error:  # project.yaml passes, the stage's partition does not
        message = f"{error}; {_PARTITION}"
        raise Failed(
            Finding(source=SOURCE, severity="error", code=LOG_VERIFY, message=message)
        ) from None
    log = open_log_for_verify(access, target, chain, backend, queue)
    facts = backend.bucket_lock(access, target)
    judged = judge_bucket_lock(facts, None)
    listing = log.list_chain(chain)
    listed = listing.of(chain)
    contents: dict[int, bytes] = {}
    unread: dict[int, Finding] = {}
    retention: dict[int, tuple[Finding, ...]] = {}
    for item in reversed(listed):  # from the end: a batch serves the lower numbers (F8)
        if item.deleted:
            continue  # check_listing reports the delete marker
        entry = log.read_locked(chain, item.seq)
        if entry is None:
            unread[item.seq] = guard_at(chain, item.seq, _NO_OBJECT)
            continue
        contents[item.seq] = entry.data
        key = object_key(chain, item.seq)
        retention[item.seq] = entry_lock_findings(key, item.stored_at, entry.lock, judged.retention)
    checked, misplaced = anchor, []
    if (
        anchor is not None
        and anchor.seq not in contents
        and any(i.seq == anchor.seq for i in listed)
    ):
        checked, misplaced = None, [guard_at(chain, anchor.seq, _ANCHOR_UNREAD)]
    in_listing = check_listing(chain, listing)
    gone = {object_key(chain, i.seq) for i in listed if i.deleted}  # never cut, as `unread`
    marked = [f for f in in_listing if f.location and f.location.address in gone]
    # verify_chain starts with the findings of check_listing; only the rest is new.
    links = verify_chain(chain, listing, contents, checked)[len(in_listing) :]
    findings = [
        *judged.findings,
        *_capped([f for f in in_listing if f not in marked], "findings of the chain's listing"),
        *marked,
        *(unread[seq] for seq in sorted(unread)),
        *links,
        *misplaced,
        *_capped(
            [f for seq in sorted(retention) for f in retention[seq]],
            "findings of the entries' retention",
        ),
    ]
    result = BucketVerifyResult(
        chain, bucket, len(listed), anchor is not None, log.runs, facts, judged.expectation
    )
    if findings:
        raise Blocked(*findings, data=result.data())
    return result


__all__ = ["MAX_SHOWN", "BucketVerifyResult", "verify_log_bucket"]
