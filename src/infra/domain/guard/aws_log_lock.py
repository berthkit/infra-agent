"""Whether S3 Object Lock protects the decision log (ADR-017, "Ochrona" and the change of
2026-12-16; plan Z1.11.7h, D2).

Pure rules on the facts of the AWS subprocess, all with ``GUARD-LOG-002``; a broken chain of
entries stays ``GUARD-LOG-001``, because the way out is another one.

- ``judge_bucket_lock``: the configuration gives every new object a retention of a known mode and
  period, and no event hold. Without ``expected`` that is all it says: a bucket with one day
  of retention passes in a project that should have a year. "No finding" then does not mean
  "as the project declares", and ``expectation`` is ``unchecked``.
- ``entry_lock_findings``: one entry has the mode and at least the period of ``reference``,
  counted from its time of writing. The time now is no argument: an entry whose retention has
  run out is as good as it was. A legal hold is never a finding (the role cannot read it).

Retain-until is the time of writing plus the period; a year counts as 365 days and a day as
86 400 seconds (S3 user guide, object-lock and object-lock-managing, read 2026-12-16; not
measured on the real S3 yet: Z1.5.8c, criterion k).
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, Literal

from infra.domain.guard.aws_log_protocol import MAX_RETENTION_DAYS, LockMode, LockResult
from infra.domain.results import Finding, Location

GUARD_LOG_LOCK: Final = "GUARD-LOG-002"
CONFIGURATION: Final = "ObjectLockConfiguration"
YEAR_DAYS: Final = 365
# S3 may round the time of writing or retain-until to a second.
ROUNDING: Final = timedelta(seconds=1)

_BUCKET_ADVICE: Final = (
    " Finish the apply of the current bootstrap package. If it is finished, somebody changed"
    " the bucket: check the audit logs of the backend account and follow the break-glass"
    " procedure (ADR-017)."
)
_ENTRY_ADVICE: Final = (
    " Check the Object Lock configuration of the log bucket and the audit logs of the backend"
    " account, and follow the break-glass procedure (ADR-017)."
)
_NOT_ENABLED: Final = "The log bucket has no S3 Object Lock, so its entries can be deleted."
_NO_RULE: Final = (
    "The log bucket has no default retention with a mode and a period, so a new entry gets no"
    " retention."
)
_DEFAULT_HOLD: Final = (
    "The log bucket puts an event hold on new objects, so the retention of an entry does not"
    " run from its time of writing."
)
_OTHER_RULE: Final = (
    "The default retention of the log bucket is not the mode and period the project expects."
)
_HOLD: Final = "The entry has an event hold, so its retention does not run from its writing."
_NO_RETENTION: Final = (
    "S3 gave no retention mode or no retain-until date for the entry: either the entry has no"
    " retention, or the role infra-log-writer has no s3:GetObjectRetention (ADR-016)."
)
_OTHER_MODE: Final = "The retention mode of the entry is not the mode the log must have."
_TOO_SHORT: Final = "The retention of the entry is shorter than the period the log must have."
_NO_TIME: Final = (
    "The log bucket gave no time of writing for the entry, so the period of its retention"
    " cannot be checked."
)

Expectation = Literal["matched", "mismatched", "unchecked"]


@dataclass(frozen=True)
class Retention:
    """A mode and a period in days."""

    mode: LockMode
    days: int

    def __post_init__(self) -> None:
        if not 1 <= self.days <= MAX_RETENTION_DAYS:
            msg = f"the retention must be 1 to {MAX_RETENTION_DAYS} days"
            raise ValueError(msg)


@dataclass(frozen=True)
class EntryLock:
    """The retention of one entry as S3 gives it with the object."""

    mode: LockMode | None
    retain_until: datetime | None
    event_hold: bool


@dataclass(frozen=True)
class BucketLock:
    """The judged configuration. ``retention``: the bucket's own default, the reference for
    its entries when the project declares none; None without a complete one."""

    findings: tuple[Finding, ...]
    expectation: Expectation  # of the mode and the period; "unchecked": there was none
    retention: Retention | None


def _finding(message: str, location: Location) -> Finding:
    return Finding(
        source="log",
        severity="blocked",
        code=GUARD_LOG_LOCK,
        message=message,
        location=location,
    )


def _default(facts: LockResult) -> Retention | None:
    days = facts.years * YEAR_DAYS if facts.years is not None else facts.days
    return None if facts.mode is None or days is None else Retention(facts.mode, days)


def judge_bucket_lock(facts: LockResult, expected: Retention | None) -> BucketLock:
    """The configuration of the log bucket against the rule and, when the project declares
    one, against ``expected``: any difference counts, a longer retention too."""
    retention = _default(facts)
    problems: list[str] = []
    if not facts.enabled:
        problems.append(_NOT_ENABLED)
    elif retention is None:
        problems.append(_NO_RULE)
    if facts.event_hold:
        problems.append(_DEFAULT_HOLD)
    if expected is not None and retention not in (None, expected):
        problems.append(_OTHER_RULE)
    matched: Expectation = "matched" if retention == expected else "mismatched"
    return BucketLock(
        tuple(_finding(text + _BUCKET_ADVICE, Location(field=CONFIGURATION)) for text in problems),
        "unchecked" if expected is None else matched,
        retention,
    )


def entry_lock_findings(
    key: str, stored_at: datetime | None, entry: EntryLock, reference: Retention | None
) -> tuple[Finding, ...]:
    """The retention of the entry at ``key``, written at ``stored_at`` as the listing says.
    ``reference`` is the project's expectation or else the bucket's own retention; with None
    only the presence of a retention and the event hold are checked."""
    problems = [_HOLD] if entry.event_hold else []
    if entry.mode is None or entry.retain_until is None:
        problems.append(_NO_RETENTION)
    elif reference is not None:
        if entry.mode != reference.mode:
            problems.append(_OTHER_MODE)
        if stored_at is None:
            problems.append(_NO_TIME)
        # A difference of two dates never overflows; a date plus 100 years can.
        elif entry.retain_until - stored_at < timedelta(days=reference.days) - ROUNDING:
            problems.append(_TOO_SHORT)
    return tuple(_finding(text + _ENTRY_ADVICE, Location(address=key)) for text in problems)
