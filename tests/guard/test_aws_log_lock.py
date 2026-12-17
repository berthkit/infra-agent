"""The protection of the decision log by S3 Object Lock (plan Z1.11.7h, D2; conditions 4, 5, 8
and 17): the bucket's configuration and the retention of one entry."""

import inspect
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest

from infra.cli.exit_codes import exit_code_for
from infra.domain.guard.aws_log_lock import (
    BucketLock,
    EntryLock,
    Expectation,
    Retention,
    entry_lock_findings,
    judge_bucket_lock,
)
from infra.domain.guard.aws_log_protocol import (
    MAX_RETENTION_DAYS,
    MAX_RETENTION_YEARS,
    LockResult,
)
from infra.domain.results import Finding, Location

KEY = "acme/shop/_bootstrap/00000001.json"
WRITTEN = datetime(2025, 12, 1, 10, 0, tzinfo=UTC)  # a year before the tests' own time
DAY = Retention("GOVERNANCE", 1)
YEAR = Retention("COMPLIANCE", 365)


def facts(**changes: Any) -> LockResult:
    return LockResult.model_validate({"enabled": True, "mode": "GOVERNANCE", "days": 1} | changes)


def texts(findings: tuple[Finding, ...], location: Location) -> list[str]:
    """The messages, after the parts every finding of the rule shares."""
    for finding in findings:
        assert (finding.source, finding.code) == ("log", "GUARD-LOG-002")
        assert exit_code_for([finding]) == 2
        assert finding.location == location
        assert "ADR-017" in finding.message and "break-glass" in finding.message
        assert finding.message.isascii()
    return [finding.message for finding in findings]


# --- the configuration of the bucket ---------------------------------------------------------


@pytest.mark.parametrize(
    ("found", "expected", "expectation"),
    [
        (facts(), None, "unchecked"),
        (facts(), DAY, "matched"),
        (facts(mode="COMPLIANCE", days=None, years=1), YEAR, "matched"),
        (facts(mode="COMPLIANCE", days=365), YEAR, "matched"),
    ],
    ids=["no-expectation", "days", "year", "year-in-days"],
)
def test_a_protected_bucket(
    found: LockResult, expected: Retention | None, expectation: Expectation
) -> None:
    judged = judge_bucket_lock(found, expected)
    assert (judged.findings, judged.expectation) == ((), expectation)
    assert judged.retention == (expected or DAY)


@pytest.mark.parametrize("expected", [None, DAY])
@pytest.mark.parametrize(
    ("found", "parts"),
    [
        (LockResult(enabled=False), ["no S3 Object Lock"]),
        (LockResult(enabled=True), ["no default retention"]),
        (facts(days=None), ["no default retention"]),
        (facts(mode=None), ["no default retention"]),
        (facts(event_hold=True), ["event hold"]),
        (facts(days=None, event_hold=True), ["no default retention", "event hold"]),
    ],
    ids=["no-lock", "no-rule", "no-period", "no-mode", "hold", "hold-and-no-period"],
)
def test_a_bucket_without_protection(
    found: LockResult, parts: list[str], expected: Retention | None
) -> None:
    judged = judge_bucket_lock(found, expected)
    messages = texts(judged.findings, Location(field="ObjectLockConfiguration"))
    assert len(messages) == len(parts)
    for message, part in zip(messages, parts, strict=True):
        assert part in message
        assert "Finish the apply of the current bootstrap package" in message
    complete = found == facts(event_hold=True)
    assert judged.retention == (DAY if complete else None)
    asked: Expectation = "matched" if complete else "mismatched"
    assert judged.expectation == ("unchecked" if expected is None else asked)


@pytest.mark.parametrize(
    "expected",
    [Retention("COMPLIANCE", 1), Retention("GOVERNANCE", 2), Retention("GOVERNANCE", 365)],
)
@pytest.mark.parametrize("days", [1, 30])
def test_any_other_mode_or_period_than_expected(expected: Retention, days: int) -> None:
    # A longer retention than declared is a difference too.
    judged = judge_bucket_lock(facts(days=days), expected)
    (message,) = texts(judged.findings, Location(field="ObjectLockConfiguration"))
    assert "not the mode and period the project expects" in message
    assert judged.expectation == "mismatched"


def test_without_an_expectation_a_short_retention_passes_and_says_so() -> None:
    # Condition 5: "no finding" is not "as the project declares".
    assert judge_bucket_lock(facts(), None) == BucketLock((), "unchecked", DAY)
    assert "does not mean" in (inspect.getmodule(judge_bucket_lock).__doc__ or "")


def test_the_longest_retention() -> None:
    # Condition 8.
    longest = Retention("GOVERNANCE", MAX_RETENTION_DAYS)
    for changes in ({"days": MAX_RETENTION_DAYS}, {"days": None, "years": MAX_RETENTION_YEARS}):
        assert judge_bucket_lock(facts(**changes), None).retention == longest
    for days in (0, MAX_RETENTION_DAYS + 1):
        with pytest.raises(ValueError, match="1 to 36500 days"):
            Retention("GOVERNANCE", days)
    late = datetime.max.replace(tzinfo=UTC)
    entry = EntryLock("GOVERNANCE", late, False)
    (message,) = texts(entry_lock_findings(KEY, late, entry, longest), Location(address=KEY))
    assert "shorter" in message


# --- the retention of an entry ---------------------------------------------------------------


def entry(reference: Retention = DAY, shift: float = 0, **changes: Any) -> EntryLock:
    """An entry written at ``WRITTEN`` with the retention of ``reference`` and ``shift`` s."""
    until = WRITTEN + timedelta(days=reference.days, seconds=shift)
    fields: dict[str, Any] = {"mode": reference.mode, "retain_until": until, "event_hold": False}
    return EntryLock(**(fields | changes))


@pytest.mark.parametrize(
    ("found", "reference"),
    [
        (entry(), DAY),  # its retention ran out long ago
        (entry(shift=-1), DAY),
        (entry(shift=3600), DAY),
        (entry(YEAR), YEAR),
        (entry(retain_until=WRITTEN.astimezone(timezone(timedelta(hours=2)))), None),
    ],
    ids=["exact", "rounded", "longer", "year", "no-reference"],
)
def test_a_protected_entry(found: EntryLock, reference: Retention | None) -> None:
    assert entry_lock_findings(KEY, WRITTEN, found, reference) == ()


@pytest.mark.parametrize(
    ("found", "reference", "stored_at", "parts"),
    [
        (entry(shift=-2), DAY, WRITTEN, ["shorter"]),
        (entry(), YEAR, WRITTEN, ["not the mode", "shorter"]),
        (entry(YEAR, mode="GOVERNANCE"), YEAR, WRITTEN, ["not the mode"]),
        (entry(event_hold=True), DAY, WRITTEN, ["event hold"]),
        (entry(event_hold=True), None, WRITTEN, ["event hold"]),
        (entry(), DAY, None, ["no time of writing"]),
        (entry(mode=None), DAY, WRITTEN, ["no retention mode"]),
        (entry(retain_until=None), DAY, WRITTEN, ["no retention mode"]),
        (EntryLock(None, None, False), None, None, ["no retention mode"]),
    ],
    ids=[
        *("two-seconds", "mode-and-period", "mode", "hold", "hold-without-reference"),
        *("no-time", "no-mode", "no-date", "nothing"),
    ],
)
def test_an_entry_without_protection(
    found: EntryLock, reference: Retention | None, stored_at: datetime | None, parts: list[str]
) -> None:
    messages = texts(entry_lock_findings(KEY, stored_at, found, reference), Location(address=KEY))
    assert len(messages) == len(parts)
    for message, part in zip(messages, parts, strict=True):
        assert part in message


def test_a_missing_retention_names_both_explanations() -> None:
    # Condition 4: the role without the permission looks the same as an unprotected entry.
    (finding,) = entry_lock_findings(KEY, WRITTEN, EntryLock(None, None, False), DAY)
    assert "the entry has no retention" in finding.message
    assert "infra-log-writer has no s3:GetObjectRetention" in finding.message


def test_the_rule_never_asks_for_the_time_now() -> None:
    names = list(inspect.signature(entry_lock_findings).parameters)
    assert names == ["key", "stored_at", "entry", "reference"]
