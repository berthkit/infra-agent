"""The log mode's errors as findings (plan Z1.11.7b, D14)."""

import pytest

from infra.domain.guard.aws_errors import known_pairs, worker_error_finding
from infra.domain.guard.aws_log_errors import (
    LogErrorKind,
    LogStep,
    known_log_pairs,
    log_error_finding,
)

_COMMON = (
    "network",
    "tls-verify",
    "credentials-expired",
    "throttled",
    "service-error",
    "bad-data",
)
ROWS: dict[tuple[str, str], str] = {
    ("gate", "identity-mismatch"): "LOG-IDENTITY-001",
    ("chain", "role-denied"): "LOG-ROLE-001",
    ("chain", "auth-rejected"): "LOG-AWS-001",
    ("bucket", "bucket-forbidden"): "LOG-BUCKET-001",
    ("bucket", "bucket-region"): "LOG-BUCKET-002",
    ("bucket", "bucket-missing"): "LOG-BUCKET-003",
    **{
        (step, kind): "LOG-AWS-001"
        for step in ("chain", "bucket", "list", "read", "lock")
        for kind in _COMMON
    },
    **{(step, "access-denied"): "LOG-AWS-001" for step in ("list", "read", "lock", "write")},
    # A refused write only: any other failure of PutObject is an unknown outcome (Z1.11.7f).
    ("write", "credentials-expired"): "LOG-AWS-001",
    ("write", "service-error"): "LOG-AWS-001",
}


def test_the_table_of_the_log_mode() -> None:
    assert known_log_pairs() == set(ROWS)


@pytest.mark.parametrize(("pair", "code"), sorted(ROWS.items()))
def test_each_pair_has_its_code_and_an_english_message(
    pair: tuple[LogStep, LogErrorKind], code: str
) -> None:
    finding = log_error_finding(*pair)
    assert finding is not None
    assert (finding.source, finding.code, finding.severity) == ("log", code, "error")
    assert finding.message.isascii()
    assert finding.message.endswith(".")


def test_the_guards_steps_keep_the_guards_table() -> None:
    for step, kind in known_pairs():
        if step in ("credentials", "caller"):
            assert log_error_finding(step, kind) == worker_error_finding(step, kind)
    assert log_error_finding("caller", "identity-mismatch") is None
    assert log_error_finding("credentials", "bucket-missing") is None


@pytest.mark.parametrize(
    "pair",
    [
        ("gate", "network"),
        ("write", "bucket-missing"),
        ("write", "network"),
        ("write", "bad-data"),
        ("chain", "access-denied"),
        ("bucket", "role-denied"),
        ("list", "identity-mismatch"),
    ],
)
def test_a_pair_outside_the_table_has_no_finding(pair: tuple[LogStep, LogErrorKind]) -> None:
    assert log_error_finding(*pair) is None


@pytest.mark.parametrize("step", ["list", "read", "lock", "write"])
def test_a_refusal_names_both_actions_of_the_protection(step: LogStep) -> None:
    denied = log_error_finding(step, "access-denied")
    assert denied is not None
    assert "s3:GetBucketObjectLockConfiguration" in denied.message
    assert "s3:GetObjectRetention" in denied.message


def test_a_refusal_of_sts_never_advises_the_bootstrap() -> None:
    # Condition 20: only a refused role points to infra bootstrap.
    rejected = log_error_finding("chain", "auth-rejected")
    assert rejected is not None
    assert "bootstrap" not in rejected.message


def test_a_refused_head_bucket_advises_the_bootstraps_session_too() -> None:
    # impl-rv r1, remark 2: before the bootstrap infra-log-writer does not exist, so the
    # advice names the session that runs HeadBucket in both cases and never "creates it".
    forbidden = log_error_finding("bucket", "bucket-forbidden")
    assert forbidden is not None
    assert "s3:ListBucket" in forbidden.message
    assert "the session that runs it" in forbidden.message
    assert "creates it" not in forbidden.message
