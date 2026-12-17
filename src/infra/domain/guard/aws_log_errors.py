"""Errors of the log mode of the AWS subprocess as findings (plan Z1.11.7b, D14).

The log mode answers with a pair step x kind, like the guard (D28), never with the text of
an exception. The steps ``credentials`` and ``caller`` are the guard's own and keep its
table (``GUARD-STS-*``); the other steps have the rows below. A pair outside both tables
is a bad answer (``None``; the caller turns it into ``GUARD-WORKER-001``).

Two findings belong to the parent's adapter (plan Z1.11.7g): ``LOG-LIST-001`` when the loop
of list runs does not end (D6), and an entry above the size limit (D13, condition 16).
"""

from typing import Final, Literal, cast

from infra.domain.guard.aws_errors import ErrorKind, worker_error_finding
from infra.domain.log.codec import MAX_ENTRY_BYTES
from infra.domain.results import Finding, Location, Severity

SOURCE: Final = "log"
BUCKET_ACCESS: Final = "LOG-BUCKET-001"
BUCKET_REGION: Final = "LOG-BUCKET-002"
BUCKET_MISSING: Final = "LOG-BUCKET-003"
ROLE: Final = "LOG-ROLE-001"
IDENTITY: Final = "LOG-IDENTITY-001"
AWS: Final = "LOG-AWS-001"
LIST: Final = "LOG-LIST-001"

LogStep = Literal[
    "credentials", "caller", "gate", "chain", "bucket", "list", "read", "lock", "write"
]
# Kinds of the log's own steps; "auth-rejected" is STS refusing AssumeRole for the region or
# the credentials, never a refused role (condition 20).
LogKind = Literal[
    "identity-mismatch",
    "role-denied",
    "auth-rejected",
    "bucket-missing",
    "bucket-forbidden",
    "bucket-region",
    "access-denied",
    "throttled",
    "bad-data",
    "network",
    "tls-verify",
    "credentials-expired",
    "service-error",
]
# What an answer may carry: the guard's kinds in its own steps, the log's in the others.
LogErrorKind = ErrorKind | LogKind

_RUN_AGAIN: Final = " Run the command again; if it keeps happening, report it with the command."
_LOG_WRITER: Final = (
    " The role infra-log-writer of the backend account needs s3:ListBucket,"
    " s3:ListBucketVersions, s3:GetBucketObjectLockConfiguration, s3:GetObject,"
    " s3:GetObjectVersion, s3:GetObjectRetention and s3:PutObject on the log bucket and"
    " kms:GenerateDataKey and kms:Decrypt on its key (ADR-016); infra bootstrap creates it."
)
_STEP_NAMES: Final[dict[LogStep, str]] = {
    "credentials": "credentials",
    "caller": "caller",
    "gate": "identity check",
    "chain": "AssumeRole of the log roles",
    "bucket": "HeadBucket of the log bucket",
    "list": "listing of the log",
    "read": "reading of log entries",
    "lock": "reading of the log bucket's Object Lock configuration",
    "write": "writing of the log entry",
}


_NETWORK_STEPS: Final[tuple[LogStep, ...]] = ("chain", "bucket", "list", "read", "lock")
# The write answers only with a refusal after which S3 stored nothing (WRITE_REFUSALS of the
# adapter): these and access-denied. Any other failure of PutObject is an "unknown" outcome
# with its cause (D10' of Z1.11.7b), never an error pair (plan Z1.11.7f, D1 e).
_WRITE_KINDS: Final[tuple[LogKind, ...]] = ("credentials-expired", "service-error")


def _common(step: LogStep) -> dict[LogKind, str]:
    """The kinds every network step of the log shares, with the step's name."""
    name = _STEP_NAMES[step]
    return {
        "network": f"The AWS endpoint could not be reached in the {name} (network, DNS or a"
        " timeout). Check the network and run the command again.",
        "tls-verify": f"The certificate of the AWS endpoint could not be verified in the {name}."
        " On a network that inspects TLS the tool needs an approval for its CA (ADR-043).",
        "credentials-expired": f"The credentials expired during the {name}: refresh the session"
        " and check the clock of this computer, then run the command again.",
        "throttled": f"AWS throttled the requests of the {name}. Wait a moment and run the"
        " command again.",
        "service-error": f"AWS answered with an unexpected error in the {name}." + _RUN_AGAIN,
        "bad-data": f"AWS answered the {name} with data outside the expected format (a key,"
        " version id or marker) or damaged (a length or checksum); the tool stopped instead of"
        " using it." + _RUN_AGAIN,
    }


Row = tuple[str, Severity, str]


def _rows() -> dict[tuple[str, str], Row]:
    rows: dict[tuple[str, str], Row] = {
        ("gate", "identity-mismatch"): (
            IDENTITY,
            "error",
            "The credentials changed during the command: the session that would write the"
            " log is not the identity the guard checked. Run the command again.",
        ),
        ("chain", "role-denied"): (
            ROLE,
            "error",
            "AssumeRole of infra-plan or infra-log-writer was denied: the role does not exist"
            " yet or its trust policy does not cover this session. Run infra bootstrap, or"
            " check plan_assumers in project.yaml.",
        ),
        ("chain", "auth-rejected"): (
            AWS,
            "error",
            "STS rejected AssumeRole of a log role: the stage's region may not be enabled for"
            " STS in the account of the role (a region you enable by hand must be enabled in"
            " the backend account too), or the credentials were rejected.",
        ),
        # The same pair for the bootstrap's probe (the human's session, before infra-log-writer
        # exists) and for the other operations (infra-log-writer), so the advice names both.
        ("bucket", "bucket-forbidden"): (
            BUCKET_ACCESS,
            "error",
            "HeadBucket of the log bucket was refused: the bucket name belongs to another"
            " account, or the session has no access to it. Check the backend account in"
            " project.yaml and the name of the log bucket (ADR-017). The session needs"
            " s3:ListBucket on the log bucket: in infra bootstrap the session that runs it,"
            " in any other stage the role infra-log-writer of the backend account (ADR-016).",
        ),
        ("bucket", "bucket-region"): (
            BUCKET_REGION,
            "error",
            "The log bucket is in another region than the backend: fix the region of the"
            " backend in project.yaml or the name of the log bucket.",
        ),
        ("bucket", "bucket-missing"): (
            BUCKET_MISSING,
            "error",
            "The log bucket does not exist. For a stage other than bootstrap, first verify the"
            " bootstrap of the project; check the bucket's name and the backend account.",
        ),
    }
    for step in _NETWORK_STEPS:
        for kind, message in _common(step).items():
            rows[(step, kind)] = (AWS, "error", message)
    for kind in _WRITE_KINDS:
        rows[("write", kind)] = (AWS, "error", _common("write")[kind])
    denied: tuple[LogStep, ...] = ("list", "read", "lock", "write")
    for step in denied:
        name = _STEP_NAMES[step]
        rows[(step, "access-denied")] = (
            AWS,
            "error",
            f"AWS denied the {name} to the role infra-log-writer." + _LOG_WRITER,
        )
    return rows


_TABLE: Final = _rows()


def log_error_finding(step: LogStep, kind: LogErrorKind) -> Finding | None:
    """The finding of an error pair of the log mode; ``None`` for a pair outside the tables."""
    if step == "credentials" or step == "caller":
        # The guard's table answers None for a kind it does not know.
        return worker_error_finding(step, cast(ErrorKind, kind))
    row = _TABLE.get((step, kind))
    if row is None:
        return None
    code, severity, message = row
    return Finding(source=SOURCE, severity=severity, code=code, message=message)


def known_log_pairs() -> frozenset[tuple[str, str]]:
    """The pairs of the log's own steps: the subprocess answers no other pair of these steps
    (``run_log`` ends with exit 1 instead), and tests compare the table with them."""
    return frozenset(_TABLE)


def list_limit_finding(prefix: str) -> Finding:
    """``LOG-LIST-001``: the loop of list runs ended without the end of the listing (D6)."""
    return Finding(
        source=SOURCE,
        severity="error",
        code=LIST,
        message="The listing of the decision log did not end within the tool's limit of runs,"
        " or S3's markers did not move it forward: the prefix holds far more versions than any"
        " chain of normal work. Check the log bucket for objects the tool did not write and"
        " for a flood of versions (the audit logs of the backend account, the break-glass"
        " procedure of ADR-017); if it is a real chain, report it with the command.",
        location=Location(address=prefix),
    )


def entry_too_large_finding(key: str) -> Finding:
    """An entry above the size limit: data outside the format, never a retry (D13)."""
    return Finding(
        source=SOURCE,
        severity="error",
        code=AWS,
        message=f"The log entry is larger than the size limit of an entry ({MAX_ENTRY_BYTES}"
        " bytes), so the tool does not read it; no version of infra writes such an entry."
        " Check the log bucket for objects the tool did not write (the audit logs of the"
        " backend account, ADR-017).",
        location=Location(address=key),
    )
