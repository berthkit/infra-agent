"""Errors of the guard's subprocess as findings (plan Z1.2.4, D28, V4).

The subprocess answers with a pair step x kind from fixed lists, never with the text of an
exception. ``worker_error_finding`` maps a pair to a finding; a pair outside the table is a
bad answer (``None``, which the caller turns into ``GUARD-WORKER-001``). Failures of the
subprocess itself (it did not start, exited with an error, ran out of time) have no pair:
``worker_failure_finding`` gives their finding. Z1.2.4b holds the rows of the credentials
step before the first network request; Z1.2.4c adds the rest: the network steps, the
refusals of the credentials step (``GUARD-STS-003``) and ``GetRole`` (``GUARD-IDENTITY-004``).
"""

from typing import Final, Literal

from infra.domain.results import Finding, Severity

SOURCE: Final = "guard"
STS: Final = "GUARD-STS-001"
STS_REJECTED: Final = "GUARD-STS-002"
STS_REFUSED: Final = "GUARD-STS-003"
GET_ROLE: Final = "GUARD-IDENTITY-004"
WORKER: Final = "GUARD-WORKER-001"

Step = Literal["credentials", "caller", "role"]
ErrorKind = Literal[
    "sso-token-missing",
    "sso-token-rejected",
    "process-failed",
    "process-timeout",
    "credentials-expired",
    "config-mismatch",
    "no-credentials",
    "assume-role-denied",
    "sso-assignment-denied",
    "auth-rejected",
    "tls-verify",
    "network",
    "access-denied",
    "no-such-role",
    "service-error",
]
WorkerFailure = Literal[
    "start-failed",
    "exit-code",
    "timeout",
    "output-limit",
    "bad-encoding",
    "bad-response",
    "unknown-pair",
    "held-output",
    "request-write",
]

_REPORT: Final = " If it happens again, report it with the command you ran."
_HELPER: Final = (
    " The helper must not ask for input and must work on its own: it sees only the tool's"
    " generated profiles (AWS_PROFILE=infra) and the allowed environment, so it takes its"
    " configuration as arguments (docs/formats/client.md, AWS profile)."
)

_NETWORK: Final = (
    "The AWS endpoint could not be reached (network, DNS or a timeout). Check the network"
    " and run the command again."
)
_TLS: Final = (
    "The certificate of the AWS endpoint could not be verified. On a network that inspects"
    " TLS the tool needs an approval for its CA (ADR-043); until then use a network without"
    " TLS inspection."
)
_REJECTED: Final = (
    "STS in the stage's region rejected the credentials: the profile belongs to another AWS"
    " partition, or the stage's region is not enabled in the account. Use a profile of the"
    " stage's partition, or enable the region."
)


def _service_error(step: str) -> str:
    return (
        f"AWS answered with an unexpected service error in the {step} step of the guard."
        " Run the command again; if it keeps happening, report it with the command you ran."
    )


_GET_ROLE_ADVICE: Final = (
    " The guard reads the role with iam:GetRole to check its path and id: the role needs"
    " ReadOnlyAccess (or iam:GetRole on itself), and no SCP may deny it."
)

# (step, kind) -> (code, severity, message). Rows of Z1.2.4b: the credentials step before
# the first network request (plan, "B. Interfejsy"); then the rows of Z1.2.4c
# (plan, "C. Interfejsy").
_TABLE: Final[dict[tuple[Step, ErrorKind], tuple[str, Severity, str]]] = {
    ("credentials", "sso-token-missing"): (
        STS,
        "error",
        "There is no valid AWS SSO token for the profile's SSO session; run `aws sso login`"
        " for that session, then run the command again.",
    ),
    ("credentials", "process-failed"): (
        STS,
        "error",
        "The credential_process helper ended with an error or returned an invalid result"
        " (JSON with Version 1, AccessKeyId, SecretAccessKey and an Expiration with a time"
        " zone)." + _HELPER,
    ),
    ("credentials", "process-timeout"): (
        STS,
        "error",
        "The credential_process helper waited for input or ran longer than 30 seconds and"
        " was stopped." + _HELPER,
    ),
    ("credentials", "credentials-expired"): (
        STS,
        "error",
        "The credentials have already expired: refresh the session or the helper, and check"
        " the clock of this computer.",
    ),
    ("credentials", "config-mismatch"): (
        WORKER,
        "error",
        "botocore read the generated AWS configuration differently from how the tool wrote"
        " it, so the guard stopped before loading credentials." + _REPORT,
    ),
    ("credentials", "no-credentials"): (
        WORKER,
        "error",
        "botocore found no source of credentials in the generated profile." + _REPORT,
    ),
    # --- Z1.2.4c ---------------------------------------------------------------------------
    ("credentials", "sso-token-rejected"): (
        STS,
        "error",
        "AWS IAM Identity Center rejected the SSO token of the profile's SSO session; run"
        " `aws sso login` for that session again, then run the command again.",
    ),
    ("credentials", "assume-role-denied"): (
        STS_REFUSED,
        "blocked",
        "AssumeRole was denied: the trust policy of the role in role_arn does not allow the"
        " identity of the profile's source_profile (for infra-plan see plan_assumers and"
        " infra bootstrap).",
    ),
    ("credentials", "sso-assignment-denied"): (
        STS_REFUSED,
        "blocked",
        "AWS IAM Identity Center refused the role credentials: the permission set of the"
        " profile is not assigned to you in the stage's account. Ask for the assignment or"
        " use a profile with an assigned permission set.",
    ),
    ("caller", "credentials-expired"): (
        STS,
        "error",
        "STS reported the credentials as expired: refresh the session or the helper (a"
        " helper without Expiration may hand out old session keys), and check the clock of"
        " this computer.",
    ),
    # impl-rv Z1.2.4c r1, 4b: the session ended between GetCallerIdentity and GetRole; not a
    # matter of the role's permissions (GUARD-IDENTITY-004).
    ("role", "credentials-expired"): (
        STS,
        "error",
        "The credentials expired while the guard read the session's role with iam:GetRole:"
        " refresh the session or the helper, check the clock of this computer, and run the"
        " command again.",
    ),
    ("credentials", "auth-rejected"): (STS_REJECTED, "blocked", _REJECTED),
    ("caller", "auth-rejected"): (STS_REJECTED, "blocked", _REJECTED),
    ("credentials", "network"): (STS, "error", _NETWORK),
    ("caller", "network"): (STS, "error", _NETWORK),
    ("role", "network"): (STS, "error", _NETWORK),
    ("credentials", "tls-verify"): (STS, "error", _TLS),
    ("caller", "tls-verify"): (STS, "error", _TLS),
    ("role", "tls-verify"): (STS, "error", _TLS),
    ("credentials", "service-error"): (STS, "error", _service_error("credentials")),
    ("caller", "service-error"): (STS, "error", _service_error("caller")),
    ("role", "access-denied"): (
        GET_ROLE,
        "blocked",
        "iam:GetRole was denied for the session's role." + _GET_ROLE_ADVICE,
    ),
    ("role", "no-such-role"): (
        GET_ROLE,
        "blocked",
        "iam:GetRole did not find the session's role in the stage's account." + _GET_ROLE_ADVICE,
    ),
    ("role", "service-error"): (
        GET_ROLE,
        "blocked",
        "iam:GetRole failed with an unexpected service error." + _GET_ROLE_ADVICE,
    ),
}

_FAILURES: Final[dict[WorkerFailure, str]] = {
    "start-failed": "The guard's subprocess could not be started.",
    "exit-code": "The guard's subprocess ended with an error.",
    "timeout": "The guard's subprocess did not finish in time and was stopped.",
    "output-limit": "The guard's subprocess wrote more output than allowed and was stopped.",
    "bad-encoding": "The answer of the guard's subprocess is not valid UTF-8.",
    "bad-response": "The answer of the guard's subprocess is not a valid result.",
    "unknown-pair": "The guard's subprocess reported an error the tool does not know.",
    # impl-rv Z1.2.4b r1, note 8: TOOL-OUTPUT-002 of the runner; the answer may be cut.
    "held-output": (
        "A process started by the guard's subprocess (e.g. a credential_process helper that"
        " left its process group) still holds its output, so the answer may be incomplete;"
        " stop that process."
    ),
    "request-write": "The request file of the guard's subprocess could not be written.",
}


def _finding(code: str, severity: Severity, message: str) -> Finding:
    return Finding(source=SOURCE, severity=severity, code=code, message=message)


def worker_error_finding(step: Step, kind: ErrorKind) -> Finding | None:
    """The finding of an error pair; ``None`` for a pair outside the table (D28)."""
    row = _TABLE.get((step, kind))
    if row is None:
        return None
    return _finding(*row)


def worker_failure_finding(reason: WorkerFailure) -> Finding:
    """``GUARD-WORKER-001`` for a failure of the subprocess itself; never its stderr (V4)."""
    message = _FAILURES[reason] + " Check the network and run the command again." + _REPORT
    return _finding(WORKER, "error", message)


def known_pairs() -> frozenset[tuple[Step, ErrorKind]]:
    """The pairs of the table, for the subprocess's own check and for tests."""
    return frozenset(_TABLE)
