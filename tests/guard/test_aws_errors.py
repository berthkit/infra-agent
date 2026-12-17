"""The subprocess's errors as findings, and its protocol types (plan Z1.2.4, D28, V4, V9; B36)."""

from typing import get_args

import pytest
from pydantic import ValidationError

from infra.domain.guard.aws_errors import (
    ErrorKind,
    Step,
    WorkerFailure,
    known_pairs,
    worker_error_finding,
    worker_failure_finding,
)
from infra.domain.guard.aws_protocol import (
    CallerIdentity,
    CredentialInfo,
    IdentityFacts,
    IdentityRequest,
    RoleInfo,
)

ROWS_B: dict[tuple[Step, ErrorKind], str] = {
    ("credentials", "sso-token-missing"): "GUARD-STS-001",
    ("credentials", "process-failed"): "GUARD-STS-001",
    ("credentials", "process-timeout"): "GUARD-STS-001",
    ("credentials", "credentials-expired"): "GUARD-STS-001",
    ("credentials", "config-mismatch"): "GUARD-WORKER-001",
    ("credentials", "no-credentials"): "GUARD-WORKER-001",
}
# Z1.2.4c (plan, "C. Interfejsy"; B39).
ROWS_C: dict[tuple[Step, ErrorKind], str] = {
    ("credentials", "sso-token-rejected"): "GUARD-STS-001",
    ("credentials", "assume-role-denied"): "GUARD-STS-003",
    ("credentials", "sso-assignment-denied"): "GUARD-STS-003",
    ("caller", "credentials-expired"): "GUARD-STS-001",
    ("credentials", "auth-rejected"): "GUARD-STS-002",
    ("caller", "auth-rejected"): "GUARD-STS-002",
    ("credentials", "network"): "GUARD-STS-001",
    ("caller", "network"): "GUARD-STS-001",
    ("role", "network"): "GUARD-STS-001",
    ("credentials", "tls-verify"): "GUARD-STS-001",
    ("caller", "tls-verify"): "GUARD-STS-001",
    ("role", "tls-verify"): "GUARD-STS-001",
    ("credentials", "service-error"): "GUARD-STS-001",
    ("caller", "service-error"): "GUARD-STS-001",
    ("role", "access-denied"): "GUARD-IDENTITY-004",
    ("role", "no-such-role"): "GUARD-IDENTITY-004",
    ("role", "service-error"): "GUARD-IDENTITY-004",
    # impl-rv Z1.2.4c r1, note 4b.
    ("role", "credentials-expired"): "GUARD-STS-001",
}
ROWS = ROWS_B | ROWS_C
SEVERITY = {
    "GUARD-STS-001": "error",
    "GUARD-WORKER-001": "error",
    "GUARD-STS-002": "blocked",
    "GUARD-STS-003": "blocked",
    "GUARD-IDENTITY-004": "blocked",
}


def test_the_table_of_z1_2_4b_and_z1_2_4c() -> None:
    assert known_pairs() == set(ROWS)


@pytest.mark.parametrize(("pair", "code"), sorted(ROWS.items()))
def test_each_pair_has_its_code_and_message(pair: tuple[Step, ErrorKind], code: str) -> None:
    finding = worker_error_finding(*pair)
    assert finding is not None
    assert (finding.code, finding.severity) == (code, SEVERITY[code])


def test_the_pairs_of_one_kind_share_a_message_only_across_steps() -> None:
    # Each kind has its own message; network, TLS and refusals of credentials read the same
    # in every step, the service error names its step.
    by_kind: dict[str, set[str]] = {}
    for pair in ROWS:
        finding = worker_error_finding(*pair)
        assert finding is not None
        by_kind.setdefault(pair[1], set()).add(finding.message)
    messages = [m for kind, ms in by_kind.items() for m in ms if kind != "service-error"]
    assert len(set(messages)) == len(messages)


def test_expired_credentials_point_at_the_session_and_the_clock() -> None:
    # V9, X2: one message for the helper and the source profile; the caller step says that
    # STS found them expired.
    for step in ("credentials", "caller", "role"):
        finding = worker_error_finding(step, "credentials-expired")
        assert finding is not None
        assert "refresh" in finding.message
        assert "clock" in finding.message


def test_the_service_error_names_its_step() -> None:
    for step in ("credentials", "caller"):
        finding = worker_error_finding(step, "service-error")
        assert finding is not None
        assert f"the {step} step" in finding.message


def test_the_two_refusals_have_their_own_advice() -> None:
    denied = worker_error_finding("credentials", "assume-role-denied")
    unassigned = worker_error_finding("credentials", "sso-assignment-denied")
    assert denied is not None
    assert unassigned is not None
    assert "trust policy" in denied.message
    assert "assigned" in unassigned.message


@pytest.mark.parametrize(
    "pair",
    [
        ("caller", "sso-token-missing"),
        ("role", "process-failed"),
        ("role", "sso-token-missing"),
        ("caller", "access-denied"),
        ("credentials", "no-such-role"),
        ("role", "auth-rejected"),
    ],
)
def test_a_pair_outside_the_table_is_none(pair: tuple[Step, ErrorKind]) -> None:
    assert worker_error_finding(*pair) is None


def test_every_failure_has_its_own_message_without_stderr() -> None:
    reasons: tuple[WorkerFailure, ...] = get_args(WorkerFailure)
    findings = [worker_failure_finding(reason) for reason in reasons]
    assert {f.code for f in findings} == {"GUARD-WORKER-001"}
    assert len({f.message for f in findings}) == len(reasons)


# --- protocol types (S4, V5) ----------------------------------------------------------------


def _request(**changes: object) -> dict[str, object]:
    values: dict[str, object] = {
        "region": "eu-west-1",
        "stage_account": "111122223333",
        "stage_partition": "aws",
        "expected_sections": {"profiles": {"infra": {"region": "eu-west-1"}}, "sso_sessions": {}},
    }
    values.update(changes)
    return values


def test_a_request_round_trips() -> None:
    request = IdentityRequest.model_validate(_request())
    assert IdentityRequest.model_validate_json(request.model_dump_json()) == request
    assert request.process_timeout_s == 30
    assert request.mode == "plan"


@pytest.mark.parametrize(
    "changes",
    [
        {"profile": "other"},
        {"stage_account": "1111"},
        {"region": "mars-1"},
        {"process_timeout_s": 31},
        {"expected_sections": {"services": {}}},
        {"extra": 1},
    ],
)
def test_a_bad_request_is_refused(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        IdentityRequest.model_validate(_request(**changes))


@pytest.mark.parametrize(
    "data",
    [
        {"error_step": "credentials"},
        {"error": "network"},
        {"error_step": "credentials", "error": "made-up"},
        {"credentials": {"access_key_prefix": "ASIAEXAMPLE", "method": "sso"}},
        {"credentials": {"access_key_prefix": "ASIA", "method": "sso", "secret": "x"}},
        {"session_name": "jan"},
    ],
)
def test_a_bad_answer_is_refused(data: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        IdentityFacts.model_validate(data)


def test_a_good_answer() -> None:
    facts = IdentityFacts(credentials=CredentialInfo(access_key_prefix="ASIA", method="sso"))
    assert facts.caller is None
    assert facts.role is None
    assert IdentityFacts.model_validate_json(facts.model_dump_json()) == facts


# --- the role's facts in IAM's alphabets (impl-rv Z1.2.4c r1, note 3) -----------------------

_ROLE: dict[str, object] = {
    "path": "/",
    "role_id": "AROAEXAMPLEPLAN00001",
    "name": "infra-plan",
    "trust_policy": {},
}
_CALLER: dict[str, object] = {
    "account": "111122223333",
    "partition": "aws",
    "kind": "assumed-role",
    "role_name": "infra-plan",
    "role_id_prefix": "AROAEXAMPLEPLAN00001",
}


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"path": "/aws-reserved/sso.amazonaws.com/eu-west-1/"},
        {"path": "/" + "a" * 510 + "/"},
        {"name": "AWSReservedSSO_Admin+x=y,z.w@v-u"},
    ],
)
def test_a_role_within_iams_alphabets(changes: dict[str, object]) -> None:
    RoleInfo.model_validate(_ROLE | changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"path": ""},
        {"path": "admins/"},
        {"path": "/admins"},
        {"path": "//"},
        {"path": "/admins\x1b[31m/"},
        {"path": "/admins /"},
        {"path": "/" + "a" * 511 + "/"},
        {"name": ""},
        {"name": "infra-plan\x1b[0m"},
        {"name": "a" * 65},
        {"role_id": ""},
        {"role_id": "aroa"},
        {"role_id": "AROA\n"},
    ],
)
def test_a_role_outside_iams_alphabets_is_refused(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        RoleInfo.model_validate(_ROLE | changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"role_name": ""},
        {"role_name": "infra-plan\x07"},
        {"role_id_prefix": ""},
        {"role_id_prefix": "AROA:jan"},
    ],
)
def test_a_caller_outside_iams_alphabets_is_refused(changes: dict[str, object]) -> None:
    CallerIdentity.model_validate(_CALLER)
    with pytest.raises(ValidationError):
        CallerIdentity.model_validate(_CALLER | changes)
