"""The identity rules of the AWS guard (plan Z1.2.4, D5-D8, D14 pkt 2-3; Z1.2.4c).

Domain proofs on built facts: the gate before ``iam:GetRole`` (D14, 2b), the account and
partition of the session (B1, B2), ``infra-plan`` with its path and id (B3, B4, B16), the
bootstrap exception (B6-B11, B17; H1, H6, U4, U5, U9, N3), the method list (B15) and
``tool_env_allowed`` (B40). Time is an input: the expiry and the ``Date`` of STS.
"""

import datetime
from typing import Any

import pytest

from aws_guard_fixtures import valid_tenancy
from infra.domain.guard.aws_env import AwsStage
from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.guard.aws_protocol import (
    CallerIdentity,
    CredentialInfo,
    IdentityFacts,
    IdentityRequest,
    RoleInfo,
)
from infra.domain.guard.aws_rules import (
    BootstrapException,
    GuardResult,
    identity_findings,
    identity_gate,
    identity_request,
    identity_result,
    tool_env_allowed,
    trust_requires_mfa,
)
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.models import AwsRole, LocalLogin

ACCOUNT = "123456789012"
OTHER = "111122223333"
STAGE = AwsStage(account=ACCOUNT, region="eu-west-1", partition="aws")
DATE = datetime.datetime(2026, 11, 17, 12, 0, tzinfo=datetime.UTC)
PLAN_ID = "AROAEXAMPLEPLAN00001"
MFA_TRUST: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }
    ],
}
ADMIN_ROLE = AwsRole(account=ACCOUNT, role="admins/infra-bootstrap")
ADMIN_SET = AwsRole(account=ACCOUNT, permission_set="AdministratorAccess")
SSO_ROLE = "AWSReservedSSO_AdministratorAccess_0123456789abcdef"
SSO_PATH = "/aws-reserved/sso.amazonaws.com/eu-west-1/"


def tenancy(login: str = "sso") -> Tenancy:
    base = valid_tenancy()
    if login == "sso":
        return base
    aws = base.client.clouds.aws
    assert aws is not None
    clouds = base.client.clouds.model_copy(
        update={"aws": aws.model_copy(update={"login": LocalLogin(method="local")})}
    )
    client = base.client.model_copy(update={"clouds": clouds})
    return Tenancy(client, base.project, base.project_dir)


def caller(
    role: str | None = "infra-plan",
    *,
    account: str = ACCOUNT,
    partition: str = "aws",
    kind: str = "assumed-role",
    role_id: str | None = PLAN_ID,
    date: datetime.datetime | None = DATE,
) -> CallerIdentity:
    return CallerIdentity.model_validate(
        {
            "account": account,
            "partition": partition,
            "kind": kind,
            "role_name": role if kind == "assumed-role" else None,
            "role_id_prefix": role_id if kind == "assumed-role" else None,
            "response_time": date,
        }
    )


def creds(
    method: str = "assume-role", prefix: str = "ASIA", seconds: float | None = 3600
) -> CredentialInfo:
    expiry = None if seconds is None else DATE + datetime.timedelta(seconds=seconds)
    return CredentialInfo(access_key_prefix=prefix, method=method, expiry=expiry)


def role(
    name: str = "infra-plan",
    path: str = "/",
    role_id: str = PLAN_ID,
    trust: dict[str, Any] | None = None,
) -> RoleInfo:
    policy = MFA_TRUST if trust is None else trust
    return RoleInfo(path=path, role_id=role_id, name=name, trust_policy=policy)


def facts(
    who: CallerIdentity | None = None,
    got: RoleInfo | None = None,
    credentials: CredentialInfo | None = None,
    *,
    skipped: bool | None = None,
) -> IdentityFacts:
    return IdentityFacts(
        credentials=credentials or creds(),
        caller=who or caller(),
        role=got,
        role_skipped=got is None if skipped is None else skipped,
    )


def result(
    data: IdentityFacts,
    bootstrap: BootstrapException | None = None,
    login: str = "sso",
) -> GuardResult:
    return identity_result(data, STAGE, tenancy(login), bootstrap, "dev")


def codes(found: GuardResult | list[Finding]) -> list[str]:
    findings = found.findings if isinstance(found, GuardResult) else found
    return [finding.code for finding in findings]


def request(mode: str = "plan", names: tuple[str, ...] = (), sets: tuple[str, ...] = ()) -> Any:
    return IdentityRequest.model_validate(
        {
            "region": "eu-west-1",
            "stage_account": ACCOUNT,
            "stage_partition": "aws",
            "mode": mode,
            "bootstrap_role_names": names,
            "bootstrap_permission_sets": sets,
            "expected_sections": {"profiles": {}, "sso_sessions": {}},
        }
    )


BOOT = BootstrapException((ADMIN_ROLE, ADMIN_SET, AwsRole(account=OTHER, role="elsewhere")))


# --- the gate before GetRole (D14, 2b; T1) ----------------------------------------------------


@pytest.mark.parametrize(
    ("who", "expected"),
    [
        pytest.param(caller(), True, id="infra-plan"),
        pytest.param(caller(account=OTHER), False, id="other-account"),
        pytest.param(caller(partition="aws-cn"), False, id="other-partition"),
        pytest.param(caller("Admin"), False, id="other-role"),
        pytest.param(caller(kind="user"), False, id="user"),
        pytest.param(caller(kind="root"), False, id="root"),
        pytest.param(caller(kind="other"), False, id="other-kind"),
        pytest.param(caller("infra-plan-x"), False, id="prefix-is-not-enough"),
    ],
)
def test_the_gate_in_the_plan_mode(who: CallerIdentity, expected: bool) -> None:
    assert identity_gate(who, request()) is expected


@pytest.mark.parametrize(
    ("who", "expected"),
    [
        pytest.param(caller("infra-bootstrap"), True, id="role-entry"),
        pytest.param(caller(SSO_ROLE), True, id="permission-set"),
        pytest.param(caller("AWSReservedSSO_AdministratorAccess_x_y"), False, id="set-suffix"),
        pytest.param(caller("infra-plan"), False, id="infra-plan-is-not-an-admin"),
        pytest.param(caller("infra-bootstrap", account=OTHER), False, id="other-account"),
    ],
)
def test_the_gate_in_the_bootstrap_mode(who: CallerIdentity, expected: bool) -> None:
    gate = request("human-bootstrap", ("infra-bootstrap",), ("AdministratorAccess",))
    assert identity_gate(who, gate) is expected


def test_the_request_names_only_the_admins_of_the_stage_account() -> None:
    isolated = IsolatedAwsConfig(
        config_text="",
        credentials_text="",
        profile="infra",
        end_role_arn=None,
        sso_account_id=None,
        partitions=frozenset({"aws"}),
        expected_sections={"profiles": {"infra": {"region": "eu-west-1"}}, "sso_sessions": {}},
    )
    plan = identity_request(STAGE, isolated)
    assert (plan.mode, plan.bootstrap_role_names, plan.bootstrap_permission_sets) == (
        "plan",
        (),
        (),
    )
    boot = identity_request(STAGE, isolated, BOOT)
    assert (boot.mode, boot.bootstrap_role_names, boot.bootstrap_permission_sets) == (
        "human-bootstrap",
        ("infra-bootstrap",),
        ("AdministratorAccess",),
    )
    assert boot.expected_sections == {
        "profiles": {"infra": {"region": "eu-west-1"}},
        "sso_sessions": {},
    }


# --- the plan mode (D5; B1-B4, B15, B16) ------------------------------------------------------


def test_b16_infra_plan_in_the_stage_passes() -> None:
    found = result(facts(got=role()))
    assert found.findings == ()
    assert found.data.role == f"arn:aws:iam::{ACCOUNT}:role/infra-plan"
    assert (found.data.account, found.data.partition, found.data.profile) == (
        ACCOUNT,
        "aws",
        "dev",
    )
    assert found.data.mfa == "not-applicable"
    assert found.data.expires_in_s == 3600
    assert tool_env_allowed(found.findings)


def test_b1_another_account() -> None:
    found = result(facts(caller(account=OTHER)))
    assert codes(found) == ["GUARD-ACCOUNT-001"]
    assert found.findings[0].severity == "blocked"
    assert not tool_env_allowed(found.findings)


def test_b2_another_partition() -> None:
    assert codes(result(facts(caller(partition="aws-cn")))) == ["GUARD-REGION-001"]


def test_b3_another_role() -> None:
    assert codes(result(facts(caller("Admin")))) == ["GUARD-IDENTITY-001"]


def test_b4_infra_plan_in_another_path() -> None:
    assert codes(result(facts(got=role(path="/other/")))) == ["GUARD-IDENTITY-001"]


def test_a_role_id_other_than_the_sessions() -> None:
    assert codes(result(facts(got=role(role_id="AROAOTHER0000000000")))) == ["GUARD-IDENTITY-001"]


@pytest.mark.parametrize("kind", ["user", "root", "other"])
def test_a_session_that_is_no_role(kind: str) -> None:
    assert codes(result(facts(caller(kind=kind)))) == ["GUARD-IDENTITY-001"]


@pytest.mark.parametrize("method", ["shared-credentials-file", "env", "config-file", "iam-role"])
def test_b15_a_method_outside_the_list(method: str) -> None:
    assert codes(result(facts(got=role(), credentials=creds(method=method)))) == [
        "GUARD-SESSION-003"
    ]


@pytest.mark.parametrize("method", ["sso", "assume-role", "custom-process"])
def test_the_three_methods_pass(method: str) -> None:
    assert codes(result(facts(got=role(), credentials=creds(method=method)))) == []


def test_the_plan_mode_has_no_session_rules() -> None:
    # D8: the session's length and key matter only in the bootstrap exception.
    long = creds(prefix="AKIA", seconds=None)
    assert codes(result(facts(got=role(), credentials=long))) == []


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(facts(got=None, skipped=False), id="gate-passed-no-role"),
        pytest.param(facts(caller("Admin"), got=role("Admin"), skipped=False), id="role-anyway"),
        pytest.param(IdentityFacts(credentials=creds()), id="no-caller"),
        pytest.param(IdentityFacts(caller=caller(), role_skipped=True), id="no-credentials"),
    ],
)
def test_facts_that_contradict_the_gate_are_a_bad_answer(data: IdentityFacts) -> None:
    assert codes(result(data)) == ["GUARD-WORKER-001"]


def test_an_error_pair_is_its_finding() -> None:
    error = IdentityFacts(credentials=creds(), error_step="caller", error="auth-rejected")
    assert codes(result(error)) == ["GUARD-STS-002"]
    assert codes(result(error, BOOT)) == ["GUARD-STS-002", "GUARD-BOOTSTRAP-001"]
    unknown = IdentityFacts(error_step="role", error="process-failed")
    assert codes(result(unknown)) == ["GUARD-WORKER-001"]


def test_identity_findings_is_the_list_of_the_result() -> None:
    data = facts(caller(account=OTHER))
    assert identity_findings(data, STAGE, tenancy()) == list(result(data).findings)


def test_the_data_has_no_session_name() -> None:
    found = result(facts(caller("Admin")))
    assert found.data.role == f"arn:aws:sts::{ACCOUNT}:assumed-role/Admin"


# --- the bootstrap exception (D6-D8; B6-B11, B17) ---------------------------------------------


def boot(
    got: RoleInfo | None,
    who: CallerIdentity | None = None,
    credentials: CredentialInfo | None = None,
    login: str = "local",
) -> GuardResult:
    return result(facts(who or caller(got.name if got else "x"), got, credentials), BOOT, login)


IAM_ADMIN = role("infra-bootstrap", "/admins/", PLAN_ID)
SSO_ADMIN = role(SSO_ROLE, SSO_PATH, PLAN_ID)


def test_b17_the_iam_role_with_mfa_gives_only_the_approval() -> None:
    found = boot(IAM_ADMIN)
    assert codes(found) == ["GUARD-BOOTSTRAP-001"]
    assert found.findings[0].severity == "approval_required"
    assert found.data.mfa == "checked-trust-policy"
    assert found.data.role == f"arn:aws:iam::{ACCOUNT}:role/admins/infra-bootstrap"
    assert tool_env_allowed(found.findings)


def test_b10_identity_center_gives_the_approval_and_unchecked_mfa() -> None:
    found = boot(SSO_ADMIN, credentials=creds(method="sso"), login="sso")
    assert codes(found) == ["GUARD-BOOTSTRAP-001", "GUARD-MFA-002"]
    assert found.data.mfa == "unchecked"
    assert tool_env_allowed(found.findings)


@pytest.mark.parametrize("path", ["/aws-reserved/sso.amazonaws.com/", SSO_PATH])
def test_both_paths_of_identity_center(path: str) -> None:
    assert codes(boot(role(SSO_ROLE, path), login="sso")) == [
        "GUARD-BOOTSTRAP-001",
        "GUARD-MFA-002",
    ]


@pytest.mark.parametrize(
    ("got", "login"),
    [
        pytest.param(SSO_ADMIN, "local", id="sso-role-with-local-login"),
        pytest.param(IAM_ADMIN, "sso", id="iam-role-with-sso-login"),
        pytest.param(role(SSO_ROLE, "/"), "sso", id="sso-name-in-root-path"),
        pytest.param(role(SSO_ROLE, "/aws-reserved/other/"), "sso", id="sso-name-other-path"),
    ],
)
def test_b11_the_session_does_not_match_the_login(got: RoleInfo, login: str) -> None:
    assert codes(boot(got, login=login)) == ["GUARD-IDENTITY-006", "GUARD-BOOTSTRAP-001"]


@pytest.mark.parametrize(
    "who",
    [
        pytest.param(caller(kind="root"), id="root"),
        pytest.param(caller(kind="user"), id="iam-user"),
        pytest.param(caller("infra-plan"), id="not-an-admin"),
    ],
)
def test_h1_root_users_and_others_are_not_bootstrap_admins(who: CallerIdentity) -> None:
    found = result(facts(who), BOOT, "local")
    assert "GUARD-IDENTITY-005" in codes(found)
    assert "GUARD-BOOTSTRAP-001" in codes(found)


def test_the_messages_name_the_adr_of_their_rule() -> None:
    # ADR-048 bans root and IAM users and defines how the session is measured (plan Z1.2.6,
    # D10); the one-hour limit and MFA stay in ADR-047.
    found = result(facts(caller(kind="root")), BOOT, "local")
    (not_admin,) = [f for f in found.findings if f.code == "GUARD-IDENTITY-005"]
    assert "(ADR-048)" in not_admin.message
    found = boot(IAM_ADMIN, credentials=creds(seconds=43200))
    (session,) = [f for f in found.findings if f.code == "GUARD-SESSION-001"]
    assert "(ADR-047, ADR-048)" in session.message


def test_an_admin_role_in_another_path_is_not_the_entry() -> None:
    got = role("infra-bootstrap", "/", PLAN_ID)
    assert codes(boot(got)) == ["GUARD-IDENTITY-005", "GUARD-BOOTSTRAP-001"]


def test_another_account_is_only_the_account_finding() -> None:
    found = result(facts(caller("infra-bootstrap", account=OTHER)), BOOT, "local")
    assert codes(found) == ["GUARD-ACCOUNT-001", "GUARD-BOOTSTRAP-001"]


def _trust(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _allow(action: Any = "sts:AssumeRole", condition: Any = None) -> dict[str, Any]:
    statement: dict[str, Any] = {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": action}
    if condition is not None:
        statement["Condition"] = condition
    return statement


def _deny() -> dict[str, Any]:
    return {"Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}


MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}


@pytest.mark.parametrize(
    "trust",
    [
        pytest.param(_trust(_allow()), id="no-condition"),
        pytest.param(_trust(_allow("sts:assumerole")), id="lower-case-action"),
        pytest.param(_trust(_allow("sts:*")), id="sts-star"),
        pytest.param(_trust(_allow("*")), id="star"),
        pytest.param(_trust(_allow(["sts:AssumeRole", "sts:TagSession"])), id="action-list"),
        pytest.param(_trust(_allow(condition=MFA), _allow()), id="second-allow-without"),
        pytest.param(
            _trust(_allow(condition={"BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}})),
            id="bool-if-exists",
        ),
        pytest.param(
            _trust(_allow(condition={"Bool": {"aws:MultiFactorAuthPresent": "false"}})),
            id="false",
        ),
        pytest.param(
            _trust(_allow(condition={"Bool": {"aws:MultiFactorAuthPresent": ["true", "false"]}})),
            id="two-values",
        ),
        pytest.param(
            _trust(_allow(condition={"Bool": {"aws:MultiFactorAuthPresent": True}})),
            id="json-true",
        ),
        pytest.param(
            _trust({"Effect": "Allow", "Principal": "*", "NotAction": "sts:TagSession"}),
            id="not-action-without-mfa",
        ),
        pytest.param(_trust(), id="no-statement"),
        # impl-rv Z1.2.4c r1, note 2: statements that only tag a session let nobody in, so
        # they are no Allow under MFA ("no Allow at all").
        pytest.param(_trust(_allow("sts:TagSession", condition=MFA)), id="only-tag-session"),
        pytest.param(
            _trust(_allow(["sts:TagSession", "sts:SetSourceIdentity"]), _deny()),
            id="only-session-actions-and-deny",
        ),
        pytest.param({"Statement": "x"}, id="statement-text"),
        pytest.param(_trust({"Effect": "allow", "Action": "sts:AssumeRole"}), id="bad-effect"),
        pytest.param({}, id="empty"),
    ],
)
def test_b6_a_trust_policy_without_strict_mfa(trust: dict[str, Any]) -> None:
    assert not trust_requires_mfa(trust)
    found = boot(role("infra-bootstrap", "/admins/", PLAN_ID, trust))
    assert codes(found) == ["GUARD-MFA-001", "GUARD-BOOTSTRAP-001"]
    assert found.data.mfa == "absent"


@pytest.mark.parametrize(
    "trust",
    [
        pytest.param(MFA_TRUST, id="one-allow"),
        pytest.param(
            _trust(_allow(condition={"Bool": {"aws:MultiFactorAuthPresent": ["true"]}})),
            id="list-of-one",
        ),
        pytest.param(_trust(_allow(condition=MFA), _allow("sts:TagSession")), id="tag-session"),
        pytest.param(
            _trust(_allow(condition=MFA), _allow(["sts:TagSession", "sts:SetSourceIdentity"])),
            id="session-only-list",
        ),
        pytest.param(
            _trust(_allow(condition=MFA), {"Effect": "Deny", "Action": "*"}), id="with-deny"
        ),
        pytest.param(
            _trust(_allow(condition={**MFA, "StringEquals": {"aws:PrincipalTag/team": "infra"}})),
            id="more-conditions",
        ),
    ],
)
def test_b17_trust_policies_with_strict_mfa(trust: dict[str, Any]) -> None:
    assert trust_requires_mfa(trust)


# Literals, not the constant: a change of the limit of ADR-047 or of its measurement in
# ADR-048 (H6) must turn this red.
@pytest.mark.parametrize(
    ("seconds", "blocked", "shown"),
    [
        (3605, False, 3605),
        (3606, True, 3606),
        (3600, False, 3600),
        (1, False, 1),
        (43200, True, 43200),
        # A fraction rounds up, so the data never shows an allowed value for a blocked session.
        (3604.5, False, 3605),
        (3605.5, True, 3606),
        # Ended at or before the Date of the STS answer: no session left (fail-closed).
        (0, True, 0),
        (-0.5, True, 0),
        (-90, True, -90),
    ],
)
def test_h6_the_session_length_at_the_boundary(seconds: float, blocked: bool, shown: int) -> None:
    found = boot(IAM_ADMIN, credentials=creds(seconds=seconds))
    assert ("GUARD-SESSION-001" in codes(found)) is blocked
    assert found.data.expires_in_s == shown


@pytest.mark.parametrize(
    ("who", "credentials", "shown"),
    [
        pytest.param(
            caller("infra-bootstrap"), creds(prefix="AKIA", seconds=None), None, id="b8-akia"
        ),
        # The prefix alone blocks: a known expiry within the hour does not admit a long-term key.
        pytest.param(
            caller("infra-bootstrap"), creds(prefix="AKIA"), 3600, id="b8-akia-with-expiry"
        ),
        pytest.param(caller("infra-bootstrap"), creds(seconds=None), None, id="b9-no-expiry"),
        pytest.param(caller("infra-bootstrap", date=None), creds(), None, id="b9-no-date"),
    ],
)
def test_b8_b9_long_term_or_unknown_sessions(
    who: CallerIdentity, credentials: CredentialInfo, shown: int | None
) -> None:
    found = boot(IAM_ADMIN, who, credentials)
    assert codes(found) == ["GUARD-SESSION-001", "GUARD-BOOTSTRAP-001"]
    assert found.data.expires_in_s == shown


@pytest.mark.parametrize(("seconds", "shown"), [(3605.5, 3606), (-0.5, 0), (-90, -90)])
def test_the_plan_mode_reports_the_expiry_without_a_session_rule(
    seconds: float, shown: int
) -> None:
    """D8: the session rules hold only in the bootstrap exception; STS refuses an expired
    key before the plan mode sees it, so a negative value here only reports the facts."""
    found = result(facts(got=role(), credentials=creds(seconds=seconds)))
    assert found.findings == ()
    assert found.data.expires_in_s == shown


def test_u4_the_approval_comes_in_every_bootstrap_result() -> None:
    for found in (
        boot(IAM_ADMIN),
        boot(IAM_ADMIN, credentials=creds(seconds=None)),
        result(facts(caller(account=OTHER)), BOOT),
    ):
        assert "GUARD-BOOTSTRAP-001" in codes(found)


# --- tool_env_allowed (S8, B40) ----------------------------------------------------------


def _f(code: str, severity: str) -> Finding:
    return Finding.model_validate(
        {"source": "guard", "severity": severity, "code": code, "message": "m"}
    )


@pytest.mark.parametrize(
    ("findings", "allowed"),
    [
        pytest.param([], True, id="none"),
        pytest.param([_f("GUARD-BOOTSTRAP-001", "approval_required")], True, id="bootstrap"),
        pytest.param(
            [_f("GUARD-BOOTSTRAP-001", "approval_required"), _f("GUARD-MFA-002", "info")],
            True,
            id="bootstrap-with-info",
        ),
        pytest.param([_f("GUARD-REGION-002", "warning")], True, id="warning"),
        pytest.param(
            [
                _f("GUARD-BOOTSTRAP-001", "approval_required"),
                _f("GUARD-TLS-001", "approval_required"),
            ],
            False,
            id="another-approval",
        ),
        pytest.param([_f("GUARD-IDENTITY-001", "blocked")], False, id="blocked"),
        pytest.param([_f("GUARD-STS-001", "error")], False, id="error"),
    ],
)
def test_b40_tool_env_allowed(findings: list[Finding], allowed: bool) -> None:
    assert tool_env_allowed(findings) is allowed
