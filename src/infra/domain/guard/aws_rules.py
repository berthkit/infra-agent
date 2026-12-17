"""The identity rules of the AWS guard (plan Z1.2.4, D5-D8, D14 pkt 2-3; Z1.2.4c).

Pure functions on the facts of the guard's subprocess (``IdentityFacts``) and on the stage
from ``project.yaml``; time is an input (the ``Date`` of the STS answer, never a clock).

- ``identity_gate`` decides in the subprocess whether ``iam:GetRole`` may run (D14, 2b):
  only for a role session in the stage's account and partition whose role name the mode
  allows (``infra-plan``, or a role of ``bootstrap_admins`` in the bootstrap exception).
  Anything else ends with ``role_skipped`` and no request to IAM.
- ``identity_result`` turns the facts into findings and the data of ``GuardResult``: the
  account, partition and role (D5, H7), the bootstrap exception with its approval code,
  ``client.yaml``'s login method, MFA in the trust policy (D6, D7, H1, U9) and the session's
  method, key and expiry (D8, H6).
- ``tool_env_allowed`` says when ``guard_aws`` may hand out the environment of tofu (S8).

Messages never hold a session name, a value of a credential or a name from the user's files.
"""

import math
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Final, Literal

from pydantic import JsonValue

from infra.domain.guard.aws_env import AwsStage
from infra.domain.guard.aws_errors import worker_error_finding, worker_failure_finding
from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.guard.aws_protocol import (
    CallerIdentity,
    IdentityFacts,
    IdentityRequest,
    RoleInfo,
)
from infra.domain.results import Finding, Severity
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.ids import matches_permission_set
from infra.domain.tenancy.models import AwsRole

SOURCE: Final = "guard"
ACCOUNT: Final = "GUARD-ACCOUNT-001"
PARTITION: Final = "GUARD-REGION-001"
NOT_INFRA_PLAN: Final = "GUARD-IDENTITY-001"
NOT_A_BOOTSTRAP_ADMIN: Final = "GUARD-IDENTITY-005"
LOGIN_MISMATCH: Final = "GUARD-IDENTITY-006"
SESSION: Final = "GUARD-SESSION-001"
METHOD: Final = "GUARD-SESSION-003"
NO_MFA: Final = "GUARD-MFA-001"
MFA_UNCHECKED: Final = "GUARD-MFA-002"
BOOTSTRAP: Final = "GUARD-BOOTSTRAP-001"

PLAN_ROLE: Final = "infra-plan"
ALLOWED_METHODS: Final = frozenset({"sso", "assume-role", "custom-process"})
# H6: 3600 s of ADR-047 plus 5 s for the resolution of the measurement as defined in ADR-048
# (the Date header has one second; the rounding of Expiration is unchecked); 3606 s is the
# first blocked value.
MAX_SESSION_SECONDS: Final = 3605
TEMPORARY_KEY_PREFIX: Final = "ASIA"
SSO_ROLE_PREFIX: Final = "AWSReservedSSO_"
# The path of a permission set's role, with or without a region (F3).
_SSO_ROLE_PATH: Final = re.compile(r"/aws-reserved/sso\.amazonaws\.com/([a-z0-9-]+/)?")
# Actions of a trust statement that do not let anyone in on their own (D7).
_SESSION_ONLY_ACTIONS: Final = frozenset({"sts:tagsession", "sts:setsourceidentity"})

Mfa = Literal["checked-trust-policy", "unchecked", "absent", "not-applicable"]


@dataclass(frozen=True)
class BootstrapException:
    """The bootstrap exception of ADR-016: a human from ``bootstrap_admins`` plans instead of
    ``infra-plan``. Z1.5.8 decides whether it applies; here it only comes from tests (D6)."""

    admins: tuple[AwsRole, ...]


@dataclass(frozen=True)
class GuardData:
    """What the guard found, without a session name (N9): ``role`` is the role's ARN."""

    account: str | None = None
    partition: str | None = None
    role: str | None = None
    mfa: Mfa = "not-applicable"
    expires_in_s: int | None = None
    profile: str | None = None


@dataclass(frozen=True)
class GuardResult:
    findings: tuple[Finding, ...]
    data: GuardData = field(default_factory=GuardData)


def _finding(code: str, severity: Severity, message: str) -> Finding:
    return Finding(source=SOURCE, severity=severity, code=code, message=message)


def _admins_in(bootstrap: BootstrapException, account: str) -> list[AwsRole]:
    return [admin for admin in bootstrap.admins if admin.account == account]


def _split_role(entry: str) -> tuple[str, str]:
    """``path/to/Name`` of ``bootstrap_admins`` as (``/path/to/``, ``Name``)."""
    *path, name = entry.split("/")
    return "/" + "".join(segment + "/" for segment in path), name


def identity_request(
    stage: AwsStage,
    isolated: IsolatedAwsConfig,
    bootstrap: BootstrapException | None = None,
) -> IdentityRequest:
    """The request of the subprocess: the stage, the mode and the names it may read (S4)."""
    names: tuple[str, ...] = ()
    sets: tuple[str, ...] = ()
    if bootstrap is not None:
        admins = _admins_in(bootstrap, stage.account)
        names = tuple(sorted({_split_role(a.role)[1] for a in admins if a.role is not None}))
        sets = tuple(sorted({a.permission_set for a in admins if a.permission_set is not None}))
    return IdentityRequest(
        region=stage.region,
        stage_account=stage.account,
        stage_partition=stage.partition,
        mode="plan" if bootstrap is None else "human-bootstrap",
        bootstrap_role_names=names,
        bootstrap_permission_sets=sets,
        expected_sections={
            "profiles": {k: dict(v) for k, v in isolated.expected_sections["profiles"].items()},
            "sso_sessions": {
                k: dict(v) for k, v in isolated.expected_sections["sso_sessions"].items()
            },
        },
    )


def _gate(
    caller: CallerIdentity,
    account: str,
    partition: str,
    names: Iterable[str] | None,
    permission_sets: Iterable[str],
) -> bool:
    """``names`` is ``None`` in the plan mode (only ``infra-plan``)."""
    if not (
        caller.account == account
        and caller.partition == partition
        and caller.kind == "assumed-role"
        and caller.role_name is not None
    ):
        return False
    if names is None:
        return caller.role_name == PLAN_ROLE
    role_name = caller.role_name
    return role_name in set(names) or any(
        matches_permission_set(role_name, permission_set) for permission_set in permission_sets
    )


def identity_gate(caller: CallerIdentity, request: IdentityRequest) -> bool:
    """Whether ``iam:GetRole`` may run (D14, 2b): a role session in the stage's account and
    partition with a role name the mode allows. Called in the subprocess (T1)."""
    names = None if request.mode == "plan" else request.bootstrap_role_names
    return _gate(
        caller,
        request.stage_account,
        request.stage_partition,
        names,
        request.bootstrap_permission_sets,
    )


def _stage_gate(
    caller: CallerIdentity, stage: AwsStage, bootstrap: BootstrapException | None
) -> bool:
    """``identity_gate`` from the stage and the bootstrap exception, as the parent sees it."""
    if bootstrap is None:
        return _gate(caller, stage.account, stage.partition, None, ())
    admins = _admins_in(bootstrap, stage.account)
    names = [_split_role(a.role)[1] for a in admins if a.role is not None]
    sets = [a.permission_set for a in admins if a.permission_set is not None]
    return _gate(caller, stage.account, stage.partition, names, sets)


# --- MFA in the trust policy (D7) -------------------------------------------------------


def _as_list(value: JsonValue) -> list[JsonValue] | None:
    if isinstance(value, list):
        return value
    if isinstance(value, str | dict):
        return [value]
    return None


def _session_only(statement: dict[str, JsonValue]) -> bool:
    if "Action" not in statement or "NotAction" in statement:
        return False
    actions = _as_list(statement["Action"])
    return bool(actions) and all(
        isinstance(action, str) and action.lower() in _SESSION_ONLY_ACTIONS
        for action in actions or ()
    )


def _requires_mfa(statement: dict[str, JsonValue]) -> bool:
    """``Bool`` with ``aws:MultiFactorAuthPresent`` = ``true`` (text or a list of one)."""
    condition = statement.get("Condition")
    if not isinstance(condition, dict):
        return False
    operator = condition.get("Bool")
    if not isinstance(operator, dict):
        return False
    values = [v for k, v in operator.items() if k.lower() == "aws:multifactorauthpresent"]
    return len(values) == 1 and values[0] in ("true", ["true"])


def trust_requires_mfa(policy: dict[str, JsonValue]) -> bool:
    """Every ``Allow`` of the trust policy requires MFA, except a statement whose actions are
    all ``sts:TagSession`` or ``sts:SetSourceIdentity`` (D7, N3), and at least one ``Allow``
    that lets someone in does. Any other shape is ``False`` (fail-closed, U5):
    ``BoolIfExists``, ``NotAction``, a statement that is not an object, an ``Effect`` that is
    neither ``Allow`` nor ``Deny``, no ``Allow`` at all or only session-only ones (impl-rv
    Z1.2.4c r1, note 2)."""
    statements = _as_list(policy.get("Statement", []))
    if not statements:
        return False
    entries = 0
    for statement in statements:
        if not isinstance(statement, dict):
            return False
        effect = statement.get("Effect")
        if effect == "Deny":
            continue
        if effect != "Allow":
            return False
        if _session_only(statement):
            continue
        if not _requires_mfa(statement):
            return False
        entries += 1
    return entries > 0


# --- the rules (D5-D8) ----------------------------------------------------------------------


def _role_arn(caller: CallerIdentity, role: RoleInfo | None) -> str | None:
    if role is not None:
        return f"arn:{caller.partition}:iam::{caller.account}:role{role.path}{role.name}"
    if caller.kind == "assumed-role" and caller.role_name is not None:
        return f"arn:{caller.partition}:sts::{caller.account}:assumed-role/{caller.role_name}"
    return None


def _account_findings(caller: CallerIdentity, stage: AwsStage) -> list[Finding]:
    found: list[Finding] = []
    if caller.account != stage.account:
        message = (
            "The session belongs to another AWS account than the stage's account in"
            " project.yaml. Log in to the stage's account."
        )
        found.append(_finding(ACCOUNT, "blocked", message))
    if caller.partition != stage.partition:
        message = (
            "The session belongs to another AWS partition than the stage's region. Use a"
            " profile in the stage's partition."
        )
        found.append(_finding(PARTITION, "blocked", message))
    return found


def _plan_findings(caller: CallerIdentity, role: RoleInfo | None) -> list[Finding]:
    message = (
        "The session is not the role infra-plan with the path / of the stage's account."
        " Assume the role infra-plan of the stage's account (ADR-016)."
    )
    if caller.kind != "assumed-role" or caller.role_name != PLAN_ROLE:
        return [_finding(NOT_INFRA_PLAN, "blocked", message)]
    if role is not None and role.path != "/":
        return [_finding(NOT_INFRA_PLAN, "blocked", message)]
    return []


def _same_role(caller: CallerIdentity, role: RoleInfo) -> bool:
    return role.name == caller.role_name and role.role_id == caller.role_id_prefix


def _admin_matches(admin: AwsRole, role: RoleInfo) -> bool:
    if admin.permission_set is not None:
        return matches_permission_set(role.name, admin.permission_set) and bool(
            _SSO_ROLE_PATH.fullmatch(role.path)
        )
    path, name = _split_role(admin.role or "")
    return (role.path, role.name) == (path, name)


def _login_findings(role: RoleInfo, method: str) -> list[Finding]:
    """The kind of session against ``clouds.aws.login`` of client.yaml (U9)."""
    reserved = role.name.startswith(SSO_ROLE_PREFIX)
    if reserved and not _SSO_ROLE_PATH.fullmatch(role.path):
        message = (
            "The session's role is named like a permission set's role but is not in the path"
            " of IAM Identity Center. Log in through IAM Identity Center."
        )
        return [_finding(LOGIN_MISMATCH, "blocked", message)]
    if reserved != (method == "sso"):
        message = (
            "The kind of session does not match clouds.aws.login in client.yaml (sso: a"
            " permission set of IAM Identity Center; local: an IAM role). Fix client.yaml or"
            " log in the way it says."
        )
        return [_finding(LOGIN_MISMATCH, "blocked", message)]
    return []


def _bootstrap_identity(
    caller: CallerIdentity,
    role: RoleInfo | None,
    bootstrap: BootstrapException,
    stage: AwsStage,
    method: str,
) -> tuple[list[Finding], Mfa]:
    not_admin = _finding(
        NOT_A_BOOTSTRAP_ADMIN,
        "blocked",
        "In the bootstrap exception the session must be a role of bootstrap_admins in the"
        " stage's account; root and IAM users are never allowed (ADR-048). Log in with a"
        " role of bootstrap_admins.",
    )
    if caller.kind != "assumed-role" or role is None:
        return [not_admin], "absent"
    login = _login_findings(role, method)
    if login:
        return login, "absent"
    if not any(_admin_matches(admin, role) for admin in _admins_in(bootstrap, stage.account)):
        return [not_admin], "absent"
    if role.name.startswith(SSO_ROLE_PREFIX):
        message = (
            "The session comes from IAM Identity Center, where the tool cannot check MFA;"
            " enforce MFA in IAM Identity Center."
        )
        return [_finding(MFA_UNCHECKED, "info", message)], "unchecked"
    if not trust_requires_mfa(role.trust_policy):
        message = (
            "The trust policy of the bootstrap role does not require MFA in every Allow"
            ' statement (Condition "Bool": {"aws:MultiFactorAuthPresent": "true"}). Fix the'
            " trust policy of the role."
        )
        return [_finding(NO_MFA, "blocked", message)], "absent"
    return [], "checked-trust-policy"


def _expires_in(facts: IdentityFacts) -> int | None:
    """Whole seconds from the ``Date`` of the STS answer to the expiry, rounded up.

    Rounding up keeps the data and the rule of H6 on one number: for a whole limit ``n``,
    ``x > n`` exactly when ``ceil(x) > n``, so a blocked session never shows an allowed value.
    A value of 0 or below is a session that ended by the time STS answered.
    """
    credentials, caller = facts.credentials, facts.caller
    if credentials is None or credentials.expiry is None:
        return None
    if caller is None or caller.response_time is None:
        return None
    return math.ceil((credentials.expiry - caller.response_time).total_seconds())


def _session_findings(facts: IdentityFacts) -> list[Finding]:
    """In the bootstrap exception: temporary credentials known to end within 3605 s of the
    STS answer (D8, H6); no Date header, no expiry, a long-term key or a session that ended
    by the time of the answer block."""
    credentials, caller = facts.credentials, facts.caller
    seconds = _expires_in(facts)
    problem: str | None = None
    if credentials is None or credentials.access_key_prefix != TEMPORARY_KEY_PREFIX:
        problem = "The credentials are long-term (an access key of an IAM user or root)."
    elif credentials.expiry is None:
        problem = "The expiry of the credentials is unknown."
    elif caller is None or caller.response_time is None or seconds is None:
        problem = "The answer of STS has no Date header, so the session's length is unknown."
    elif seconds > MAX_SESSION_SECONDS:
        problem = "The session ends more than one hour after the check."
    elif seconds <= 0:
        problem = "The session had ended by the time STS answered."
    if problem is None:
        return []
    message = problem + " Log in again with a session of at most one hour (ADR-047, ADR-048)."
    return [_finding(SESSION, "blocked", message)]


def bootstrap_finding() -> Finding:
    """The bootstrap exception always needs the approval of ``infra bootstrap`` (U4)."""
    message = (
        "This plan runs on a human's credentials in the bootstrap exception (ADR-016); it"
        " needs the approval of infra bootstrap (Z1.5.8)."
    )
    return _finding(BOOTSTRAP, "approval_required", message)


def _consistent(
    facts: IdentityFacts, stage: AwsStage, bootstrap: BootstrapException | None
) -> bool:
    """The subprocess read the role exactly when the gate allowed it (S4 (1))."""
    if facts.caller is None or facts.credentials is None:
        return False
    if _stage_gate(facts.caller, stage, bootstrap):
        return facts.role is not None and not facts.role_skipped
    return facts.role is None and facts.role_skipped


def identity_result(
    facts: IdentityFacts,
    stage: AwsStage,
    tenancy: Tenancy,
    bootstrap: BootstrapException | None = None,
    profile: str | None = None,
) -> GuardResult:
    """Every finding of the identity phase at once, and what the guard found (D5-D8)."""
    found: list[Finding] = [] if bootstrap is None else [bootstrap_finding()]
    if facts.error_step is not None and facts.error is not None:
        error = worker_error_finding(facts.error_step, facts.error)
        found.append(error or worker_failure_finding("unknown-pair"))
        return GuardResult(_sorted(found), GuardData(profile=profile))
    caller, credentials, role = facts.caller, facts.credentials, facts.role
    if caller is None or credentials is None or not _consistent(facts, stage, bootstrap):
        found.append(worker_failure_finding("bad-response"))
        return GuardResult(_sorted(found), GuardData(profile=profile))
    mfa: Mfa = "not-applicable"
    if credentials.method not in ALLOWED_METHODS:
        message = (
            "The credentials come from a method the tool does not use (allowed: an SSO"
            " session, role_arn with source_profile, credential_process)."
        )
        found.append(_finding(METHOD, "blocked", message))
    # Of a session in another account or partition nothing more is known: no request went
    # to IAM (D14, 2b), so the identity rules below do not run.
    stage_findings = _account_findings(caller, stage)
    found.extend(stage_findings)
    if stage_findings:
        found.extend(_session_findings(facts) if bootstrap is not None else [])
        return GuardResult(_sorted(found), _data(facts, caller, role, mfa, profile))
    if role is not None and not _same_role(caller, role):
        message = (
            "iam:GetRole gave another role than the session's (name or RoleId differ)."
            " Assume the role again."
        )
        found.append(_finding(NOT_INFRA_PLAN, "blocked", message))
    elif bootstrap is None:
        found.extend(_plan_findings(caller, role))
    else:
        login = tenancy.client.clouds.aws.login.method if tenancy.client.clouds.aws else "local"
        identity, mfa = _bootstrap_identity(caller, role, bootstrap, stage, login)
        found.extend(identity)
    if bootstrap is not None:
        found.extend(_session_findings(facts))
    return GuardResult(_sorted(found), _data(facts, caller, role, mfa, profile))


def _data(
    facts: IdentityFacts,
    caller: CallerIdentity,
    role: RoleInfo | None,
    mfa: Mfa,
    profile: str | None,
) -> GuardData:
    return GuardData(
        account=caller.account,
        partition=caller.partition,
        role=_role_arn(caller, role),
        mfa=mfa,
        expires_in_s=_expires_in(facts),
        profile=profile,
    )


def identity_findings(
    facts: IdentityFacts,
    stage: AwsStage,
    tenancy: Tenancy,
    bootstrap: BootstrapException | None = None,
) -> list[Finding]:
    """The findings of ``identity_result`` (plan, "C. Interfejsy")."""
    return list(identity_result(facts, stage, tenancy, bootstrap).findings)


def tool_env_allowed(findings: Sequence[Finding]) -> bool:
    """No ``error`` and no ``blocked``; every ``approval_required`` is the bootstrap
    exception, whose approval the caller asks for before tofu (S8 (1), Z1.5.8)."""
    return not any(
        finding.severity in ("error", "blocked")
        or (finding.severity == "approval_required" and finding.code != BOOTSTRAP)
        for finding in findings
    )


def _sorted(found: Iterable[Finding]) -> tuple[Finding, ...]:
    return tuple(sorted(dict.fromkeys(found), key=Finding.sort_key))
