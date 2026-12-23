"""The IAM policies of the client's Scaleway organization (plan Z1.2.5n, D2-D5, D9, D11;
ADR-029 P2, P4, P6, A2a).

Who is checked: every user of ``operators`` (``apply`` is a part of it) and of
``bootstrap_admins``, and the plan application of every operator. A policy reaches one of them
directly or through a group: by the group's members or by its flags ``all_users`` and
``all_applications`` (D5). Only the rules of those policies are read (D7); other people's
policies belong to no rule here.

The rules, one finding per holder and code, with the number of rules (W-N12):

- a role has a closed list of permission sets per scope (D3): the project of the environment,
  alone, and the organization. Another scope, a set outside the list of its scope or a rule
  without any set is ``GUARD-POLICY-001`` (operator), ``-002`` (administrator) or ``-003``
  (plan application). The list is the definition: a set Scaleway adds later blocks;
- the plan application whose key reads has every set of ``PLAN_READ_SETS`` in one rule in the
  scope of the organization (D2), else ``GUARD-POLICY-004``. On assumption 1, not measured
  yet, this is what makes the lists of the organization whole, so "nothing foreign is there" in
  the other checks rests on it;
- the bootstrap administrator whose key reads, in the first bootstrap, has every set of
  ``ADMIN_SETS`` in the scope of the organization, else ``GUARD-POLICY-006``: with fewer the
  API cuts some lists at status 200, and "no application is there" would prove nothing. The
  sets may come from several rules: the owner writes this policy by hand, and two rules give
  the same rights as one;
- a rule that denies or has a condition is ``GUARD-POLICY-005`` (D4): the bootstrap creates
  neither, so either is a change by hand. Such a rule does not count for ``-004`` and
  ``-006``; one that denies grants nothing, so it has no ``-001``-``-003``.

The scope of a rule and the principal of a policy are read by value, not by the presence of a
field (W-N8, W-N9): ``[]``, ``null``, ``""``, ``false`` and a missing field all say "not this
one". A policy without exactly one principal, with an ``id`` that is no UUID or of another
organization is ``GUARD-API-003`` (through ``ListQuery.belongs``), like a missing ``deny``,
``condition`` or flag. A policy of a group that is not on the list of groups is
``GUARD-API-006`` (D9).

Assumption 1 of the plan, not measured yet: a read set in the scope of the organization gives
the whole list. No value of an answer is in a finding or in ``repr`` (D11, W-N6): findings name
places in ``project.yaml``, numbers and the sets of the lists below.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from typing import Final, Literal

from infra.domain.guard.aws_env import SOURCE
from infra.domain.guard.scw_identity import HiddenAnswer, list_request, rules_request
from infra.domain.guard.scw_lists import (
    LIST_PARTIAL,
    WHOLE,
    ListPage,
    ListQuery,
    list_finding,
)
from infra.domain.guard.scw_profile import IsolatedScwProfile
from infra.domain.results import Finding, Location
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.ids import UUID_PATTERN

OPERATOR_RIGHTS: Final = "GUARD-POLICY-001"
ADMIN_RIGHTS: Final = "GUARD-POLICY-002"
PLAN_RIGHTS: Final = "GUARD-POLICY-003"
PLAN_READS: Final = "GUARD-POLICY-004"
RULE_FORM: Final = "GUARD-POLICY-005"
ADMIN_READS: Final = "GUARD-POLICY-006"

# ADR-029 A2a and P2: the only source of the sets, also for the test of the module (Z1.4.10).
PLAN_PROJECT_SETS: Final = (
    "ObjectStorageBucketsRead",
    "ObjectStorageObjectsRead",
    "KeyManagerReadOnly",
)
PLAN_READ_SETS: Final = (
    "IAMApplicationReadOnly",
    "IAMUserReadOnly",
    "IAMPolicyReadOnly",
    "AuditTrailReadOnly",
    "ProjectReadOnly",
    "IAMReadOnly",
)
OPERATOR_PROJECT_SETS: Final = ("ObjectStorageFullAccess", "ObjectStorageBucketPolicyFullAccess")
ADMIN_SETS: Final = (
    "IAMPolicyManager",
    "IAMApplicationManager",
    "AuditTrailReadOnly",
    "IAMReadOnly",
    "ProjectReadOnly",
)


class GroupAnswer(HiddenAnswer):
    id: str
    organization_id: str
    user_ids: tuple[str, ...]
    application_ids: tuple[str, ...]
    all_users: bool
    all_applications: bool


class PolicyAnswer(HiddenAnswer):
    id: str
    organization_id: str
    user_id: str | None = None
    group_id: str | None = None
    application_id: str | None = None
    no_principal: bool | None = None


class RuleAnswer(HiddenAnswer):
    id: str
    permission_set_names: tuple[str, ...] | None = None
    condition: str | None  # W-N3: "" and null say "no condition"; the field must be there
    deny: bool
    project_ids: tuple[str, ...] | None = None
    organization_id: str | None = None
    account_root_user_id: str | None = None


class GroupsPage(ListPage[GroupAnswer]):
    groups: tuple[GroupAnswer, ...]

    def entries(self) -> tuple[tuple[str, GroupAnswer], ...]:
        return tuple((group.id, group) for group in self.groups)


class PoliciesPage(ListPage[PolicyAnswer]):
    policies: tuple[PolicyAnswer, ...]

    def entries(self) -> tuple[tuple[str, PolicyAnswer], ...]:
        return tuple((policy.id, policy) for policy in self.policies)


class RulesPage(ListPage[RuleAnswer]):
    rules: tuple[RuleAnswer, ...]

    def entries(self) -> tuple[tuple[str, RuleAnswer], ...]:
        return tuple((rule.id, rule) for rule in self.rules)


def groups_query(organization_id: str) -> ListQuery[GroupAnswer]:
    return ListQuery(
        operation="ListGroups",
        request=partial(list_request, "ListGroups", organization_id),
        page=GroupsPage,
        belongs=lambda group: group.organization_id == organization_id,
        shorten="Delete the IAM groups nobody uses.",
    )


def policies_query(organization_id: str) -> ListQuery[PolicyAnswer]:
    def belongs(policy: PolicyAnswer) -> bool:
        principals = (policy.user_id, policy.group_id, policy.application_id, policy.no_principal)
        return (
            policy.organization_id == organization_id
            and UUID_PATTERN.fullmatch(policy.id) is not None  # W-N2: it enters a path
            and sum(map(bool, principals)) == 1
        )

    return ListQuery(
        operation="ListPolicies",
        request=partial(list_request, "ListPolicies", organization_id),
        page=PoliciesPage,
        belongs=belongs,
        shorten="Delete the IAM policies nobody uses.",
    )


def rules_query(policy_id: str) -> ListQuery[RuleAnswer]:
    return ListQuery(
        operation="ListRules",
        request=partial(rules_request, policy_id),
        page=RulesPage,
        belongs=lambda rule: True,  # a rule does not name its policy
        shorten="Give operators one policy of their group and delete the policies nobody uses.",
    )


@dataclass(frozen=True)
class _Role:
    code: str
    name: str
    principal: Literal["user", "application"]
    project: tuple[str, ...]
    organization: tuple[str, ...]
    advice: str

    def allowed(self) -> str:
        scopes = {"the project of this environment alone": self.project}
        scopes["the organization"] = self.organization
        return "; ".join(f"in {name}: {', '.join(sets)}" for name, sets in scopes.items() if sets)


_OPERATOR: Final = _Role(
    OPERATOR_RIGHTS,
    "This operator",
    "user",
    OPERATOR_PROJECT_SETS,
    (),
    "Delete the rule or take the user out of the group in the Scaleway console; the bootstrap"
    " creates the policies of operators.",
)
_ADMIN: Final = _Role(
    ADMIN_RIGHTS,
    "This bootstrap administrator",
    "user",
    (),
    ADMIN_SETS,
    "Delete the rule or take the user out of the group in the Scaleway console; the owner of the"
    " organization fixes the administrator's policy.",
)
_PLAN: Final = _Role(
    PLAN_RIGHTS,
    "This plan application",
    "application",
    PLAN_PROJECT_SETS,
    PLAN_READ_SETS,
    "Fix the policy of the plan application with the bootstrap.",
)


@dataclass(frozen=True)
class Holder:
    """A user or a plan application of ``project.yaml`` and its place there."""

    role: _Role
    identifier: str
    place: str

    @property
    def issues_keys(self) -> bool:
        """A bootstrap administrator, who issues the plan keys."""
        return self.role is _ADMIN


@dataclass(frozen=True)
class HeldPolicy:
    """A policy that reaches someone of ``project.yaml``; its rules must be read (D7)."""

    policy: PolicyAnswer
    holders: frozenset[Holder]


def holders(tenancy: Tenancy) -> tuple[Holder, ...]:
    """Everyone of ``project.yaml`` with their places; ``scw_keys`` reads it too."""
    identities = tenancy.project.identities.scaleway
    if identities is None:
        return ()
    base = "identities.scaleway"
    found: list[Holder] = []
    for index, operator in enumerate(identities.operators):
        place = f"{base}.operators[{index}]"
        found.append(Holder(_OPERATOR, operator.user_id, f"{place}.user_id"))
        if operator.application_id:
            found.append(Holder(_PLAN, operator.application_id, f"{place}.application_id"))
    for index, admin in enumerate(identities.bootstrap_admins):
        place = f"{base}.bootstrap_admins[{index}].user_id"
        found.append(Holder(_ADMIN, admin.user_id, place))
    return tuple(found)


def reader_of(tenancy: Tenancy, application_id: str | None, user_id: str | None) -> Holder | None:
    """Whose key reads the organization: the plan application or the bootstrap administrator of
    ``project.yaml`` with this one identifier; ``None`` for an operator, for anyone else and for
    two identifiers."""
    if application_id and user_id:
        return None
    for holder in holders(tenancy):
        identifier = application_id if holder.role is _PLAN else user_id
        if holder.role is not _OPERATOR and holder.identifier == identifier:
            return holder
    return None


def _reaches(policy: PolicyAnswer, group: GroupAnswer | None, holder: Holder) -> bool:
    if holder.role.principal == "user":
        direct, members = policy.user_id, () if group is None else group.user_ids
        everyone = group is not None and group.all_users
    else:
        direct, members = policy.application_id, () if group is None else group.application_ids
        everyone = group is not None and group.all_applications
    return direct == holder.identifier or everyone or holder.identifier in members


def held_policies(
    tenancy: Tenancy, groups: Sequence[GroupAnswer], policies: Sequence[PolicyAnswer]
) -> tuple[HeldPolicy, ...] | Finding:
    """The policies whose rules the guard reads, in the order of ``ListPolicies`` (W-N13), or
    ``GUARD-API-006`` when one belongs to a group that is not on the list (D9)."""
    by_id = {group.id: group for group in groups}
    if any(policy.group_id and policy.group_id not in by_id for policy in policies):
        message = (
            "An IAM policy of the organization belongs to a group that is not on the list of"
            " groups, so the key of the profile sees only a part of the organization, or the"
            f" groups changed between two reads. Run the command again; if it repeats, {WHOLE}"
        )
        return list_finding("ListGroups", LIST_PARTIAL, message)
    everyone = holders(tenancy)
    held: list[HeldPolicy] = []
    for policy in policies:
        group = by_id[policy.group_id] if policy.group_id else None
        reached = frozenset(one for one in everyone if _reaches(policy, group, one))
        if reached:
            held.append(HeldPolicy(policy, reached))
    return tuple(held)


def _scope(
    rule: RuleAnswer, profile: IsolatedScwProfile
) -> Literal["project", "organization"] | None:
    """The scope of the rule, whoever holds it; ``None`` for another or a further project,
    another organization, an account, none or two."""
    if sum(map(bool, (rule.project_ids, rule.organization_id, rule.account_root_user_id))) != 1:
        return None
    if rule.project_ids == (profile.project_id,):
        return "project"
    return "organization" if rule.organization_id == profile.organization_id else None


def _allowed_sets(
    rule: RuleAnswer, role: _Role, profile: IsolatedScwProfile
) -> tuple[str, ...] | None:
    """The sets the role may have in the scope of the rule; ``None``: the scope is not its."""
    scope = _scope(rule, profile)
    if scope is None:
        return None
    return (role.project if scope == "project" else role.organization) or None


def _finding(code: str, holder: Holder, message: str) -> Finding:
    location = Location(field=holder.place)
    return Finding(source=SOURCE, severity="blocked", code=code, message=message, location=location)


def _rights(
    holder: Holder, rules: Sequence[RuleAnswer], profile: IsolatedScwProfile
) -> Finding | None:
    """``GUARD-POLICY-001``-``-003`` with both numbers and the role's whole list (W-N11)."""
    role = holder.role
    scopes = sets = 0
    for rule in rules:
        allowed = _allowed_sets(rule, role, profile)
        scopes += allowed is None
        names = set(rule.permission_set_names or ())
        # In a scope that is not the role's, a set counts when the role has it in no scope.
        sets += not names or not names <= set(allowed or (*role.project, *role.organization))
    if not scopes and not sets:
        return None
    message = (
        f"{role.name} has IAM rights outside its role, in its own policies or through a group:"
        f" {scopes} rule(s) with another scope and {sets} rule(s) with another permission set or"
        f" without any; one rule may count in both. Allowed {role.allowed()} (ADR-029)."
        f" {role.advice}"
    )
    return _finding(role.code, holder, message)


def _reads(
    holder: Holder, rules: Sequence[RuleAnswer], profile: IsolatedScwProfile
) -> Finding | None:
    """``GUARD-POLICY-004`` unless one clean rule in the scope of the organization has every
    read set; the text does not depend on the order of the rules (W-N10)."""
    granted = [
        set(rule.permission_set_names or ())
        for rule in rules
        if _scope(rule, profile) == "organization"
    ]
    if any(names.issuperset(PLAN_READ_SETS) for names in granted):
        return None
    missing = [name for name in PLAN_READ_SETS if not any(name in names for names in granted)]
    detail = (
        f"missing from every such rule: {', '.join(missing)}"
        if missing
        else "the sets are spread over several rules and no single rule has them all"
    )
    message = (
        "The plan application of the profile's key has no single rule, without deny and without a"
        " condition, with every read set in the scope of the organization;"
        f" {detail}. Until it does, the lists of the organization prove nothing. Fix the second"
        " rule of its policy with the bootstrap (ADR-029 A2a)."
    )
    return _finding(PLAN_READS, holder, message)


def _admin_reads(
    holder: Holder, rules: Sequence[RuleAnswer], profile: IsolatedScwProfile
) -> Finding | None:
    """``GUARD-POLICY-006`` unless the clean rules in the scope of the organization together have
    every set of the administrator; the names are of our list, in its order."""
    names: set[str] = set()
    for rule in rules:
        if _scope(rule, profile) == "organization":
            names.update(rule.permission_set_names or ())
    missing = [name for name in ADMIN_SETS if name not in names]
    if not missing:
        return None
    message = (
        "The key of the profile belongs to a bootstrap administrator who, counting only rules"
        " without deny and without a condition in the scope of the organization, does not have:"
        f" {', '.join(missing)}. Without all five sets the lists of the organization prove"
        " nothing. The owner of the organization fixes the administrator's policy."
    )
    return _finding(ADMIN_READS, holder, message)


def check_policies(
    profile: IsolatedScwProfile,
    tenancy: Tenancy,
    reader: Holder,
    read: Mapping[HeldPolicy, Sequence[RuleAnswer]],
) -> tuple[Finding, ...]:
    """Every finding of every holder at once. ``reader`` is the holder of ``project.yaml`` whose
    key reads (``reader_of``, from the key's phase); the project and the organization come
    from ``project.yaml`` through ``profile``, never from an answer."""
    found: list[Finding | None] = []
    for holder in holders(tenancy):
        rules = [rule for held, each in read.items() if holder in held.holders for rule in each]
        clean = [rule for rule in rules if not rule.deny and not rule.condition]
        found.append(_rights(holder, [rule for rule in rules if not rule.deny], profile))
        if holder == reader:
            judged = _admin_reads if holder.issues_keys else _reads
            found.append(judged(holder, clean, profile))
        if len(clean) < len(rules):
            message = (
                f"{holder.role.name} has {len(rules) - len(clean)} IAM rule(s) that deny or have a"
                " condition, in its own policies or through a group. The bootstrap creates"
                " neither, so the guard accepts neither. Delete the deny or the condition, or the"
                " whole rule, in the Scaleway console."
            )
            found.append(_finding(RULE_FORM, holder, message))
    return tuple(finding for finding in found if finding is not None)
