"""The IAM policies of the Scaleway organization (plan Z1.2.5n, D2-D5, D9, D11; W-N2-W-N6,
W-N8-W-N12, W-N14; ADR-029 P2, P4, P6, A2a).

Every code with a hit and a miss on answers in the form of the SDK and of the sandbox, read
with the models of the pages; how the pages make a list is in test_scw_lists.py and who sends
the requests in tests/app/test_scw_guard.py. Every value is synthetic.
"""

from collections.abc import Iterator, Sequence
from typing import Any

import pytest

from infra.domain.guard.scw_lists import CompleteList, ListQuery, PartialList, add_page
from infra.domain.guard.scw_policies import (
    ADMIN_SETS,
    OPERATOR_PROJECT_SETS,
    PLAN_PROJECT_SETS,
    PLAN_READ_SETS,
    check_policies,
    groups_query,
    held_policies,
    policies_query,
    reader_of,
    rules_query,
)
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from scw_guard_fixtures import (
    ADMIN,
    ADMIN_RULES,
    APPLICATION,
    GROUPS,
    OPERATOR_RULES,
    OPERATORS,
    ORGANIZATION,
    OTHER_APPLICATION,
    OTHER_PROJECT,
    PLAN_RULES,
    PROJECT,
    TOOL_PROFILE_OF_PLAN,
    Json,
    answer,
    group,
    iam_id,
    iam_policies,
    list_body,
    policy,
    project_rule,
    rule,
    scw_tenancy,
    two_applications,
    with_identities,
)

OTHER_ORGANIZATION = "0a000000-0000-4000-8000-000000000002"
OTHER_SET = "ASetOfTomorrow"  # a set of no list
OUR_SETS = {*PLAN_PROJECT_SETS, *PLAN_READ_SETS, *OPERATOR_PROJECT_SETS, *ADMIN_SETS}
OP_0, OP_1 = "operators[0].user_id", "operators[1].user_id"
APP_0, APP_1 = "operators[0].application_id", "operators[1].application_id"
ADMIN_0 = "bootstrap_admins[0].user_id"


def texts(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict | list | tuple):
        for each in value.values() if isinstance(value, dict) else value:
            yield from texts(each)


def whole[T](query: ListQuery[T], name: str, objects: Sequence[Json]) -> CompleteList[T] | Finding:
    step = add_page(PartialList(), answer(list_body(name, objects)), query)
    assert not isinstance(step, PartialList)
    return step


def check(
    policies: Sequence[Json],
    groups: Sequence[Json] = GROUPS,
    tenancy: Tenancy | None = None,
    user_id: str | None = None,
) -> tuple[Finding, ...]:
    """The rules on the whole organization, read with the key of the plan application or, with
    ``user_id``, of that administrator; no text of an answer may be in a finding or in
    ``repr`` (W-N6), only the sets of our own lists."""
    tenancy = tenancy or scw_tenancy()
    reader = reader_of(tenancy, None if user_id else APPLICATION, user_id)
    assert reader is not None
    shown: list[object] = []

    def judged() -> tuple[Finding, ...]:
        read_groups = whole(groups_query(ORGANIZATION), "groups", groups)
        if isinstance(read_groups, Finding):
            return (read_groups,)
        read_policies = whole(policies_query(ORGANIZATION), "policies", policies)
        if isinstance(read_policies, Finding):
            return (read_policies,)
        held = held_policies(tenancy, read_groups.objects, read_policies.objects)
        if isinstance(held, Finding):
            return (held,)
        read = {}
        for one in held:
            (rules,) = (each["rules"] for each in policies if each["id"] == one.policy.id)
            listed = whole(rules_query(one.policy.id), "rules", rules)
            if isinstance(listed, Finding):
                return (listed,)
            read[one] = listed.objects
            shown.extend([one.policy, *listed.objects])
        shown.extend([*read_groups.objects, read_groups, read_policies])
        return check_policies(TOOL_PROFILE_OF_PLAN, tenancy, reader, read)

    found = judged()
    said = repr(shown) + "".join(repr(one) + one.model_dump_json() for one in found)
    given = {text for text in texts([list(policies), list(groups)]) if text.strip()}
    assert not [text for text in given - OUR_SETS if text in said]
    return found


def places(found: Sequence[Finding]) -> list[tuple[str, str]]:
    result = []
    for one in found:
        assert (one.severity, one.source) == ("blocked", "guard")
        assert one.location is not None and one.location.field is not None
        place = one.location.field.removeprefix("identities.scaleway.")
        result.append((one.code.removeprefix("GUARD-POLICY-"), place))
    return result


def codes(found: Sequence[Finding]) -> list[str]:
    return [one.code for one in found]


# --- what passes -------------------------------------------------------------------------------


def test_the_sets_of_the_roles_are_pinned() -> None:
    # ADR-029 A2a and P2; the module of Z1.4.10 is tested against the same constants.
    assert PLAN_PROJECT_SETS == (
        "ObjectStorageBucketsRead",
        "ObjectStorageObjectsRead",
        "KeyManagerReadOnly",
    )
    assert " ".join(PLAN_READ_SETS) == (
        "IAMApplicationReadOnly IAMUserReadOnly IAMPolicyReadOnly AuditTrailReadOnly"
        " ProjectReadOnly IAMReadOnly"
    )
    assert OPERATOR_PROJECT_SETS == (
        "ObjectStorageFullAccess",
        "ObjectStorageBucketPolicyFullAccess",
    )
    assert " ".join(ADMIN_SETS) == (
        "IAMPolicyManager IAMApplicationManager AuditTrailReadOnly IAMReadOnly ProjectReadOnly"
    )


CLEAN = [
    pytest.param(iam_policies(), id="sandbox-form"),
    pytest.param(iam_policies(admin=[rule(*ADMIN_SETS[:3])]), id="three-sets-of-the-admin"),
    pytest.param(iam_policies(operators=[]), id="operators-without-rules"),
    pytest.param([iam_policies()[2]], id="the-plan-policy-alone"),
    pytest.param(
        [*iam_policies(), policy(30, rule("IAMManager"), user_id=iam_id(99))], id="someone-else"
    ),
    pytest.param(
        [*iam_policies(), policy(30, rule("IAMManager"), no_principal=True)], id="nobody"
    ),  # W-N8
    pytest.param(
        iam_policies(plan=[*PLAN_RULES, project_rule(PLAN_PROJECT_SETS[0])]), id="third-rule"
    ),
]


@pytest.mark.parametrize("policies", CLEAN)
def test_a_clean_organization_has_no_finding(policies: list[Json]) -> None:
    assert check(policies) == ()


@pytest.mark.parametrize("empty", [[], None, ...], ids=["list", "null", "missing"])
def test_the_scope_is_read_by_value(empty: object) -> None:
    # W-N9: the rule of the organization beside an empty list of projects, in every form.
    other: dict[str, object] = {"organization_id": empty or None, "account_root_user_id": ""}
    plan = [
        project_rule(*PLAN_PROJECT_SETS, **other),
        rule(*PLAN_READ_SETS, project_ids=empty, account_root_user_id=...),
    ]
    assert check(iam_policies(plan=plan)) == ()


# --- rights outside the role: 001, 002, 003 (D3; C26, C33, C41) ----------------------------------

FOREIGN_SCOPES: list[dict[str, object]] = [
    {"project_ids": [OTHER_PROJECT], "organization_id": None},
    {"project_ids": [PROJECT, OTHER_PROJECT], "organization_id": None},
    {"organization_id": None, "account_root_user_id": iam_id(98)},
    {"organization_id": None},  # W-N9: an empty list of projects alone is no scope
    {"organization_id": None, "project_ids": None},
    {"project_ids": [PROJECT]},  # two at once
    {"organization_id": OTHER_ORGANIZATION},
]
OUTSIDE = [
    # C26: whatever an operator must not have, and a set of another role.
    *(
        ("operators", rule(name), 1, 1)
        for name in (
            "AuditTrailFullAccess",
            "NotificationManagerFullAccess",
            "ProjectManager",
            "IAMManager",
            "IAMApplicationManager",
        )
    ),
    ("operators", rule(OPERATOR_PROJECT_SETS[0]), 1, 0),
    ("operators", project_rule(PLAN_PROJECT_SETS[0]), 0, 1),
    ("operators", project_rule(OPERATOR_PROJECT_SETS[0], OTHER_SET), 0, 1),
    ("operators", project_rule(), 0, 1),
    ("operators", project_rule(permission_set_names=None), 0, 1),
    *(("operators", rule(OPERATOR_PROJECT_SETS[0], **scope), 1, 0) for scope in FOREIGN_SCOPES),
    ("admin", rule("IAMManager"), 0, 1),
    ("admin", project_rule("ProjectReadOnly"), 1, 0),
    ("plan", project_rule("ObjectStorageObjectsWrite"), 0, 1),
    ("plan", rule(PLAN_PROJECT_SETS[0]), 0, 1),  # C41: a set of the project in the organization
    ("plan", project_rule(PLAN_READ_SETS[0]), 0, 1),
    *(("plan", rule(PLAN_READ_SETS[0], **scope), 1, 0) for scope in FOREIGN_SCOPES),
]
ROLES: dict[str, tuple[Sequence[Json], list[tuple[str, str]], str]] = {
    "operators": (OPERATOR_RULES, [("001", OP_0), ("001", OP_1)], "take the user out"),
    "admin": (ADMIN_RULES, [("002", ADMIN_0)], "the owner of the organization"),
    "plan": (PLAN_RULES, [("003", APP_0)], "with the bootstrap"),
}


@pytest.mark.parametrize(("role", "extra", "scopes", "sets"), OUTSIDE)
def test_a_rule_outside_the_role_blocks(role: str, extra: Json, scopes: int, sets: int) -> None:
    rules, expected, advice = ROLES[role]
    found = check(iam_policies(**{role: [*rules, extra]}))
    assert places(found) == expected
    for one in found:
        # W-N11: both numbers, the whole list of the role and what to do.
        assert f"{scopes} rule(s) with another scope and {sets} rule(s)" in one.message
        assert advice in one.message


def test_the_message_names_the_whole_list_of_the_role() -> None:
    found = check(
        iam_policies(
            plan=[*PLAN_RULES, rule(OTHER_SET)],
            operators=[rule(OTHER_SET)],
            admin=[*ADMIN_RULES, rule(OTHER_SET)],
        )
    )
    operator, plan, _, admin = found
    project, organization = "in the project of this environment alone", "in the organization"
    assert f"Allowed {project}: {', '.join(OPERATOR_PROJECT_SETS)} (" in operator.message
    assert f"Allowed {organization}: {', '.join(ADMIN_SETS)} (" in admin.message
    assert f"{project}: {', '.join(PLAN_PROJECT_SETS)}; {organization}: " in plan.message
    assert f"{organization}: {', '.join(PLAN_READ_SETS)} (" in plan.message


def test_several_policies_of_one_user_are_one_finding_with_their_number() -> None:
    # W-N12: the second operator is in apply too, and has one place.
    extra = [
        policy(30, rule(OTHER_SET), project_rule(OTHER_SET), user_id=OPERATORS[1]),
        policy(31, rule(OTHER_SET), user_id=OPERATORS[1]),
    ]
    (one,) = check([*iam_policies(), *extra])
    assert places([one]) == [("001", OP_1)]
    assert "2 rule(s) with another scope and 3 rule(s)" in one.message
    assert "one rule may count in both" in one.message  # impl-rv Z1.2.5n r1, remark 5


def test_the_plan_application_of_every_operator_is_checked() -> None:
    # -004 belongs to the application whose key reads, -003 to each of them (D2).
    extra = [*iam_policies(), policy(30, rule("IAMManager"), application_id=OTHER_APPLICATION)]
    assert places(check(extra, tenancy=two_applications())) == [("003", APP_1)]
    assert check(extra) == ()


# --- through groups (D5, D9) ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("members", "expected"),
    [
        ({"user_ids": [OPERATORS[0]]}, [("001", OP_0)]),
        ({"user_ids": [ADMIN]}, [("002", ADMIN_0)]),
        ({"application_ids": [APPLICATION]}, [("003", APP_0)]),
        # W-N12: three users, three places.
        ({"all_users": True}, [("001", OP_0), ("001", OP_1), ("002", ADMIN_0)]),
        ({"all_applications": True}, [("003", APP_0)]),
        ({"user_ids": [APPLICATION], "application_ids": [OPERATORS[0]]}, []),
    ],
    ids=["operator", "admin", "application", "all-users", "all-applications", "mixed-up"],
)
def test_a_member_of_a_default_group_has_its_rights(
    members: dict[str, Any], expected: list[tuple[str, str]]
) -> None:
    groups = [group(1, **members), *GROUPS[1:]]
    assert places(check(iam_policies(), groups)) == expected


@pytest.mark.parametrize(
    "members", [{"application_ids": [APPLICATION]}, {"all_applications": True}]
)
def test_the_read_sets_count_through_a_group(members: dict[str, Any]) -> None:
    # W-N10: the same for a policy of the application and for one of its group.
    policies = iam_policies(plan=PLAN_RULES[:1])
    assert places(check(policies)) == [("004", APP_0)]
    policies.append(policy(30, PLAN_RULES[1], group_id=iam_id(4)))
    assert check(policies, [*GROUPS, group(4, **members)]) == ()


def test_a_policy_of_an_unknown_group_means_a_part_of_the_organization() -> None:
    (one,) = check(iam_policies(), GROUPS[1:])
    assert (one.code, one.severity) == ("GUARD-API-006", "blocked")
    assert one.location is not None and one.location.field == "scaleway-api ListGroups"


# --- the read sets of the plan application: 004 (D2) ---------------------------------------------


@pytest.mark.parametrize("missing", PLAN_READ_SETS)
def test_each_missing_read_set_blocks_and_is_named(missing: str) -> None:
    rest = [name for name in PLAN_READ_SETS if name != missing]
    (one,) = check(iam_policies(plan=[PLAN_RULES[0], rule(*rest)]))
    assert places([one]) == [("004", APP_0)]
    assert f"missing from every such rule: {missing}." in one.message


@pytest.mark.parametrize(
    "policies",
    [iam_policies(plan=PLAN_RULES[:1]), iam_policies()[3:], []],
    ids=["no-second-rule", "no-policy", "no-policies"],
)
def test_without_the_rule_every_read_set_is_missing(policies: list[Json]) -> None:
    (one,) = check(policies)
    assert places([one]) == [("004", APP_0)]
    assert f"missing from every such rule: {', '.join(PLAN_READ_SETS)}." in one.message


def test_the_sets_spread_over_two_rules_are_not_complete() -> None:
    # W-N10, W-N5: the same text in both orders.
    halves = [rule(*PLAN_READ_SETS[:3]), rule(*PLAN_READ_SETS[3:])]
    found = check(iam_policies(plan=halves))
    assert (places(found), found) == ([("004", APP_0)], check(iam_policies(plan=halves[::-1])))
    assert "no single rule has them all" in found[0].message


def test_the_read_sets_in_the_project_are_not_the_read_sets() -> None:
    found = check(iam_policies(plan=[project_rule(*PLAN_READ_SETS)]))
    assert places(found) == [("003", APP_0), ("004", APP_0)]


# --- the sets of the administrator whose key reads: 006 ------------------------------------------

ALL_006 = ("006", ADMIN_0)


def test_only_an_administrator_or_a_plan_application_reads() -> None:
    tenancy = scw_tenancy()
    for application_id, user_id, place in (
        (APPLICATION, None, APP_0),
        (None, ADMIN, ADMIN_0),
        (None, OPERATORS[0], None),
        (ADMIN, None, None),
        (None, APPLICATION, None),
        (APPLICATION, ADMIN, None),
        (OTHER_APPLICATION, None, None),
        (None, None, None),
    ):
        found = reader_of(tenancy, application_id, user_id)
        expected = None if place is None else f"identities.scaleway.{place}"
        assert (None if found is None else found.place) == expected


@pytest.mark.parametrize("missing", ADMIN_SETS)
def test_each_missing_set_of_the_administrator_blocks_and_is_named(missing: str) -> None:
    rest = [name for name in ADMIN_SETS if name != missing]
    policies = iam_policies(admin=[rule(*rest)])
    (one,) = check(policies, user_id=ADMIN)
    assert places([one]) == [ALL_006]
    assert f"does not have: {missing}." in one.message
    assert "owner of the organization" in one.message
    assert check(policies) == ()  # read with the plan key, the same policy is no matter of -006


def test_the_sets_of_the_administrator_may_come_from_several_rules_and_policies() -> None:
    # The owner writes this policy by hand; two rules give the same rights as one.
    halves = [rule(*ADMIN_SETS[:2]), rule(*ADMIN_SETS[2:])]
    assert check(iam_policies(admin=halves), user_id=ADMIN) == ()
    extra = policy(30, halves[1], group_id=iam_id(4))
    groups = [*GROUPS, group(4, user_ids=[ADMIN])]
    assert check([*iam_policies(admin=halves[:1]), extra], groups, user_id=ADMIN) == ()
    assert places(check([*iam_policies(admin=halves[:1]), extra], user_id=ADMIN)) != []


@pytest.mark.parametrize(
    ("change", "other"),
    [
        ({"deny": True}, "005"),
        ({"condition": "request.ip"}, "005"),
        ({"project_ids": [PROJECT], "organization_id": None}, "002"),
        ({"organization_id": OTHER_ORGANIZATION}, "002"),
    ],
    ids=["deny", "condition", "project", "other-organization"],
)
def test_a_rule_that_does_not_give_the_whole_organization_does_not_count(
    change: dict[str, object], other: str
) -> None:
    rules = [rule(*ADMIN_SETS[:4]), rule(ADMIN_SETS[4], **change)]
    found = check(iam_policies(admin=rules), user_id=ADMIN)
    assert sorted(places(found)) == sorted([ALL_006, (other, ADMIN_0)])
    # The same through a group alone: both findings, so the user sees the rule to delete.
    alone = [policy(30, *rules, group_id=iam_id(4))]
    found = check(alone, [group(4, user_ids=[ADMIN])], user_id=ADMIN)
    assert sorted(places(found)) == sorted([ALL_006, (other, ADMIN_0)])


def test_only_the_administrator_who_reads_needs_the_sets() -> None:
    # Neither a second administrator nor the plan application, whose rule -004 judges its own run.
    first, second = ADMIN, iam_id(77)
    identities = scw_tenancy().project.identities.scaleway
    assert identities is not None
    entry = identities.bootstrap_admins[0]
    tenancy = with_identities(
        bootstrap_admins=(entry, entry.model_copy(update={"user_id": second}))
    )
    policies = iam_policies(plan=PLAN_RULES[:1])
    assert check(policies, tenancy=tenancy, user_id=first) == ()
    found = check(policies, tenancy=tenancy, user_id=second)
    assert places(found) == [("006", "bootstrap_admins[1].user_id")]
    assert f"does not have: {', '.join(ADMIN_SETS)}." in found[0].message
    assert places(check(policies, tenancy=tenancy)) == [("004", APP_0)]


# --- deny and condition: 005 (D4) ----------------------------------------------------------------

DIRTY = [{"deny": True}, {"condition": "request.ip == '192.0.2.1'"}, {"condition": " \n"}]  # W-N3


@pytest.mark.parametrize("dirty", DIRTY, ids=["deny", "condition", "blank-condition"])
def test_a_rule_that_denies_or_has_a_condition_blocks(dirty: dict[str, object]) -> None:
    only = iam_policies(plan=[PLAN_RULES[0], rule(*PLAN_READ_SETS, **dirty)])
    assert places(check(only)) == [("004", APP_0), ("005", APP_0)]
    beside = iam_policies(plan=[*PLAN_RULES, rule(*PLAN_READ_SETS, **dirty)])
    assert places(check(beside)) == [("005", APP_0)]
    operators = iam_policies(operators=[project_rule(*OPERATOR_PROJECT_SETS, **dirty)])
    assert places(check(operators)) == [("005", OP_0), ("005", OP_1)]
    admin = iam_policies(admin=[rule(*ADMIN_SETS, **dirty), *ADMIN_RULES])
    (one,) = check(admin)
    assert (places([one]), "has 1 IAM rule(s)" in one.message) == ([("005", ADMIN_0)], True)


def test_a_rule_that_denies_grants_nothing() -> None:
    denied = iam_policies(operators=[rule("IAMManager", deny=True)])
    assert places(check(denied)) == [("005", OP_0), ("005", OP_1)]


def test_the_sandbox_with_the_old_rule_of_operators() -> None:
    # W-N14: IAMApplicationManager with a condition, the canonical form before round 6 of the ADR.
    old = rule("IAMApplicationManager", condition=f"resource.id == '{iam_id(97)}'")
    groups = [*GROUPS[:2], group(3, user_ids=[OPERATORS[0]])]
    found = check(iam_policies(operators=[*OPERATOR_RULES, old]), groups)
    assert places(found) == [("001", OP_0), ("005", OP_0)]


# --- the form of an answer: GUARD-API-003 (W-N2-W-N4, W-N8) --------------------------------------


@pytest.mark.parametrize("value", [False, None, ...], ids=["false", "null", "missing"])
def test_the_principal_is_read_by_value(value: object) -> None:
    policies = iam_policies()
    policies[4] = policy(21, *ADMIN_RULES, user_id=ADMIN, no_principal=value, group_id="")
    if value is ...:
        del policies[4]["no_principal"]
    assert check(policies) == ()


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"no_principal": False},
        {"user_id": ADMIN, "no_principal": True},
        {"user_id": ADMIN, "application_id": APPLICATION},
        {"no_principal": "true"},
        {"user_id": ADMIN, "id": "../../account/v3/projects"},  # W-N2
        {"user_id": ADMIN, "id": iam_id(10).upper()},
        {"user_id": ADMIN, "organization_id": OTHER_ORGANIZATION},
    ],
)
def test_a_policy_outside_the_model_is_api_003(changes: dict[str, object]) -> None:
    (one,) = check([*iam_policies(), policy(30, **changes)])
    assert one.code == "GUARD-API-003"
    assert one.location is not None and one.location.field == "scaleway-api ListPolicies"


@pytest.mark.parametrize("name", ["condition", "deny"])
@pytest.mark.parametrize("value", [..., "false", 0], ids=["missing", "text", "number"])
def test_a_rule_outside_the_model_is_api_003(name: str, value: object) -> None:
    if (name, value) == ("condition", "false"):
        value = False
    found = check(iam_policies(admin=[rule(*ADMIN_SETS, **{name: value})]))
    assert codes(found) == ["GUARD-API-003"]


def test_a_null_condition_is_no_condition() -> None:
    assert check(iam_policies(admin=[rule(*ADMIN_SETS, condition=None)])) == ()  # W-N3


@pytest.mark.parametrize(
    "changes",
    [
        {"all_users": ...},
        {"all_applications": ...},
        {"all_users": None},
        {"all_applications": "false"},
        {"user_ids": ...},
        {"application_ids": None},
        {"organization_id": OTHER_ORGANIZATION},
    ],
)
def test_a_group_outside_the_model_is_api_003(changes: dict[str, object]) -> None:
    (one,) = check(iam_policies(), [*GROUPS, group(4, **changes)])
    assert one.code == "GUARD-API-003"
    assert one.location is not None and one.location.field == "scaleway-api ListGroups"


# --- the order of the answers (W-N5) ------------------------------------------------------------


def test_the_result_does_not_depend_on_the_order_of_the_answers() -> None:
    policies = iam_policies(
        plan=[rule(*PLAN_READ_SETS[:2]), rule(*PLAN_READ_SETS[1:4], deny=True), rule(OTHER_SET)],
        operators=[*OPERATOR_RULES, rule(OTHER_SET, condition="request.ip")],
    )
    groups = [group(1, all_users=True), *GROUPS[1:]]
    turned = [{**each, "rules": each["rules"][::-1]} for each in reversed(policies)]
    found = check(policies, groups)
    assert len(found) == 8
    assert found == check(turned, groups[::-1])
