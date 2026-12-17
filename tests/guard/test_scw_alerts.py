"""The custom alert rules of Audit Trail (plan Z1.2.5q, D2-D6, D9; W-Q1-W-Q7, R1, R4; ADR-029
P11).

Both queries as literal texts, and every code with a hit and a miss for each of the two alerts,
on pages in the form of the SDK (FA3) and of the sandbox (FA1). Who sends the request is in
tests/app/test_scw_guard.py. Every value is synthetic.
"""

import json
from collections.abc import Sequence
from typing import Any

import pytest

from infra.domain.guard.scw_alerts import AlertRuleAnswer, alert_queries, alerts_query, check_alerts
from infra.domain.guard.scw_lists import CompleteList, PartialList, add_page
from infra.domain.results import Finding
from infra.domain.tenancy.models import ScalewayIdentities
from scw_guard_fixtures import (
    ADMIN,
    ALERT_MARK,
    ALERTS,
    KEY_QUERY,
    OPERATORS,
    ORGANIZATION,
    OTHER_APPLICATION,
    POLICY_QUERY,
    Json,
    alert,
    answer,
    list_body,
    scw_tenancy,
)

K, P = alert(1, KEY_QUERY), alert(2, POLICY_QUERY)
# Each alert: its query, the good rule of the other one, what its findings name.
BOTH = [
    pytest.param(KEY_QUERY, P, "on API keys issued by anyone outside", id="K"),
    pytest.param(POLICY_QUERY, K, "on changes of IAM policies and groups", id="P"),
]


def read(body: bytes) -> CompleteList[AlertRuleAnswer] | Finding:
    step = add_page(PartialList(), answer(body), alerts_query(ORGANIZATION))
    assert not isinstance(step, PartialList)
    return step


def check(rules: Sequence[Json]) -> tuple[Finding, ...]:
    """The rule on one page; the same for any order of the rules (W-Q6), and no text of an
    answer or ``user_id`` in a finding or in ``repr`` (W-Q7)."""
    results = []
    for each in (rules, rules[::-1]):
        listed = read(list_body("custom_alert_rules", each))
        assert isinstance(listed, CompleteList)
        results.append(check_alerts(scw_tenancy(), listed.objects))
        said = repr([listed, *listed.objects, results]) + "".join(
            one.model_dump_json() for one in results[-1]
        )
        hidden = [ALERT_MARK, "principalId", "methodName", *OPERATORS, ADMIN]
        hidden += [one["id"] for one in rules]
        assert not [text for text in hidden if text in said]
    assert results[0] == results[1]
    return results[0]


def codes(found: Sequence[Finding]) -> list[str]:
    for one in found:
        assert (one.severity, one.source) == ("blocked", "guard")
        assert one.location is not None
        assert one.location.field == "scaleway-api ListCustomAlertRules"
    return [one.code.removeprefix("GUARD-ALERT-") for one in found]


# --- the queries (D2; W-Q1, W-Q2) ----------------------------------------------------------------


def identities(operators: Sequence[Json], apply: Sequence[str], admins: Sequence[str]) -> Any:
    return ScalewayIdentities.model_validate(
        {
            "organization_id": ORGANIZATION,
            "operators": operators,
            "apply": [{"user_id": one} for one in apply],
            "bootstrap_admins": [{"user_id": one} for one in admins],
        }
    )


def test_both_queries_are_pinned_as_texts() -> None:
    queries = alert_queries(scw_tenancy().project.identities.scaleway)
    assert queries.keys == (
        'methodName == "CreateAPIKey" && status == 200'
        ' && principalId != "0c000000-0000-4000-8000-000000000001"'
        ' && principalId != "0c000000-0000-4000-8000-000000000002"'
        ' && principalId != "0c000000-0000-4000-8000-000000000003"'
    )
    assert "principalId" not in repr(queries)
    # The text of the measurement L6 (Z1.2.5l), in the order of ADR-029 P11.
    assert queries.policies == (
        'methodName.matches("^(CreatePolicy|UpdatePolicy|SetRules|ClonePolicy|DeletePolicy'
        '|AddGroupMember|AddGroupMembers|SetGroupMembers)$") && status == 200'
    )


def test_the_queries_depend_only_on_who_is_on_the_lists() -> None:
    first, second = ({"user_id": one} for one in OPERATORS)
    expected = alert_queries(identities([first, second], [], [ADMIN]))
    assert expected.keys == KEY_QUERY
    for operators, apply, admins in (
        ([second, first], [], [ADMIN]),
        ([first, second], OPERATORS, [ADMIN]),  # in two lists, once in the query
        ([first], [OPERATORS[1]], [ADMIN]),
        ([{**first, "application_id": OTHER_APPLICATION}, second], [], [ADMIN]),
    ):
        assert alert_queries(identities(operators, apply, admins)) == expected
    assert alert_queries(identities([first], [], [ADMIN])).keys != expected.keys


def test_without_people_the_query_has_no_exception() -> None:
    bare = 'methodName == "CreateAPIKey" && status == 200'
    for nobody in (None, identities([], [], [])):
        assert alert_queries(nobody).keys == bare
        assert alert_queries(nobody).policies == POLICY_QUERY


# --- the rule of P11 (D3, D4, D6; C33) -----------------------------------------------------------

OFF: Json = {"status": "disabled"}
TWICE: Json = {"occurrences": 2}
STATES: list[tuple[str, list[Json], list[str]]] = [
    ("good", [{}], []),
    ("good-and-a-bad-copy", [TWICE, {}, OFF], []),
    ("none", [], ["001"]),
    *((status, [{"status": status}], ["002"]) for status in ("disabled", "enabling")),
    *((status, [{"status": status}], ["002"]) for status in ("disabling", "Enabled", "")),
    ("off-good-and-off-bad", [OFF, {**OFF, **TWICE}], ["002"]),
    ("off-and-twice", [{**OFF, **TWICE}], ["002", "003"]),
    ("twice", [TWICE], ["003"]),
    ("zero", [{"occurrences": 0}], ["003"]),
    *((str(text), [{"evaluation_window": text}], ["003"]) for text in ("300s", "3600s", "600.0s")),
    ("null-window", [{"evaluation_window": None}], ["003"]),  # R1
    ("no-window", [{"evaluation_window": ...}], ["003"]),
    ("on-twice-and-off-good", [TWICE, OFF], ["003"]),
]


@pytest.mark.parametrize(("query", "other", "names"), BOTH)
@pytest.mark.parametrize(("changes", "expected"), [pytest.param(*s[1:], id=s[0]) for s in STATES])
def test_every_state_of_the_rules_has_its_code(
    query: str, other: Json, names: str, changes: list[Json], expected: list[str]
) -> None:
    rules = [alert(n, query, **change) for n, change in enumerate(changes, 10)]
    found = check([*rules, other])
    assert codes(found) == expected
    advice = {"001": "creates a new one", "002": "enables it", "003": "cannot be edited"}
    for one in found:
        assert names in one.message
        assert advice[one.code[-3:]] in one.message and "region fr-par" in one.message
        # The good alert that is only off is named, so nobody creates a third one.
        assert ("enabling it is enough" in one.message) == (changes == [TWICE, OFF])


@pytest.mark.parametrize("empty", [[], None], ids=["list", "null"])
def test_an_empty_list_blocks_twice(empty: object) -> None:
    # W-Q4: null is an empty list too.
    listed = read(json.dumps({"total_count": 0, "custom_alert_rules": empty}).encode())
    assert isinstance(listed, CompleteList)
    keys, policies = check_alerts(scw_tenancy(), listed.objects)
    assert codes([keys, policies]) == ["001", "001"]
    assert ("on API keys" in keys.message, "on changes of" in policies.message) == (True, True)
    assert "operators, apply or bootstrap_admins" in keys.message
    assert "bootstrap_admins" not in policies.message  # P does not depend on the people


def test_other_alerts_of_the_client_change_nothing() -> None:
    other = 'resourceType == "bucket"'
    extra = [alert(3, other, **OFF), alert(4, other, evaluation_window=None), alert(5, "")]
    extra.append(alert(6, other, evaluation_window=...))  # R1: no field at all
    assert check([*ALERTS, *extra]) == ()
    assert codes(check(extra)) == ["001", "001"]


def test_an_alert_with_the_old_people_is_no_alert() -> None:
    gone = KEY_QUERY.replace(f' && principalId != "{ADMIN}"', "")
    added = f'{KEY_QUERY} && principalId != "{OTHER_APPLICATION}"'
    head, *people = KEY_QUERY.split(" && principalId")
    backwards = " && principalId".join([head, *people[::-1]])
    for query in (gone, added, backwards):
        assert codes(check([alert(1, query), P])) == ["001"]


# --- the comparison of the query (D5; W-Q3, R4) --------------------------------------------------


@pytest.mark.parametrize(("query", "other", "names"), BOTH)
def test_blanks_between_the_words_do_not_matter(query: str, other: Json, names: str) -> None:
    lines, tabs = query.replace(" && ", "\n  && "), query.replace(" ", " \t")
    for same in (lines, tabs, f"\r\n {query}\r\n"):
        assert same != query
        assert check([alert(3, same), other]) == ()


KEY_CHANGES = [
    ('"CreateAPIKey"', '"createapikey"'),
    ('"CreateAPIKey"', '"Create APIKey"'),
    ('"CreateAPIKey"', '"CreateAPIKey "'),
]
POLICY_CHANGES = [
    ("CreatePolicy", "createpolicy"),
    ("|SetRules", ""),
    ("|SetRules", "| SetRules"),
    ("DeletePolicy|AddGroupMember|", "AddGroupMember|DeletePolicy|"),
    ("^(", "("),
    (")$", ")"),
]


@pytest.mark.parametrize(("query", "other", "names"), BOTH)
@pytest.mark.parametrize(
    ("old", "new"),
    [
        (" && status == 200", ""),
        ("status == 200", "status==200"),
        ("status == 200", 'status == 200 && sourceIp != "192.0.2.1"'),
        ("status == 200", "status\N{NO-BREAK SPACE}== 200"),
        ("status == 200", "status\x0b== 200"),
        ("&&", "||"),
    ],
)
def test_any_other_difference_is_another_query(
    query: str, other: Json, names: str, old: str, new: str
) -> None:
    assert_another_query(query, other, names, query.replace(old, new))


@pytest.mark.parametrize(("query", "other", "names"), BOTH)
def test_a_query_inside_a_longer_one_is_another_query(query: str, other: Json, names: str) -> None:
    for longer in (f"!({query})", f"{query} && false", f"false && {query}", f"{query} // x"):
        assert_another_query(query, other, names, longer)


@pytest.mark.parametrize(("old", "new"), KEY_CHANGES)
def test_another_method_of_the_key_query_is_another_query(old: str, new: str) -> None:
    assert_another_query(KEY_QUERY, P, "on API keys", KEY_QUERY.replace(old, new))


@pytest.mark.parametrize(("old", "new"), POLICY_CHANGES)
def test_another_list_of_the_policy_query_is_another_query(old: str, new: str) -> None:
    assert_another_query(POLICY_QUERY, K, "on changes of", POLICY_QUERY.replace(old, new))


def assert_another_query(query: str, other: Json, names: str, changed: str) -> None:
    assert changed != query
    (found,) = check([alert(3, changed), other])
    assert codes([found]) == ["001"] and names in found.message


# --- answers outside the model (W-Q4, W-Q5) ------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        *({name: ...} for name in ("id", "region", "status", "query", "occurrences")),
        *({name: None} for name in ("region", "status", "query", "occurrences")),
        *({"occurrences": value} for value in (True, "1", 1.0)),
        {"evaluation_window": 600},
        {"region": "nl-ams"},
    ],
    ids=str,
)
def test_a_rule_outside_the_model_or_the_region_is_api_003(change: Json) -> None:
    rule = {k: v for k, v in {**K, **change}.items() if v is not ...}
    result = read(list_body("custom_alert_rules", [rule, P]))
    assert isinstance(result, Finding)
    assert (result.code, result.severity) == ("GUARD-API-003", "error")
    assert ALERT_MARK not in result.model_dump_json()


def test_a_page_without_the_list_is_api_003() -> None:
    result = read(b'{"total_count": 0}')
    assert isinstance(result, Finding) and result.code == "GUARD-API-003"
