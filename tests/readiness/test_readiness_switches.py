"""The settings and the conditions of an option: their rows, gaps, weights and the verdict.

Every rule is read here through ``check_readiness`` and ``summarize``, and every fixed
sentence through ``render_report``, so this file fails also when a rule is not called.
"""

import ast
import copy
import re
from collections.abc import Iterator, Mapping
from itertools import product
from pathlib import Path
from typing import Any, get_args

import pytest
from test_readiness_check import data, fields, findings, unused, written
from test_readiness_rules import EQUIVALENT, NOT_ASSESSED, RATED, SAME, Change, changed

from infra.adapters.catalog import load_catalogs
from infra.adapters.report import load_report
from infra.app.readiness_render import render_report
from infra.domain.readiness import models as m
from infra.domain.readiness import switches
from infra.domain.readiness import values as v
from infra.domain.readiness.check import check_readiness
from infra.domain.readiness.summary import summarize

REF, SOURCE, OPTION = "READINESS-REF-001", "READINESS-SOURCE-001", "READINESS-OPTION-001"
SCHEMA = "INPUT-SCHEMA-001"
SWITCH, GAP, WEIGHT = "READINESS-SWITCH-001", "READINESS-GAP-001", "READINESS-WEIGHT-001"
NOT_COMPARED = {"status": "not_compared"}
ROWS = "mapping[0].switches.rows"
USED = data()["mapping"][0]["switches"]["rows"]
EFFECT = data()["switchAssessments"][0]["options"][0]
CONSENT = {"date": "2026-11-02", "sources": ["made-up-interview"]}


def effect(switch: str, impact: str, blocks_when: str | None = None) -> dict[str, object]:
    options = [{**EFFECT, "impact": impact, "blocksWhen": blocks_when}]
    return {**data()["switchAssessments"][0], "switch": switch, "options": options}


def at(field: str, value: object) -> Change:
    return {field: value}


def option(switch: str) -> str:
    return f"switches.{switch}.options.object-storage"


REFUSED: list[tuple[str, Change, list[str]]] = [
    # each setting of the service has one row
    (SWITCH, {ROWS: USED[1:]}, [ROWS]),
    (SWITCH, {f"{ROWS}[+]": USED[2]}, [f"{ROWS}[5].switch"]),
    (SWITCH, {"switches.made-up-names.appliesTo": ["lambda"]}, [f"{ROWS}[3].switch"]),
    (SWITCH, {"mapping[0].option": None}, ["mapping[0].option"]),
    (SWITCH, {"mapping[0].option": "x"}, ["mapping[0].option"]),
    (SWITCH, {"switches.made-up-names.options": {}}, ["mapping[0].option"]),
    (
        SWITCH,
        {"mapping[0].switches": NOT_COMPARED, "gaps[4].items[+]": "inv-001"},
        ["mapping[0].switches.status"],
    ),
    (
        SWITCH,
        {"mapping[4].switches": {"status": "assessed", "rows": []}},
        ["mapping[4].switches.status"],
    ),
    # what was read has a source, and an effect fits the state
    (SWITCH, {f"{ROWS}[0].sources": ["made-up-export"]}, [f"{ROWS}[0].sources"]),
    (SWITCH, {f"{ROWS}[2].sources": []}, [f"{ROWS}[2].sources"]),
    (SWITCH, {f"{ROWS}[3].sources": []}, [f"{ROWS}[3].sources"]),
    *(
        (
            SWITCH,
            at("switchAssessments[0].options[0].impact", impact),
            ["switchAssessments[0].options[0].impact"],
        )
        for impact in ("none", "unknown")
    ),
    # a gap for the same resource and the same setting
    (GAP, {"gaps[3].switches": ["made-up-limits"]}, [f"{ROWS}[0].switch"]),
    (GAP, {"gaps[3].items": ["inv-002"]}, [f"{ROWS}[0].switch", f"{ROWS}[1].switch"]),
    *(  # the state same, and an assessment that says otherwise
        (GAP, at("switchAssessments[+]", effect("made-up-names", *said)), [f"{ROWS}[3].switch"])
        for said in (("blocks",), ("work",), ("changes",), ("none", "Made-up: a condition"))
    ),
    (GAP, {"gaps[4].items[1]": "inv-006"}, ["mapping[2].switches.status"]),
    (
        GAP,
        {"gaps[4].kind": "operational"},
        [f"mapping[{n}].switches.status" for n in (1, 2, 3, 4)],
    ),
    # the weight of a gap, and who may declare what
    (WEIGHT, {"gaps[4].severity": "accept"}, ["gaps[4].severity"]),
    (WEIGHT, {"gaps[3].origin": "catalog"}, ["gaps[3].restores"]),
    (WEIGHT, {"gaps[3].origin": "catalog", "gaps[3].restores": True}, ["gaps[3].restores"]),
    (WEIGHT, {"gaps[5].origin": "catalog"}, ["gaps[5].consent"]),
    (
        WEIGHT,
        {"meta.mode": "mixed", "meta.toolVersion": "0.1.0", "gaps[5].origin": "tool"},
        ["gaps[5].consent"],
    ),
    # every new field with an identifier
    (REF, {f"{ROWS}[+]": {**USED[2], "switch": "x"}}, [f"{ROWS}[5].switch"]),
    (REF, {f"{ROWS}[2].sources": ["x"]}, [f"{ROWS}[2].sources[0]"]),
    (REF, {"switches.made-up-names.awsSources": ["x"]}, ["switches.<key>.awsSources[0]"]),
    (
        REF,
        {f"{option('made-up-names')}.sources": ["x"]},
        ["switches.<key>.options.<key>.sources[0]"],
    ),
    (REF, {"gaps[0].switches": ["x"]}, ["gaps[0].switches[0]"]),
    (REF, {"gaps[5].consent.sources": ["x"]}, ["gaps[5].consent.sources[0]"]),
    (REF, {"switchAssessments[+]": effect("x", "work")}, ["switchAssessments[2].switch"]),
    (
        REF,
        {"switchAssessments[0].options[0].option": "x"},
        ["switchAssessments[0].options[0].option"],
    ),
    (REF, {"switchAssessments[+]": data()["switchAssessments"][0]},
        ["switchAssessments[2].switch"]),
    (REF, {"switchAssessments[0].options[+]": EFFECT}, ["switchAssessments[0].options[1].option"]),
    *(
        (SOURCE, at(f"{option(name)}.sources", []), ["switches.<key>.options.<key>.sources"])
        for name in ("made-up-names", "made-up-notices", "made-up-locks")  # same, differs, absent
    ),
]  # fmt: skip


@pytest.mark.parametrize(("code", "change", "expected"), REFUSED)
def test_a_rule_refuses(code: str, change: Change, expected: list[str]) -> None:
    found = findings(written(changed(change)))
    assert {f.code for f in found} == {code}, found
    assert sorted(map(str, fields(found))) == sorted(expected)


NO_SERVICE: Change = {  # one gap more, so that the rating is none
    "mapping[0].equivalent.value": "none",
    "gaps[2].items": ["inv-001", "inv-006"],
}
ACCEPTED: list[Change] = [
    {},
    {"mapping[4].option": None, "mapping[4].conditions": []},
    {"mapping[0].option": None, "mapping[0].switches": NOT_COMPARED,
     "gaps[4].items[+]": "inv-001"},
    NO_SERVICE,
    NO_SERVICE | {"mapping[0].switches": NOT_COMPARED},
    {"switches.made-up-names.appliesTo": ["s3", "lambda"]},
    {"switchAssessments[+]": effect("made-up-names", "none")},
    {"switchAssessments[+]": effect("made-up-names", "changes"),
     "gaps[3].switches[+]": "made-up-names"},
    {"switchAssessments[+]": effect("made-up-names", "blocks"), f"{ROWS}[3]": USED[3] | {
        "used": "no"}},
    {"switchAssessments[+]": effect("made-up-limits", "unknown")},
    {"switches.made-up-limits.options.object-storage.sources": ["made-up-page"]},
    {"gaps[3].origin": "catalog", "gaps[3].restores": None},
    {"switchAssessments": [], "gaps[5].severity": "redesign"},
]  # fmt: skip


@pytest.mark.parametrize("change", ACCEPTED)
def test_a_rule_accepts(change: Change) -> None:
    assert findings(written(changed(change))) == []


# --- the conditions of an option and the protections that nobody assessed ---------------------

MET, UNMET, UNKNOWN = (f"mapping[{n}].conditions" for n in (2, 3, 4))
ZONE = data()["mapping"][2]["conditions"][0]
PAGE = ["made-up-page"]
PROFILE = data()["mapping"][2]["profile"]
ASPECTS = ("security", "durability", "availability")
SAME_SERVICE: Change = {"inventory.items[3].awsService": "rds-postgresql"}
NO_OPTION: Change = {  # what the gaps of the resource no longer have to cover
    **{"mapping[2].option": None, "mapping[2].alternatives": [], MET: []},
    "mapping[2].profile": None,
    "gaps[7].items": ["inv-001"],
}
UNSURE: list[tuple[str, Change, list[str]]] = [
    # the reason of the choice, and what the list may hold
    (OPTION, {f"{UNKNOWN}[0].met": "no", f"{UNKNOWN}[0].sources": PAGE},
        ["mapping[4].optionReason.value"]),
    (OPTION, {"mapping[4].option": None}, [UNKNOWN]),
    (OPTION, {f"{UNKNOWN}[0].condition": "made-up-fixed-size"}, [f"{UNKNOWN}[0].condition"]),
    (OPTION, {f"{UNKNOWN}[0].condition": "made-up-tool-limit",
        "mapping[4].differences[+]": "made-up-tool-limit", "gaps[8].conditions[+]":
        "made-up-tool-limit"}, [f"{UNKNOWN}[0].condition"]),
    (OPTION, SAME_SERVICE, [UNMET]),
    (OPTION, SAME_SERVICE | {UNMET: []}, [UNMET]),
    # the profile belongs to an option, and its differences are those of the row
    (OPTION, NO_OPTION | {"mapping[2].profile": PROFILE}, ["mapping[2].profile"]),
    (OPTION, {"mapping[2].profile.security.differences": ["made-up-fixed-size"]},
        ["mapping[2].profile.security.differences[0]"]),
    (REF, {"mapping[2].profile.security.differences": ["x"]},
        ["mapping[2].profile.security.differences[0]"]),
    (REF, {"mapping[2].profile.scaling.sources": ["x"]},
        ["mapping[2].profile.scaling.sources[0]"]),
    # an effect and what carries it
    (SOURCE, {"mapping[2].profile.migration.sources": []},
        ["mapping[2].profile.migration.sources"]),
    *(
        (SOURCE, at(place, carried), [f"{place}.effect"])
        for place in (f"mapping[2].profile.{aspect}" for aspect in ASPECTS)
        for carried in (
            {"effect": "loss", "differences": [], "sources": []},
            {"effect": "loss", "differences": ["made-up-one-zone"], "sources": PAGE},
            {"effect": "neutral", "differences": [], "sources": []},
            {"effect": "neutral", "differences": ["made-up-one-zone"], "sources": PAGE},
            {"effect": "unknown", "differences": [], "sources": PAGE},
            {"effect": "unknown", "differences": ["made-up-one-zone"], "sources": []},
        )
    ),
    # what was read has a source
    (SOURCE, {f"{MET}[0].sources": []}, [f"{MET}[0].sources"]),
    (SOURCE, {f"{UNMET}[0].sources": []}, [f"{UNMET}[0].sources"]),
    (SOURCE, {f"{UNKNOWN}[0].sources": PAGE}, [f"{UNKNOWN}[0].sources"]),
    # each condition once, and every identifier exists
    (REF, {f"{MET}[+]": ZONE}, [f"{MET}[1].condition"]),
    (REF, {f"{UNKNOWN}[0].condition": "x"}, [f"{UNKNOWN}[0].condition"]),
    (REF, {f"{MET}[0].sources": ["x"]}, [f"{MET}[0].sources[0]"]),
    (REF, {"gaps[8].conditions[+]": "x"}, ["gaps[8].conditions[2]"]),
    # a gap with the resource and the condition at once
    (GAP, {"gaps[8].conditions": []}, [f"{UNMET}[0].condition", f"{UNKNOWN}[0].condition"]),
    (GAP, {"gaps[8].conditions": ["made-up-one-zone"]}, [f"{UNMET}[0].condition"]),
    (GAP, {"gaps[8].items": ["inv-004"], "gaps[0].conditions": ["made-up-one-zone"]},
        [f"{UNKNOWN}[0].condition"]),
    # a gap with the resource and the protection at once
    (GAP, {"gaps[7].covers": []}, ["mapping[2].parameters.rows[0].state"]),
    (GAP, {"gaps[7].items": ["inv-004"]}, ["mapping[2].parameters.rows[0].state"]),
    (GAP, {"gaps[6].items": ["inv-005"]}, ["mapping[3].parameters.status"]),
    *(
        (GAP, at("gaps[6].covers", [one for one in v.PROTECTIVE if one != left_out]),
            [f"mapping[{n}].parameters.status" for n in (3, 4)])
        for left_out in v.PROTECTIVE
    ),
    # one heavy gap does not carry a protection that has only one to be accepted
    (WEIGHT, {"gaps[6].covers": ["backups"], "gaps[+]": {**data()["gaps"][6], "id": "light",
        "covers": [*{*v.PROTECTIVE} - {"backups"}], "severity": "accept", "consent": CONSENT}},
        ["mapping[3].parameters.status", "mapping[4].parameters.status"]),
    *(  # full needs each protection in the state same
        (EQUIVALENT, at(f"mapping[0].parameters.rows[{n}]", {**SAME["rows"][n], "reason": "x",
            "state": "not-applicable"}), [f"mapping[0].parameters.rows[{n}].state"])
        for n in (0, 1, 2, 4)
    ),
    # without an option the gap is that of the kind not_compared, and it stays heavy
    (GAP, NO_OPTION | {"gaps[4].items": ["inv-002", "inv-004", "inv-005"]},
        ["mapping[2].switches.status"]),
    (WEIGHT, NO_OPTION | {"gaps[4].severity": "accept"}, ["gaps[4].severity"]),
]  # fmt: skip


@pytest.mark.parametrize(("code", "change", "expected"), UNSURE)
def test_a_rule_of_the_option_refuses(code: str, change: Change, expected: list[str]) -> None:
    test_a_rule_refuses(code, change, expected)


SURE: list[Change] = [
    {f"{UNKNOWN}[0].met": "yes", f"{UNKNOWN}[0].sources": PAGE, "gaps[8].items": ["inv-004"]},
    SAME_SERVICE | {UNMET: [ZONE], "mapping[3].differences[+]": "made-up-one-zone"},
    {f"{UNMET}[0].origin": "manual"},
    {"mapping[2].profile.origin": "manual"},
    {"mapping[5].option": "x"},  # the rating none has a gap of its own
    # an alternative needs no gap for what nobody assessed about it
    {"mapping[2].alternatives[0].parameters": NOT_ASSESSED},
    # a protection that is absent may be accepted, one that nobody assessed may not
    {"gaps[0].severity": "accept"},
    {"gaps[8].severity": "blocker", "gaps[7].severity": "blocker"},
]


@pytest.mark.parametrize("change", SURE)
def test_a_rule_of_the_option_accepts(change: Change) -> None:
    test_a_rule_accepts(change)


def test_a_resource_without_an_option_keeps_its_open_protection_on_the_first_page() -> None:
    report, found, _ = check_readiness(written(changed(NO_OPTION)), "r.yaml")
    assert report is not None, found
    assert summarize(report).to_confirm == (("inv-003", "backups"),)


HEAVY = {  # the gap of the fixture, and the places it holds
    6: ["mapping[3].parameters.status", "mapping[4].parameters.status"],
    7: ["mapping[2].parameters.rows[0].state"],
    8: [f"{UNMET}[0].condition", f"{UNKNOWN}[0].condition"],
}


@pytest.mark.parametrize("index", HEAVY)
def test_what_nobody_knows_is_never_accepted(index: int) -> None:
    gap = {**data()["gaps"][index], "treatment": "x"}
    for severity, consent, restores in product((A, R, B), (None, CONSENT), (None, True)):
        said = {"severity": severity, "consent": consent, "restores": restores}
        found = findings(written(changed({f"gaps[{index}]": {**gap, **said}})))
        assert fields(found) == (HEAVY[index] if severity == A else []), said
        assert {f.code for f in found} <= {WEIGHT}
    # The heaviest gap counts, in any order.
    light, heavy = ({**gap, "severity": one, "consent": CONSENT} for one in (A, R))
    for first, second in ((light, heavy), (heavy, light)):
        both: Change = {f"gaps[{index}]": first, "gaps[+]": {**second, "id": "second"}}
        assert findings(written(changed(both))) == []


@pytest.mark.parametrize(
    "field", ["mapping[0].conditions", "mapping[0].profile", "gaps[0].conditions"]
)
def test_a_file_without_a_new_field_is_refused(field: str) -> None:
    made, (section, name) = data(), field.split("[0].")
    del made[section][0][name]
    [found] = findings(written(made))
    assert (found.code, fields([found])) == (SCHEMA, [field])


@pytest.mark.parametrize(
    ("field", "value"),
    [
        (f"{MET}[0].origin", "catalog"),  # a statement about the resource, never of the catalogue
        ("mapping[2].profile.origin", "tool"),
        ("mapping[2].profile.origin", "customer"),
        ("mapping[2].profile.claim", "fact"),
        *((f"mapping[2].profile.{aspect}.effect", "gain") for aspect in ASPECTS),
    ],
)
def test_a_word_that_the_field_does_not_have(field: str, value: str) -> None:
    [found] = findings(written(changed({field: value})))
    assert (found.code, fields([found])) == (SCHEMA, [field])


# --- the lowest weight -----------------------------------------------------------------------

A, R, B = "accept", "redesign", "blocker"
CRITICAL = {
    "yes": {"value": "yes", "origin": "customer", "claim": "assumption", "sources": []},
    "no": {"value": "no", "origin": "customer", "claim": "assumption", "sources": []},
    "no of the author": {"value": "no", "origin": "manual", "claim": "assumption", "sources": []},
    "undeclared": {"value": "undeclared", "origin": "customer"},
}
AGREED: Change = {"consent": CONSENT}
YES, UNREAD, WHEN = "yes", "unknown", "Made-up: a condition"
# used, state, impact (None: no assessment), blocksWhen, critical, what the gap has, lowest
WEIGHTS: list[tuple[str, str, str | None, str | None, str, Change, str]] = [
    (YES, "differs", "changes", None, "yes", AGREED, A),
    (YES, "absent", "work", None, "yes", AGREED, A),
    # each condition of accept that is missing
    (YES, "differs", "changes", None, "no", {}, R),
    (YES, "absent", "work", None, "no", {}, R),
    (UNREAD, "differs", "changes", None, "no", AGREED, R),
    (YES, "not-assessed", "changes", None, "no", AGREED, R),
    (YES, "not-assessed", "unknown", None, "no", AGREED, R),
    (YES, "differs", "work", WHEN, "no", AGREED, R),
    (YES, "absent", None, None, "no", AGREED, R),
    (UNREAD, "absent", None, None, "no", AGREED, R),
    # the state same with an effect
    (YES, "same", "changes", None, "no", AGREED, R),
    (YES, "same", "none", WHEN, "no", AGREED, R),
    (YES, "same", "blocks", None, "no", AGREED, B),
    (UNREAD, "same", "none", WHEN, "yes", AGREED, B),
    # blocks, used: whoever declared what
    *((YES, "absent", "blocks", None, one, AGREED, B) for one in CRITICAL),
    (YES, "not-assessed", "blocks", None, "no", {}, B),
    (YES, "absent", "blocks", None, "yes", {"restores": True, "treatment": "x"}, R),
    (YES, "absent", "blocks", None, "yes", {"restores": True, "treatment": None}, B),
    (YES, "absent", "blocks", None, "yes", {"restores": False, "treatment": "x"}, B),
    # blocks or a condition that blocks, not read
    *(
        (UNREAD, "differs", impact, when, one, AGREED, R if one == "no" else B)
        for impact, when in (("blocks", None), ("changes", WHEN), ("work", WHEN))
        for one in CRITICAL
    ),
    (UNREAD, "absent", "blocks", None, "yes", {"restores": True, "treatment": "x"}, R),
    (UNREAD, "not-assessed", "unknown", WHEN, "undeclared", {}, B),
]


def weighed(used: str, state: str, impact: str | None, when: str | None, critical: str,
            *gaps: Mapping[str, object]) -> list[tuple[str, str | None]]:  # fmt: skip
    """The findings of a report whose first row has these values and these gaps."""
    made = changed({"inventory.items[0].criticalFunction": CRITICAL[critical]})
    use = {**USED[0], "used": used, "sources": [] if used == UNREAD else ["made-up-export"]}
    made["mapping"][0]["switches"]["rows"][0] = use
    made["switches"]["made-up-copies"]["options"]["object-storage"]["state"] = state
    if impact is not None:
        made["switchAssessments"].append(effect("made-up-copies", impact, when))
    base = made["gaps"][3]
    base["switches"] = ["made-up-limits"]
    for number, gap in enumerate(gaps):
        own = {"id": f"own-{number}", "switches": ["made-up-copies"], "restores": None}
        made["gaps"].append(copy.deepcopy({**base, **own, **gap}))
    found = findings(written(made))
    return [(f.code, f.location.field if f.location else None) for f in found]


HERE = [(WEIGHT, f"{ROWS}[0].switch")]


@pytest.mark.parametrize("case", WEIGHTS)
def test_the_lowest_weight(case: tuple[Any, ...]) -> None:
    *row, gap, lowest = case
    order = [A, R, B]
    for severity in order:
        expected = [] if order.index(severity) >= order.index(lowest) else HERE
        assert weighed(*row, {**gap, "severity": severity}) == expected, severity


def test_the_heaviest_gap_of_a_row_counts() -> None:
    row = (YES, "absent", "blocks", None, "yes")
    light, restored = {"severity": R}, {"severity": R, "restores": True, "treatment": "x"}
    assert weighed(*row, light, light, {"severity": A, "consent": CONSENT}) == HERE  # no sum
    assert weighed(*row, light, {"severity": B}) == weighed(*row, {"severity": B}, light) == []
    assert weighed(*row, light, restored) == weighed(*row, restored, light) == []
    # Each gap to be accepted has its own consent.
    row = (YES, "differs", "work", None, "yes")
    agreed = {"severity": A, "consent": CONSENT}
    assert weighed(*row, agreed, agreed) == [] and weighed(*row, agreed, {"severity": A}) == HERE
    assert weighed(*row, agreed, light) == []


# --- the verdict -----------------------------------------------------------------------------


def verdict_of(change: Change) -> str:
    report, found, _ = check_readiness(written(changed(change)), "r.yaml")
    assert report is not None, found
    return summarize(report).verdict


def test_the_verdict_of_every_combination() -> None:
    """Past the reader, so also for combinations that a rule refuses."""
    report, _, _ = check_readiness(written(data()), "r.yaml")
    assert report is not None
    row, item, gap = report.mapping[0], report.inventory.items[0], report.gaps[5]
    assert isinstance(row.switches, m.Rows) and isinstance(row.equivalent, m.Equivalent)
    use, switch = row.switches.rows[0], report.switches["made-up-copies"]
    assessed = report.switch_assessments[0]
    ratings = [m.NotAssessed.model_validate(NOT_ASSESSED)] + [
        row.equivalent.model_copy(update={"value": value}) for value in get_args(v.Rating)
    ]
    count = 0
    for used, state, impact, when, consent, severity, rating in product(
        *(get_args(v.Used), get_args(v.SwitchState), (None, *get_args(v.Impact)), (None, "x")),
        *((None, gap.consent), get_args(v.Severity), ratings),
    ):
        fact = switch.options["object-storage"].model_copy(update={"state": state})
        effects = [
            one.model_copy(update={"impact": impact, "blocks_when": when})
            for one in assessed.options
        ]
        change = {"switch": use.switch, "options": tuple(effects)}
        rows = (use.model_copy(update={"used": used}),)
        table = row.switches.model_copy(update={"rows": rows})
        made = report.model_copy(
            update={
                "inventory": report.inventory.model_copy(update={"items": (item,)}),
                "switches": {
                    use.switch: switch.model_copy(update={"options": {"object-storage": fact}})
                },
                "mapping": (row.model_copy(update={"equivalent": rating, "switches": table}),),
                "gaps": (gap.model_copy(update={"severity": severity, "consent": consent}),),
                "switch_assessments": (assessed.model_copy(update=change),) if impact else (),
            }
        )
        value = rating.value if isinstance(rating, m.Equivalent) else None
        expected = "feasible_with_changes"
        if value is None:
            expected = "not_assessed"
        elif severity == "blocker":
            expected = "blocked"
        elif (
            value == "full"
            and severity == "accept"
            and (
                used == "no"
                or (state == "same" and (impact is None or (impact == "none" and when is None)))
            )
        ):
            expected = "feasible"
        assert summarize(made).verdict == expected, (used, state, value, severity)
        left_out = made.mapping[0].model_copy(
            update={"switches": m.NotCompared(status="not_compared")}
        )
        found = summarize(made.model_copy(update={"mapping": (left_out,)})).verdict
        assert found == ("feasible_with_changes" if expected == "feasible" else expected)
        count += 1
    assert count == 3 * 4 * 6 * 2 * 2 * 3 * 4


def test_from_a_file_with_an_accepted_gap_to_the_verdict() -> None:
    """Every service is compared and rated full; only the row of the notices is open."""
    rated = {"equivalent": {**RATED, "value": "full"}, "parameters": SAME, "differences": []}
    first = {**data()["mapping"][0], **rated}
    one: Change = {
        **{"mapping": [first], "inventory.items": data()["inventory"]["items"][:1]},
        **{"mapping[0].switches.rows": unused(), "gaps": [data()["gaps"][5]]},
        **{"inventory.dependencies": NOT_ASSESSED, "exitPlan": NOT_ASSESSED},
        **{"dataAndState.stores": NOT_ASSESSED, "testPlan": NOT_ASSESSED},
        **{"cost.source": NOT_ASSESSED, "cost.target": NOT_ASSESSED},
        "evidence": {"tested": False, "tests": [], "requirements": []},
    }
    assert verdict_of(one) == "feasible"
    # The consent of the customer allows the weight, not the verdict.
    assert verdict_of(one | {"mapping[0].switches.rows[4]": USED[4]}) == "feasible_with_changes"


ALONE: Change = {  # the first two resources, compared and rated full, and one gap
    **{"inventory.items": data()["inventory"]["items"][:2], "inventory.dependencies": NOT_ASSESSED},
    **{"inventory.items[1].awsService": "made-up-service", "exitPlan": NOT_ASSESSED},
    **{f"switches.{key}.appliesTo": ["s3", "made-up-service"] for key in data()["switches"]},
    "mapping": [
        {**data()["mapping"][0], "item": item, "equivalent": {**RATED, "value": "full"},
         "parameters": SAME, "switches": {"status": "assessed", "rows": unused()}}
        for item in ("inv-001", "inv-002")
    ],
    "gaps": [{**data()["gaps"][8], "items": ["inv-002"], "kind": "no_equivalent",
              "conditions": ["made-up-one-zone"], "consent": CONSENT}],
    **{"dataAndState.stores": NOT_ASSESSED, "testPlan": NOT_ASSESSED},
    **{"cost.source": NOT_ASSESSED, "cost.target": NOT_ASSESSED},
    "evidence": {"tested": False, "tests": [], "requirements": []},
}  # fmt: skip


def test_a_condition_excludes_feasible_in_every_combination() -> None:
    """Through the reader: a finding, or the verdict of the report, for each combination."""
    assert verdict_of(ALONE | {"gaps": []}) == "feasible"
    count = 0
    for met, reason, severity, rating in product(
        *(get_args(v.Met), get_args(v.OptionReason), (A, R, B), (None, *get_args(v.Rating)))
    ):
        sources = [] if met == "unknown" else PAGE
        change: Change = {
            "mapping[1].conditions": [{**ZONE, "met": met, "sources": sources}],
            "mapping[1].differences": ["made-up-one-zone"],
            "mapping[1].optionReason": {"value": reason, "text": "x"},
            "mapping[1].equivalent": NOT_ASSESSED if rating is None else {**RATED, "value": rating},
        }
        made = changed(ALONE)
        made["gaps"][0]["severity"] = severity
        for field, value in change.items():
            made["mapping"][1][field.rpartition(".")[2]] = value
        report, found, _ = check_readiness(written(made), "r.yaml")
        expected = {"READINESS-EQUIVALENT-001"} if rating == "full" else set()
        expected |= {OPTION} if met == "no" and reason == "priority" else set()
        expected |= {WEIGHT} if met != "yes" and severity == A else set()
        assert {f.code for f in found} == expected, (met, reason, severity, rating)
        if report is not None:
            verdict = "blocked" if severity == B else "feasible_with_changes"
            if rating is None and severity == A:
                verdict = "not_assessed"  # the condition is met, and nobody gave a rating
            assert summarize(report).verdict == verdict, (met, reason, severity, rating)
        count += 1
    assert count == 3 * 3 * 3 * 4


def test_full_excludes_a_loss_and_an_unknown_effect_of_a_protection() -> None:
    kept = {"effect": "neutral", "differences": [], "sources": PAGE}
    base = ALONE | {
        "gaps": [],
        "mapping[1].profile": {**PROFILE, **dict.fromkeys(ASPECTS, kept)},
        "mapping[1].differences": ["made-up-tool-limit"],  # a boundary, which full allows
    }
    assert verdict_of(base) == "feasible"
    lost = {"effect": "loss", "differences": ["made-up-tool-limit"], "sources": []}
    unknown = {"effect": "unknown", "differences": [], "sources": []}
    for aspect, effect_ in product(ASPECTS, (lost, unknown)):
        [found] = findings(written(changed(base | {f"mapping[1].profile.{aspect}": effect_})))
        place = f"mapping[1].profile.{aspect}.effect"
        assert (found.code, fields([found])) == (EQUIVALENT, [place])
        partial = {
            f"mapping[1].profile.{aspect}": effect_,
            "mapping[1].equivalent": {**RATED, "value": "partial"},
            "mapping[1].differences[+]": "made-up-one-zone",
        }
        assert verdict_of(base | partial) == "feasible_with_changes"


def test_a_protection_called_not_applicable_is_counted_and_shown() -> None:
    row = {"parameter": "backups", "state": "not-applicable", "reason": "Made-up", "sources": []}
    before = render_report(written(data()), "r.yaml", load_report()).data("x")
    made = render_report(
        written(changed({"mapping[2].parameters.rows[0]": row, "gaps[7].covers": []})),
        *("r.yaml", load_report()),
    )
    assert before["protection_not_applicable"] == 0
    assert made.data("x")["protection_not_applicable"] == 1
    table = made.html.decode().split('id="map-inv-003"')[1].split('id="map-inv-004"')[0]
    assert "backups: not applicable" in table


# --- the fixed sentences and the module ------------------------------------------------------

SENTENCES = {
    "en": (
        "The effect on the customer was not assessed in this report.",
        "Not compared setting by setting.",
        "The states, facts and list of settings come from this file. They were not compared with "
        "the catalogue of infra.",
    ),
    "pl": tuple(
        load_report().texts["pl"].text[key]
        for key in ("effect_not_assessed", "switches_not_compared", "own_facts")
    ),
}


@pytest.mark.parametrize("language", ["en", "pl"])
def test_the_report_says_what_was_not_assessed_and_not_compared(language: str) -> None:
    made = render_report(written(changed({"meta.language": language})), "r.yaml", load_report())
    html = made.html.decode()
    effect_, compared, facts = SENTENCES[language]
    first = html[: html.index('<section id="sec-scope">')]
    table = html[html.index('id="map-inv-001"') : html.index('id="map-inv-002"')]
    assert first.count(facts) == table.count(facts) == 1
    assert html.count(compared) == 5
    # Each row has what the customer loses, also one that is not used, or the sentence.
    rows = [part for part in table.split("<tr>") if "<strong>made-up-" in part]
    losses = [one["options"][0]["loses"] for one in data()["switchAssessments"]]
    assert len(rows) == 5 and sum(effect_ in row for row in rows) == 3
    for row in rows:
        assert (effect_ in row) != any(loss in row for loss in losses)
    used = load_report().texts[language].words["Used"]  # an open row stands out
    assert [table.count(f"<strong>{used[one]}</strong>") for one in get_args(v.Used)] == [1, 0, 2]
    counted = made.summary
    assert (counted.switches_unread, counted.switches_without_effect) == (2, 2)
    assert (counted.switches_not_assessed, counted.not_compared) == (1, 5)
    # The consent stands beside its gap with the date, the origin and the source.
    gap = html[html.index('id="gap-gap-006"') :].split("</tr>")[0]
    assert "2026-11-02" in gap and "made-up-interview" in gap and "made-up-notices" in gap


OF_CONDITIONS = {
    "en": (
        "The file names no condition for this option. That does not show that the option fits.",
        "The conditions and the profile come from this file too. They were not compared with the "
        "catalogue of infra.",
        "This compares with the first option only, not with AWS.",
        "The file has no profile of this option against AWS. Its differences show what is lost.",
    ),
    "pl": tuple(
        load_report().texts["pl"].text[key]
        for key in ("no_conditions", "own_conditions", "weaker_first", "no_profile")
    ),
}


@pytest.mark.parametrize("language", ["en", "pl"])
def test_the_report_shows_each_condition_and_what_the_lists_do_not_prove(language: str) -> None:
    made = render_report(written(changed({"meta.language": language})), "r.yaml", load_report())
    html, words = made.html.decode(), load_report().texts[language].words
    empty, own, first_option, no_profile = OF_CONDITIONS[language]
    parts = [part.split("<h3")[0] for part in html.split('id="map-')[1:]]
    # One without a condition, one without an option, three with a condition, one without both.
    assert [part.count(empty) for part in parts] == [1, 0, 0, 0, 0, 0]
    assert [part.count(own) for part in parts] == [0, 0, 1, 1, 1, 0]
    assert [part.count(first_option) for part in parts] == [1, 0, 1, 0, 0, 0]
    assert [part.count(no_profile) for part in parts] == [1, 0, 0, 1, 1, 0]
    # The first option, with no weaker aspect, still shows each effect against AWS.
    label = load_report().texts[language].label["profile"]
    [profile] = [one for one in parts[2].split("<tr>") if f"<strong>{label}</strong>" in one]
    for aspect, group in ((one, "Effect" if "text" in PROFILE[one] else "ProtectionEffect")
                          for one in [*PROFILE][2:]):  # fmt: skip
        said = PROFILE[aspect]
        line = profile.split(f"{words['ProfileAspect'][aspect]}:")[1]
        assert line.split("</strong>")[0].endswith(words[group][said["effect"]])
        for text in [said.get("text"), *(data()["differences"][x]["text"]
                                         for x in said.get("differences", []))]:  # fmt: skip
            assert text is None or text in line
    assert f"({words['Claim']['assessment']}, {words['Origin']['catalog']})" in profile
    # A profile without a condition has the sentence too.
    alone: Change = {"mapping[2].conditions": [], "meta.language": language}
    page = render_report(written(changed(alone)), "r.yaml", load_report()).html.decode()
    assert page.count(own) == 3
    differences, interview = data()["differences"], "made-up-interview"
    for number, met, key in ((2, "yes", "one-zone"), (3, "no", "fixed-size"), (4, UNREAD, "one-z")):
        [row] = [one for one in parts[number].split("<tr>") if own in one]
        [text] = [one["text"] for name, one in differences.items() if key in name]
        assert text in row and words["Met"][met] in row
        assert f"({words['Origin']['customer']})" in row
        assert (interview in row) == (met != UNREAD)
        open_ = f"<strong>{words['Met'][met]}</strong>" in row
        assert open_ == (met != "yes")
    counted = made.data("x")
    assert (counted["conditions_unknown"], counted["conditions_not_met"]) == (1, 1)
    two: Change = {f"{UNMET}[0].met": UNREAD, f"{UNMET}[0].sources": [], "meta.language": language}
    both = render_report(written(changed(two)), "r.yaml", load_report())
    numbers = {"conditions_unknown": 2, "conditions_not_met": 0}
    assert numbers.items() <= both.data("x").items()
    assert "conditions: 2 not known, 0 not met\n" in both.text("x")
    said = load_report().texts[language].text["conditions_count"].format(**numbers)
    assert said in both.html.decode()
    page = html[: html.index('<section id="sec-scope">')]
    [line] = re.findall(load_report().texts[language].text["conditions_count"].split("{")[0], page)
    gap = html[html.index('id="gap-gap-009"') :].split("</tr>")[0]
    assert line and "made-up-fixed-size" in gap and "made-up-one-zone" in gap


def test_a_condition_that_blocks_is_counted_on_its_own() -> None:
    change: Change = {
        "switchAssessments[+]": effect("made-up-copies", "changes", WHEN),
        "gaps[3].severity": "blocker",
    }
    made = render_report(written(changed(change)), "r.yaml", load_report())
    numbers = made.data("x")
    assert numbers["switches_blocking_condition"] == 1 and numbers["verdict"] == "blocked"
    assert "would block the exit 1" in made.html.decode() and WHEN in made.html.decode()


def test_the_module_knows_words_and_no_setting() -> None:
    tree = ast.parse(Path(switches.__file__).read_text(encoding="utf-8"))
    words = {
        word
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        for word in re.findall(r"[a-z0-9][a-z0-9-]*", node.value.lower())
    }
    catalogue = [entry for one in load_catalogs().values() for entry in one.switches.items()]
    assert len(catalogue) >= 40
    names = {key for key, _ in catalogue} | {one.group for _, one in catalogue}
    names |= {service for _, one in catalogue for service in one.applies_to}
    made_up = data()["switches"]
    names |= {*made_up, *(one["group"] for one in made_up.values()), *data()["differences"]}
    for one in load_catalogs().values():
        names |= {*one.differences}
        for service, equivalent in one.equivalents.items():
            names |= {service, *(option.id for option in equivalent.options if option.id)}
    assert {"managed-postgres", "serverless-containers", "container-single"} <= names
    assert words & (names | {*v.PROTECTIVE}) == set()


def test_more_rows_read_the_gaps_no_more_often() -> None:
    """Counts, not seconds: the lists of the gaps are read once, however many rows of settings
    and of conditions there are."""
    reads = 0

    class Counted(tuple[Any, ...]):
        def __iter__(self) -> Iterator[Any]:
            nonlocal reads
            reads += 1
            return super().__iter__()

        def __contains__(self, item: object) -> bool:
            nonlocal reads
            reads += 1
            return super().__contains__(item)

    report, _, _ = check_readiness(written(data()), "r.yaml")
    assert report is not None
    gaps = [
        gap.model_copy(
            update={
                name: Counted(getattr(gap, name))
                for name in ("items", "covers", "switches", "conditions")
            }
        )
        for gap in report.gaps
    ]
    first, *others = report.mapping
    assert isinstance(first.switches, m.Rows)
    counts = []
    for times in (1, 50):
        table = first.switches.model_copy(update={"rows": first.switches.rows * times})
        mapping = (
            first.model_copy(update={"switches": table}),
            *(
                row.model_copy(update={"conditions": row.conditions * times})
                for row in [*others] * times
            ),
        )
        made = report.model_copy(update={"gaps": Counted(gaps), "mapping": mapping})
        reads = 0
        assert [hit for hit in switches.switch_hits(made) if hit[0] != SWITCH] == []
        counts.append(reads)
    assert counts[0] == counts[1] > 0
