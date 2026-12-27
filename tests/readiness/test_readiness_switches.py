"""The settings of a service: complete rows, their gaps, the weights and the verdict.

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
from test_readiness_rules import NOT_ASSESSED, RATED, SAME, Change, changed

from infra.adapters.catalog import load_catalogs
from infra.adapters.report import load_report
from infra.app.readiness_render import render_report
from infra.domain.readiness import models as m
from infra.domain.readiness import switches
from infra.domain.readiness import values as v
from infra.domain.readiness.check import check_readiness
from infra.domain.readiness.summary import summarize

REF, SOURCE = "READINESS-REF-001", "READINESS-SOURCE-001"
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
    {"mapping[4].option": None},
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
    names |= {*made_up, *(one["group"] for one in made_up.values())}
    assert words & names == set()


def test_more_rows_read_the_gaps_no_more_often() -> None:
    """Counts, not seconds: the lists of the gaps are read once, however many rows there are."""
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
        gap.model_copy(update={"items": Counted(gap.items), "switches": Counted(gap.switches)})
        for gap in report.gaps
    ]
    first, *others = report.mapping
    assert isinstance(first.switches, m.Rows)
    counts = []
    for times in (1, 50):
        table = first.switches.model_copy(update={"rows": first.switches.rows * times})
        mapping = (first.model_copy(update={"switches": table}), *others)
        made = report.model_copy(update={"gaps": Counted(gaps), "mapping": mapping})
        reads = 0
        assert [hit for hit in switches.switch_hits(made) if hit[0] != SWITCH] == []
        counts.append(reads)
    assert counts[0] == counts[1] > 0
