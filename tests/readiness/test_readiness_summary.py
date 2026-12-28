"""The summary of a report: the verdict with its counts, and the sums (plan Z2.7b.2a, d)."""

import json
from dataclasses import fields as dataclass_fields
from decimal import Decimal
from itertools import product
from typing import Any

import pytest
from test_readiness_check import TEXT, unused, written
from test_readiness_rules import KNOWN, NOT_ASSESSED, Change, changed, monthly

from infra.domain.readiness import models as m
from infra.domain.readiness.check import check_readiness
from infra.domain.readiness.summary import Summary, Total, summarize
from infra.domain.readiness.values import PROTECTIVE

UNKNOWN = {"status": "unknown", "reason": "no_source"}


def report(change: Change | None = None) -> m.Readiness:
    text = TEXT if change is None else written(changed(change))
    checked, found, _ = check_readiness(text, "r.yaml")
    assert checked is not None, found
    return checked


def test_the_summary_of_the_made_up_report() -> None:
    made = summarize(report())
    assert made.verdict == "feasible_with_changes"
    assert (made.rated, made.not_rated, made.ratings) == (
        5,
        1,
        {"full": 1, "partial": 3, "none": 1},
    )
    assert (made.resources, made.unassessed_resources, made.outside) == (19, 10, 1)
    assert made.blockers == ()
    assert [gap.id for gap in made.decisions] == [f"gap-00{n}" for n in (1, 3, 4, 5, 7, 8, 9)]
    assert made.to_confirm == (("inv-003", "backups"),)
    assert made.protection_not_applicable == 0
    assert made.parameters_not_assessed == 3  # not the one without an equivalent
    assert (made.conditions_unknown, made.conditions_not_met) == (1, 1)
    assert (made.critical, made.critical_without_test) == (2, 0)
    assert (made.tested, made.tested_items, made.remains_in_aws) == (True, 1, 3)
    assert isinstance(made.duration, m.Duration)


# --- the verdict (M10, conditions 27 and 33) ----------------------------------------------

N, B, C, F = "not_assessed", "blocked", "feasible_with_changes", "feasible"
SEVERITIES = ["", "a", "r", "b", "ar", "ab", "rb", "arb"]  # accept, redesign, blocker
VERDICTS = {  # u: not assessed, f: full, p: partial, n: none
    "": [N, N, N, N, N, N, N, N],
    "u": [N, N, N, N, N, N, N, N],
    "f": [F, F, C, B, C, B, B, B],
    "p": [C, C, C, B, C, B, B, B],
    "n": [C, C, C, B, C, B, B, B],
    "uf": [N, N, C, B, C, B, B, B],
    "up": [C, C, C, B, C, B, B, B],
    "un": [C, C, C, B, C, B, B, B],
    "fp": [C, C, C, B, C, B, B, B],
    "fn": [C, C, C, B, C, B, B, B],
    "pn": [C, C, C, B, C, B, B, B],
    "ufp": [C, C, C, B, C, B, B, B],
    "ufn": [C, C, C, B, C, B, B, B],
    "upn": [C, C, C, B, C, B, B, B],
    "fpn": [C, C, C, B, C, B, B, B],
    "ufpn": [C, C, C, B, C, B, B, B],
}


def test_the_verdict_of_every_combination() -> None:
    """The model without the reader: 16 sets of ratings and 8 sets of severities."""
    base = report()
    row, gap = report(SMALL).mapping[0], base.gaps[0]
    assert isinstance(row.equivalent, m.Equivalent)
    rating: dict[str, Any] = {
        "u": m.NotAssessed(status="not_assessed", reason="no_source"),
        "f": row.equivalent,
        "p": row.equivalent.model_copy(update={"value": "partial"}),
        "n": row.equivalent.model_copy(update={"value": "none"}),
    }
    severity = {"a": "accept", "r": "redesign", "b": "blocker"}
    seen = set()
    for (ratings, verdicts), (column, severities) in product(
        VERDICTS.items(), enumerate(SEVERITIES)
    ):
        items = tuple(base.inventory.items[0].model_copy(update={"id": x}) for x in ratings)
        rows = tuple(row.model_copy(update={"item": x, "equivalent": rating[x]}) for x in ratings)
        gaps = tuple(gap.model_copy(update={"severity": severity[x]}) for x in severities)
        inventory = base.inventory.model_copy(update={"items": items})
        made = summarize(
            base.model_copy(update={"inventory": inventory, "mapping": rows, "gaps": gaps})
        )
        assert made.verdict == verdicts[column], (ratings, severities)
        assert (made.rated, made.not_rated) == (len(ratings) - ("u" in ratings), "u" in ratings)
        assert len(made.blockers) == ("b" in severities)  # also when nothing is assessed
        assert len(made.decisions) == ("b" in severities) + ("r" in severities)
        seen.add((frozenset(ratings), frozenset(severities)))
    assert len(seen) == 128


def test_a_resource_without_a_row_is_not_rated() -> None:
    base = report()
    first = base.inventory.model_copy(update={"items": base.inventory.items[:2]})
    made = summarize(
        base.model_copy(update={"inventory": first, "mapping": base.mapping[:1], "gaps": ()})
    )
    assert (made.verdict, made.rated, made.not_rated) == (N, 1, 1)


UNASSESSED = {"covers": [*PROTECTIVE], "severity": "redesign"}
SMALL: Change = {  # one resource with the proof of its rating
    **{"inventory.items": changed({})["inventory"]["items"][:1]},
    **{"mapping": changed({})["mapping"][:1], "gaps": []},
    **{"mapping[0].switches.rows": unused()},
    **{"inventory.dependencies": NOT_ASSESSED, "exitPlan": NOT_ASSESSED, "testPlan": NOT_ASSESSED},
    **{"dataAndState.stores": NOT_ASSESSED, "dataAndState.remainsInAws": NOT_ASSESSED},
    **{"cost.source": NOT_ASSESSED, "cost.target.rows": [{"item": "inv-001", "monthly": KNOWN}]},
    **{"evidence": {"tested": False, "tests": [], "requirements": []}},
}


def test_the_way_from_a_file_to_feasible() -> None:
    made = summarize(report(SMALL))
    assert (made.verdict, made.rated, made.not_rated) == (F, 1, 0)
    assert (made.tested, made.tested_items, made.remains_in_aws) == (False, 0, None)
    assert (made.critical, made.critical_without_test) == (1, 1)
    assert made.duration == m.NotAssessed(status="not_assessed", reason="no_source")
    absent = {
        "parameter": "encryption",
        "state": "absent",
        "reason": None,
        "sources": ["made-up-page"],
    }
    gap = {**changed({})["gaps"][0], "items": ["inv-001"], "severity": "accept"}
    for change in (
        {"mapping[0].parameters.rows[1]": absent, "gaps": [gap]},
        {"mapping[0].parameters": NOT_ASSESSED, "gaps": [{**gap, **UNASSESSED}]},
    ):
        checked, found, _ = check_readiness(written(changed(SMALL | change)), "r.yaml")
        assert checked is None and {f.code for f in found} == {"READINESS-EQUIVALENT-001"}


def test_a_verdict_never_comes_without_its_counts() -> None:
    names = {field.name for field in dataclass_fields(Summary)}
    assert {"verdict", "rated", "not_rated", "outside", "unassessed_resources"} <= names
    with pytest.raises(TypeError):
        Summary(verdict="feasible")  # type: ignore[call-arg]
    assert not [name for name in names if "difference" in name or "saving" in name]


# --- reports before the catalogue has every value (the table of the plan) ------------------


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (
            {"meta.priority": "undeclared"}
            | {f"mapping[{n}].optionReason.value": "default" for n in (0, 2, 4)},
            {"outside": 1, "verdict": C},
        ),
        (
            {"mapping[2].parameters": NOT_ASSESSED, "gaps[7].covers": [*PROTECTIVE]},
            {"parameters_not_assessed": 4, "to_confirm": ()},
        ),
        (
            {"mapping[2].parameters.rows[1].state": "not-applicable",
             "mapping[2].parameters.rows[1].reason": "x",
             "mapping[2].parameters.rows[2].state": "not-applicable",
             "mapping[2].parameters.rows[2].reason": "x"},
            {"protection_not_applicable": 1},  # two protections of one resource
        ),
        (
            {"mapping[2].parameters.rows[1].state": "not-assessed",
             "mapping[2].parameters.rows[1].reason": "x"},
            {"to_confirm": (("inv-003", "backups"), ("inv-003", "encryption"))},
        ),
        ({"mapping[4].equivalent": NOT_ASSESSED}, {"rated": 4, "not_rated": 2}),
        ({"mapping[4].supported": {"status": "outside", "origin": "manual"}}, {"outside": 2}),
        (
            {"evidence.tests[0].result": "not_verified", "evidence.tested": False},
            {"tested": False, "tested_items": 0},
        ),
        ({"testPlan": NOT_ASSESSED, "evidence.tests[0].plan": None}, {"critical_without_test": 2}),
    ],
)  # fmt: skip
def test_a_report_with_missing_values(change: Change, expected: dict[str, object]) -> None:
    made = summarize(report(change))
    assert {name: getattr(made, name) for name in expected} == expected


# --- sums (conditions 34 and W11) ---------------------------------------------------------


def test_the_sums_of_the_made_up_report() -> None:
    made = summarize(report())
    # Five of the six resources have no known amount of their own at the source: one row is
    # unknown, and the service row has the database.
    assert made.source.state == made.target.state == made.one_off.state == "partial"
    assert (made.source.unknown, made.source.missing) == (1, 4)
    assert (made.target.unknown, made.target.missing) == (1, 4)
    assert [(s.amount, s.currency, s.period) for s in made.one_off.sums] == [
        (Decimal("10.00"), "EUR", None)
    ]


def total(rows: object, side: str = "target") -> Total:
    made = summarize(report(SMALL | {f"cost.{side}": rows}))
    found = getattr(made, side)
    assert isinstance(found, Total)
    return found


def test_a_sum_says_what_it_leaves_out() -> None:
    def rows(*amounts: object) -> dict[str, object]:
        return {"status": "assessed", "rows": [{"item": "inv-001", "monthly": a} for a in amounts]}

    known = total(rows(KNOWN))
    assert (known.state, known.unknown, known.missing) == ("complete", 0, 0)
    assert [(s.amount, s.currency, s.period) for s in known.sums] == [(Decimal(1), "EUR", "month")]
    unknown = total(rows(UNKNOWN))
    assert (unknown.state, unknown.sums, unknown.unknown) == ("unknown", (), 1)
    nothing = total(rows())
    assert (nothing.state, nothing.sums, nothing.missing) == ("unknown", (), 1)
    skipped = total(NOT_ASSESSED)
    assert (skipped.state, skipped.sums, skipped.reason) == ("unknown", (), "no_source")
    service = {"item": None, "awsService": "s3", "monthly": KNOWN}
    assert total({"status": "assessed", "rows": [service]}, "source").state == "complete"


def test_two_periods_are_never_added() -> None:
    change: Change = {"cost.target.rows[1].monthly": monthly(period="year", amount="0.1000")}
    made = summarize(report(change)).target
    assert made.state == "partial"
    assert [(str(s.amount), s.period) for s in made.sums] == [
        ("200.00", "month"),
        ("0.1000", "year"),
    ]
    every = [
        {"item": f"inv-00{n}", "monthly": monthly(period="year" if n == 6 else "month")}
        for n in range(1, 7)
    ]
    made = summarize(report({"cost.target.rows": every})).target
    assert (made.unknown, made.missing, made.state) == (0, 0, "partial")


def test_one_off_costs_keep_their_currencies() -> None:
    cost = {k: x for k, x in KNOWN.items() if k not in {"period", "method"}}
    row = {"kind": "other", "text": "x", "cost": cost}
    rows = [row, row, {**row, "cost": {**cost, "currency": "USD", "amount": "0.3000"}}]
    made = summarize(report({"cost.oneOff.rows": rows})).one_off
    assert [(str(s.amount), s.currency) for s in made.sums] == [("2.00", "EUR"), ("0.3000", "USD")]
    assert made.state == "partial"
    empty = summarize(report({"cost.oneOff.rows": []})).one_off
    assert (empty.state, empty.sums) == ("complete", ())  # the author says: there is none


def test_an_assessment_leaves_the_deterministic_part_as_it_was() -> None:
    """The definition of docs/formats/readiness.md: no assessment, no gap of a person and no
    source that only those two name."""

    def fixed(change: Change) -> str:
        made = report(TOOL | change).model_dump(mode="json", by_alias=True)
        made["switchAssessments"] = []
        people = [g for g in made["gaps"] if g["origin"] in {"manual", "customer"}]
        made["gaps"] = [g for g in made["gaps"] if g not in people]
        rest = json.dumps({k: x for k, x in made.items() if k != "sources"})
        only = {
            source
            for gap in people
            for source in (*gap["sources"], *(gap["consent"] or {"sources": []})["sources"])
            if f'"{source}"' not in rest
        }
        made["sources"] = {k: x for k, x in made["sources"].items() if k not in only}
        return json.dumps(made, sort_keys=True)

    gap = {**changed({})["gaps"][3], "id": "gap-010", "sources": ["made-up-talk"]}
    gap |= {"switches": ["made-up-copies"], "severity": "blocker", "restores": None}
    assessed = changed({})["switchAssessments"]
    blocks = {**assessed[0], "switch": "made-up-copies"}
    added: Change = {"switchAssessments": [*assessed, blocks]}
    source = {"title": "Made-up talk", "ref": "customer:made-up-talk", "read": "2026-11-02"}
    person: Change = {"gaps[+]": gap, "sources.made-up-talk": source}
    assert fixed({}) == fixed(added | person) == fixed({"switchAssessments": assessed[:1]})
    assert '"gap-004"' in fixed({}) and '"gap-010"' not in fixed(added | person)
    # The gap of the tool alone is too light for the assessment.
    _, found, _ = check_readiness(written(changed(TOOL | added)), "r.yaml")
    assert [f.code for f in found] == ["READINESS-WEIGHT-001"]
    assert fixed({}) != fixed({"gaps[3].severity": "blocker"})


TOOL: Change = {  # the gaps that infra writes, before anybody assessed a setting
    **{"meta.mode": "tool", "meta.toolVersion": "0.1.0", "switchAssessments": []},
    **{f"gaps[{n}].origin": "tool" for n in (3, 4)},
    **{"gaps[3].restores": None, "gaps[5].severity": "redesign"},
}
