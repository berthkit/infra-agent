"""``check_readiness`` on the made-up report and on one change of it (plan Z2.7b.2a)."""

import json
import re
import time
from pathlib import Path
from typing import Any

import pytest

from infra.domain.human_file import unsupported_unions
from infra.domain.readiness.check import check_readiness
from infra.domain.readiness.models import Readiness
from infra.domain.results import Finding
from infra.domain.yaml_input import parse

FIXTURE = Path(__file__).parents[1] / "fixtures" / "readiness" / "synthetic.yaml"
TEXT = FIXTURE.read_text(encoding="utf-8")
SCHEMA = "INPUT-SCHEMA-001"
SELECTORS = {"status", "value", "kind"}
CANARY = "CANARY\u202e"


def findings(text: str) -> list[Finding]:
    report, found, _ = check_readiness(text, "r.yaml")
    assert (report is None) == bool(found)  # no report from a file with any finding
    return found


def fields(found: list[Finding]) -> list[str | None]:
    return [f.location.field if f.location else None for f in found]


def written(data: object) -> str:
    """``data`` as YAML in the style of JSON; a day has no quotes."""
    return re.sub(r'"(\d{4}-\d\d-\d\d)"', r"\1", json.dumps(data, default=str))


def data() -> Any:
    return parse(TEXT, "r.yaml").data


def unused() -> Any:
    """The rows of settings of the first resource, none of them used."""
    rows = data()["mapping"][0]["switches"]["rows"]
    return [{**row, "used": "no", "sources": ["made-up-export"]} for row in rows]


def test_the_made_up_report_passes() -> None:
    report, found, _ = check_readiness(TEXT, "r.yaml")
    assert found == [] and report is not None
    assert report.meta.synthetic
    assert len({item.component for item in report.inventory.items}) == 4
    assert all(row.other_targets == () for row in report.mapping)
    assert {row.item for row in report.mapping} == {item.id for item in report.inventory.items}
    texts = [d.text for d in report.differences.values()] + [gap.text for gap in report.gaps]
    assert all(text.startswith("Made-up") for text in texts)
    refs = [source.ref for source in report.sources.values()]
    assert all(ref.startswith(("https://example.com/", "customer:made-up-")) for ref in refs)


ROW = (
    '        - {parameter: "encryption", state: "same", reason: null, sources: ["made-up-page"]}\n'
)
OTHER = {
    **{"provider": "b", "targetService": None, "toolScope": "outside"},
    "equivalent": {"status": "not_assessed", "reason": "no_source"},
}
CHANGES = [
    # (text of the fixture, its replacement, the field of the finding, a part of the message)
    ('  mode: "manual"', '  mode: "manual"\n  x1: 1', "meta.x1", "Unknown field"),
    ('  mode: "manual"\n', "", "meta.mode", "required"),
    ("        objectCount: 100\n", "", "evidence.tests[0].manifests.objectCount", "required"),
    ('redaction: "collected"', 'redaction: "full"', "meta.redaction", "'collected'"),
    ('"confidential-', '"public-', "meta.classification", "'confidential-"),
    ("readiness/v0", "readiness/v1", "format", "'infra.readiness/v0'"),
    ('target: "scaleway"', 'target: "aws"', "meta.target", "'scaleway'"),
    ('language: "en"', 'language: "de"', "meta.language", "'en' or 'pl'"),
    ('"fewest-changes"', '"lowest-cost"', "meta.priority", "'fewest-changes'"),
    ("synthetic: true", 'synthetic: "true"', "meta.synthetic", "true or false"),
    ("scanDate: 2026-11-02", "scanDate: 2026-11-02T12:30:00Z", "meta.scanDate", "without a time"),
    ('label: "bucket-2..3"', 'label: "bucket-2"', "inventory.items[1].label", "range"),
    ("count: 10,", 'count: "10",', "inventory.unassessed[0].count", "whole number"),
    ("count: 10,", "count: 0,", "inventory.unassessed[0].count", "at least 1"),
    ('value: "undeclared", origin', 'value: "x", origin', "inventory.items[1].dataClass.value", ""),
    ('status: "outside", ', "", "mapping[5].supported.status", "selects"),
    ('status: "outside"', 'status: "x"', "mapping[5].supported.status", "'outside'"),
    ('milestone: "MD.6"', 'milestone: "soon"', "mapping[2].supported.milestone", "milestone"),
    ('parameter: "limits"', 'parameter: "size"', "mapping[0].parameters.rows", "each parameter"),
    (ROW, "", "mapping[0].parameters.rows", "each parameter"),
    (ROW, ROW + ROW, "mapping[0].parameters.rows", "each parameter"),
    ('reason: "No engine"', "reason: null", "mapping[0].parameters.rows[6].reason", "a text"),
    ('"No source found"', "null", "mapping[2].parameters.rows[0].reason", "a text"),
    ('kind: "date", ', "", "dataAndState.remainsInAws.rows[0].until.kind", "selects"),
    ("days: 100", "days: 0", "dataAndState.remainsInAws.rows[1].until.days", "at least 1"),
    ('amount: "100.00"', "amount: 100.00", "cost.source.rows[0].monthly.amount", "quotes"),
    ('amount: "100.00"', 'amount: "1e9"', "cost.source.rows[0].monthly.amount", "digits"),
    ('executor: "human"', 'executor: "infra"', "exitPlan.steps[0].executor", "'human'"),
    ('"sandbox"', '"production"', "evidence.tests[0].environment", "'sandbox'"),
    ('"synthetic"\n', '"real"\n', "evidence.tests[0].dataKind", "'synthetic'"),
    ('"abab', '"xbab', "evidence.tests[0].manifests.source", "hex digits"),
    ('["eu-central-1"]', "[]", "scope.regions", "empty"),
    ('["inv-001", "inv-003"]', '["inv-001", "inv-001"]', "exitPlan.steps[0].items", "repeat"),
    ("cost:\n", 'cost:\n  totals: {state: "x"}\n', "cost.totals", "Not a field"),
    ("https://example.com/", "https://example.com:8/", "sources.made-up-page.ref", "plain https"),
    ('"customer:made-up-export"', '"customer:<b>"', "sources.made-up-export.ref", "customer:"),
    ('via: "page"', 'via: "mail"', "sources.made-up-page.via", "'page'"),
]


@pytest.mark.parametrize(("old", "new", "field", "message"), CHANGES)
def test_one_change_is_one_finding_at_its_place(
    old: str, new: str, field: str, message: str
) -> None:
    changed = TEXT.replace(old, new, 1)
    assert changed != TEXT
    [found] = findings(changed)
    assert (found.source, found.code, fields([found])) == ("readiness", SCHEMA, [field])
    assert message in found.message
    # A missing key and a rule about a whole list point at the start of the mapping or list.
    line = TEXT[: TEXT.index(old)].count("\n") + 1
    assert found.location is not None and found.location.line is not None
    assert line - 5 <= found.location.line <= line + new.count("\n")


def test_every_narrow_value_is_checked() -> None:
    changed = data()
    changed["scope"]["identityCheck"] = {"status": "assessed", "method": "x", "date": "2026-11-02"}
    changed["mapping"][0]["otherTargets"] = [{**OTHER}]
    wrong: dict[str, object] = {
        "scope.accounts": [],
        "scope.identityCheck.result": "maybe",
        "mapping[0].otherTargets[0].toolScope": "inside",
        "dataAndState.stores.rows[0].pointOfNoReturn": 0,
        "cost.commitments.rows[0].origin": "manual",
        "exitPlan.duration.claim": "fact",
        "evidence.requirements[0].claim": "fact",
    }
    for field, value in wrong.items():
        *steps, last = [int(x) if x.isdigit() else x for x in re.findall(r"\w+", field)]
        node = changed
        for step in steps:
            node = node[step]
        node[last] = value
    assert fields(findings(written(changed))) == list(wrong)


def test_every_union_has_a_field_that_selects() -> None:
    assert unsupported_unions(Readiness) == []


def _spoiled(node: Any, spoil: set[str], here: str, places: set[str]) -> Any:
    """``node`` with the canary in place of each text, but of the keys ``SELECTORS`` only
    when ``spoil`` has them; ``places`` gets the fields."""
    if isinstance(node, dict):
        return {k: _spoiled(x, spoil, f"{here}.{k}".strip("."), places) for k, x in node.items()}
    if isinstance(node, list):
        return [_spoiled(x, spoil, f"{here}[{i}]", places) for i, x in enumerate(node)]
    last = here.rpartition(".")[2]
    if not isinstance(node, str) or (last in SELECTORS) != bool(spoil):
        return node
    places.add(here)
    return CANARY


@pytest.mark.parametrize("spoil", [set(), SELECTORS])
def test_every_text_is_checked_and_no_message_repeats_one(spoil: set[str]) -> None:
    places: set[str] = set()
    found = findings(written(_spoiled(data(), spoil, "", places)))
    assert len(places) > 50 and len(found) > 50
    if not spoil:  # a spoiled selector hides the fields of its variant
        assert places <= set(fields(found))
    assert not any("CANARY" in f.message + (f.location or f).model_dump_json() for f in found)


@pytest.mark.parametrize("section", ["sources", "differences"])
def test_a_key_of_a_map_is_checked_and_not_repeated(section: str) -> None:
    changed = data()
    row = next(iter(changed[section].values()))
    changed[section]["lost-api-key"] = row  # an identifier, not a field for a credential
    assert findings(written(changed)) == []
    changed[section]["CANARY_7f3a"] = row
    [found] = findings(written(changed))
    assert fields([found]) == [f"{section}.<key>"]
    assert "CANARY" not in found.model_dump_json()


def test_a_key_of_a_setting_and_of_its_option_is_hidden() -> None:
    changed = data()
    switches = changed["switches"]
    switches["123456789012"] = switches["made-up-names"]
    options = switches["made-up-locks"]["options"]
    options["123456789012"] = options["object-storage"]
    found = [f for f in findings(written(changed)) if f.code == "READINESS-REDACTION-001"]
    assert fields(found) == ["switches.<key>.options.<key>", "switches.<key>"]
    assert "123456789012" not in str([f.model_dump_json() for f in findings(written(changed))])
    switches["123456789012"] = {**switches["made-up-names"], "options": {"1_2": {}}}
    assert "123456789012" not in str([f.model_dump_json() for f in findings(written(changed))])


def test_a_file_without_settings_is_a_finding_of_the_schema() -> None:
    changed = data()
    del changed["switches"], changed["switchAssessments"]
    for row in changed["mapping"]:
        del row["switches"]
    for gap in changed["gaps"]:
        del gap["switches"], gap["restores"], gap["consent"]
    found = findings(written(changed))
    assert {(f.code, f.message) for f in found} == {(SCHEMA, "This field is required.")}
    assert {"switches", "switchAssessments", "mapping[0].switches", "gaps[0].consent"} <= set(
        map(str, fields(found))
    )


@pytest.mark.parametrize("extra", ["&a ", "!!str ", "*a #"])
def test_yaml_constructs_are_refused(extra: str) -> None:
    [found] = findings(TEXT.replace('reportId: "', f'reportId: {extra}"', 1))
    assert found.code == "INPUT-YAML-002"
    assert {f.code for f in findings(TEXT + "---\n{}\n")} == {"INPUT-YAML-001"}


@pytest.mark.parametrize("form", ["\u202e", "\\u202E", "\u2028", "\\u200B", "\\U000E0001"])
def test_a_hidden_character_is_refused_in_any_form(form: str) -> None:
    [found] = findings(TEXT.replace("Made-up: the target has", f"Made-up: {form}", 1))
    assert fields([found]) == ["gaps[2].text"]


def test_secrets_are_refused() -> None:
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    for changed in (f"# {key}\n{TEXT}", TEXT.replace("Made-up page", f"Made-up {key}")):
        [found] = findings(changed)
        assert found.code == "READINESS-SECRET-002"
        assert key not in found.model_dump_json()
    codes = [f.code for f in findings(TEXT.replace("scope:\n", 'scope:\n  password: "x"\n', 1))]
    assert codes == ["READINESS-SECRET-001", SCHEMA]


def _reversed(node: Any) -> Any:
    if isinstance(node, dict):
        return {key: _reversed(node[key]) for key in reversed(node)}
    return [_reversed(item) for item in reversed(node)] if isinstance(node, list) else node


def test_the_order_of_lists_and_keys_changes_nothing() -> None:
    changed = data()
    changed["mapping"][0]["otherTargets"] = [OTHER, {**OTHER, "provider": "a"}]
    costs = changed["cost"]["oneOff"]["rows"]  # two rows with the same kind and text
    costs.append({**costs[0], "cost": {"status": "unknown", "reason": "no_source"}})
    first, _, _ = check_readiness(written(changed), "r.yaml")
    second, _, _ = check_readiness(written(_reversed(changed)), "r.yaml")
    assert first is not None and second is not None
    assert first.model_dump_json(by_alias=True) == second.model_dump_json(by_alias=True)
    assert [row.item for row in second.mapping] == [f"inv-00{n}" for n in range(1, 7)]


def test_a_file_near_the_limit_is_checked_in_time() -> None:
    changed = data()
    gap = changed["gaps"][2]  # the rules need the nine gaps of the fixture
    changed["gaps"] += [{**gap, "id": f"gap-{n}", "text": "x" * 180} for n in range(1991)]
    text = written(changed)
    assert 900_000 < len(text) < 1 << 20
    start = time.monotonic()
    assert findings(text) == []
    assert time.monotonic() - start < 60
    changed["gaps"].append({**gap, "id": "gap-2000"})
    for section in ("differences", "sources"):
        row = next(iter(changed[section].values()))
        changed[section] = {f"id-{n}": row for n in range(2001)}
    assert sorted(map(str, fields(findings(written(changed))))) == [
        "differences",
        "gaps",
        "sources",
    ]


def test_many_gaps_with_many_settings_are_checked_in_time() -> None:
    """Gaps that each name 2000 resources and 2000 settings: findings, not hours."""
    changed = data()
    names = [f"n{n}" for n in range(2000)]
    setting = {**changed["switches"]["made-up-copies"], "name": "x", "group": "x"}
    changed["switches"] = dict.fromkeys(names, setting)
    changed["switchAssessments"] = []
    unread = {"used": "unknown", "origin": "customer", "sources": []}
    changed["mapping"][0]["switches"]["rows"] = [{**unread, "switch": name} for name in names]
    compared = changed["gaps"][6:]
    gap = {**changed["gaps"][3], "items": ["inv-001", *names[1:]], "switches": names}
    changed["gaps"][3:] = [
        *[{**gap, "id": f"many-{n}"} for n in range(7)],
        {**changed["gaps"][4], "items": [f"inv-00{n}" for n in range(1, 6)]},
        *compared,
    ]
    text = written(changed)
    assert 900_000 < len(text) < 1 << 20
    start = time.monotonic()
    found = findings(text)
    assert time.monotonic() - start < 60
    assert {f.code for f in found} == {"READINESS-REF-001"} and len(found) == 7 * 1999


def test_many_gaps_with_many_conditions_are_checked_in_time() -> None:
    """Each condition of many rows is in many gaps, and each row has many differences."""
    changed = data()
    names = [f"n{n}" for n in range(1000)]
    changed["differences"] |= dict.fromkeys(names, changed["differences"]["made-up-one-zone"])
    for number in (3, 4):
        row = changed["mapping"][number]
        row["differences"] += names
        unread = {"met": "unknown", "origin": "customer", "sources": []}
        row["conditions"] += [{**unread, "condition": name} for name in names]
    gap = {**changed["gaps"][8], "severity": "accept"}
    gap["items"], gap["conditions"] = ["inv-004", "inv-005"], names
    changed["gaps"] += [{**gap, "id": f"many-{n}"} for n in range(80)]
    text = written(changed)
    assert 900_000 < len(text) < 1 << 20
    start = time.monotonic()
    found = findings(text)
    assert time.monotonic() - start < 60
    assert {f.code for f in found} == {"READINESS-WEIGHT-001"} and len(found) == 2000


def test_a_file_nested_too_deep_is_a_finding() -> None:
    [found] = findings(TEXT.replace("switches: []", f"switches: {'[' * 40}{']' * 40}", 1))
    assert "must not nest deeper than" in found.message
