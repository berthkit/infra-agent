"""The rules READINESS-*: each has a refused and an accepted file (plan Z2.7b.2a, part d)."""

import copy
import hashlib
import re
from typing import Any

import pytest
from test_readiness_check import FIXTURE, TEXT, data, fields, findings, written

from infra.domain.readiness.check import check_readiness
from infra.domain.readiness.values import PARAMETERS, PROTECTIVE

type Change = dict[str, object]
REF, SOURCE = "READINESS-REF-001", "READINESS-SOURCE-001"
EQUIVALENT, GAP = "READINESS-EQUIVALENT-001", "READINESS-GAP-001"
OPTION, COST = "READINESS-OPTION-001", "READINESS-COST-001"
PLAN, EVIDENCE = "READINESS-PLAN-001", "READINESS-EVIDENCE-001"
REDACTION = "READINESS-REDACTION-001"
NOT_ASSESSED = {"status": "not_assessed", "reason": "no_source"}
RATED = {
    "status": "assessed",
    "origin": "manual",
    "claim": "assessment",
    "sources": ["made-up-page"],
}
KNOWN = {
    **{"status": "known", "amount": "1.00", "currency": "EUR", "basis": "x", "period": "month"},
    **{"method": "list_price", "origin": "manual", "claim": "assessment"},
    "sources": ["made-up-page"],
}
STEP = data()["exitPlan"]["steps"][3]
ITEM = data()["inventory"]["items"][0]
SAME = data()["mapping"][0]["parameters"]
GAP_1, GAP_2, GAP_3 = data()["gaps"][:3]


def changed(change: Change) -> Any:
    """The data of the fixture with a new value at each field; the field "x[+]" appends."""
    out, change = data(), copy.deepcopy(change)
    for field, value in change.items():
        steps = [int(x) if x.isdigit() else x for x in re.findall(r"[\w-]+|\+", field)]
        node = out
        for step in steps[:-1]:
            node = node[step]
        if steps[-1] == "+":
            node.append(value)
        else:
            node[steps[-1]] = value
    return out


def monthly(**change: object) -> dict[str, object]:
    return {**KNOWN, **change}


REFUSED: list[tuple[str, Change, list[str]]] = [
    # an identifier that is there twice
    (REF, {"inventory.items[+]": ITEM}, ["inventory.items[6].id"]),
    (REF, {"gaps[+]": GAP_3}, ["gaps[9].id"]),
    (REF, {"mapping[+]": data()["mapping"][1]}, ["mapping[6].item"]),
    (
        REF,
        {"mapping[2].alternatives[+]": data()["mapping"][2]["alternatives"][0]},
        ["mapping[2].alternatives[1].id"],
    ),
    (REF, {"mapping[2].alternatives[0].id": "managed-postgres"}, ["mapping[2].alternatives[0].id"]),
    (REF, {"dataAndState.stores.rows[1].item": "inv-001"}, ["dataAndState.stores.rows[1].item"]),
    (REF, {"cost.target.rows[1].item": "inv-003"}, ["cost.target.rows[1].item"]),
    (REF, {"cost.source.rows[1].item": None, "cost.source.rows[1].awsService": "rds-postgresql"},
        ["cost.source.rows[1].awsService"]),
    (REF, {"cost.source.rows[+]": {"item": "inv-001", "awsService": None, "monthly": KNOWN}},
        ["cost.source.rows[2].item"]),
    (REF, {"testPlan.rows[1].id": "test-plan-1"}, ["testPlan.rows[1].id"]),
    (REF, {"evidence.tests[+]": data()["evidence"]["tests"][0]}, ["evidence.tests[1].id"]),
    (
        REF,
        {"limitations.manual[+]": data()["limitations"]["manual"][0]},
        ["limitations.manual[1].id"],
    ),
    (REF, {"exitPlan.steps[0].seq": 2}, ["exitPlan.steps[1].seq", "exitPlan.steps[1].requires[0]"]),
    # an identifier that does not exist
    (REF, {"mapping[1].item": "inv-009"}, ["inventory.items[1].id", "mapping[1].item"]),
    (REF, {"inventory.dependencies.rows[0].from": "x"}, ["inventory.dependencies.rows[0].from"]),
    (REF, {"inventory.dependencies.rows[0].to": "x"}, ["inventory.dependencies.rows[0].to"]),
    (REF, {"inventory.items[0].sources": ["x"]}, ["inventory.items[0].sources[0]"]),
    (REF, {"differences.made-up-one-zone.sources": ["x"]}, ["differences.<key>.sources[0]"]),
    (REF, {"mapping[2].differences[+]": "x"}, ["mapping[2].differences[2]"]),
    (REF, {"mapping[2].alternatives[0].differences[+]": "x"},
        ["mapping[2].alternatives[0].differences[1]"]),
    (REF, {"mapping[2].parameters.rows[3].sources": ["x"]},
        ["mapping[2].parameters.rows[3].sources[0]"]),
    (REF, {"gaps[0].items[+]": "x"}, ["gaps[0].items[1]"]),
    (REF, {"dataAndState.stores.rows[1].pointOfNoReturn": 9},
        ["dataAndState.stores.rows[1].pointOfNoReturn"]),
    (REF, {"cost.target.rows[1].item": "x"}, ["cost.target.rows[1].item"]),
    (REF, {"exitPlan.steps[1].items": ["x"]}, ["exitPlan.steps[1].items[0]"]),
    (REF, {"exitPlan.steps[3].requires": ["step-9"]}, ["exitPlan.steps[3].requires[0]"]),
    (REF, {"exitPlan.steps[3].requires": ["gap-099"]}, ["exitPlan.steps[3].requires[0]"]),
    (REF, {"testPlan.rows[0].items": ["x"]}, ["testPlan.rows[0].items[0]"]),
    (REF, {"testPlan.rows[0].requires": ["step-1"]}, ["testPlan.rows[0].requires[0]"]),
    (REF, {"evidence.tests[0].scope": ["x"]}, ["evidence.tests[0].scope[0]"]),
    (REF, {"evidence.tests[0].plan": "x"}, ["evidence.tests[0].plan"]),
    (REF, {"evidence.requirements[0].source": "x"}, ["evidence.requirements[0].source"]),
    (REF, {"evidence.requirements[0].evidence": ["x"]}, ["evidence.requirements[0].evidence[0]"]),
    # a value without the source or the origin that it needs
    (SOURCE, {"gaps[0].sources": []}, ["gaps[0].sources"]),
    (SOURCE, {"differences.made-up-one-zone.sources": []}, ["differences.<key>.sources"]),
    (SOURCE, {"cost.target.rows[0].monthly.sources": []}, ["cost.target.rows[0].monthly.sources"]),
    (SOURCE, {"cost.oneOff.rows[1].cost.sources": []}, ["cost.oneOff.rows[1].cost.sources"]),
    (
        SOURCE,
        {
            "inventory.items[0].dataVolume.claim": "assumption",
            "inventory.items[0].dataVolume.sources": [],
        },
        ["inventory.items[0].dataVolume.sources"],
    ),
    (SOURCE, {"mapping[4].equivalent.sources": []}, ["mapping[4].equivalent.sources"]),
    (SOURCE, {"mapping[2].parameters.rows[1].sources": []},
        ["mapping[2].parameters.rows[1].sources"]),
    (SOURCE, {"mapping[0].parameters.rows[0].sources": []},
        ["mapping[0].parameters.rows[0].sources"]),  # the state same
    (SOURCE, {"cost.source.rows[0].monthly.origin": "manual"},
        ["cost.source.rows[0].monthly.origin"]),
    (SOURCE, {"gaps[0].origin": "tool"}, ["gaps[0].origin"]),
    (SOURCE, {"meta.toolVersion": "0.1.0", "gaps[0].origin": "tool"}, ["gaps[0].origin"]),
    (SOURCE, {"meta.mode": "mixed", "gaps[0].origin": "tool"}, ["gaps[0].origin"]),
    (
        SOURCE,
        {"meta.catalogVersion": None},
        [f"mapping[{n}].{x}.origin" for n, x in [
            (0, "equivalent"), (0, "supported"), (2, "equivalent"), (2, "supported"),
            (2, "profile"), (3, "supported"), (4, "supported")]] + ["switches.<key>.origin"] * 5,
    ),
    # a gap that has to be there
    (GAP, {"gaps[2].kind": "operational"}, ["mapping[5].equivalent.value"]),
    (GAP, {"gaps[2].items": ["inv-005"]}, ["mapping[5].equivalent.value"]),
    (GAP, {"gaps[0].covers": ["high-availability"]}, ["mapping[2].parameters.rows[1].state"]),
    (GAP, {"gaps[0].items": ["inv-004"]}, ["mapping[2].parameters.rows[1].state"]),
    (GAP, {"mapping[2].weaker": ["security"]}, ["mapping[2].weaker[0]"]),
    (GAP, {"gaps[1].covers": ["size"]}, ["mapping[3].weaker[0]"]),
    (GAP, {"gaps[1].items": ["inv-005"]}, ["mapping[3].weaker[0]"]),
    # the reason of the choice
    (OPTION, {"meta.priority": "undeclared"},
        [f"mapping[{n}].optionReason.value" for n in (0, 2, 4)]),
    (OPTION, {"mapping[1].optionReason.text": None}, ["mapping[1].optionReason.text"]),
    (OPTION, {"mapping[3].optionReason.text": None}, ["mapping[3].optionReason.text"]),
    (OPTION, {"mapping[3].option": None, "mapping[3].conditions": []}, ["mapping[3].weaker"]),
    (OPTION, {"mapping[2].option": None, "mapping[2].conditions": [],
        "mapping[2].profile": None},
        ["mapping[2].alternatives"]),
    # costs that cannot be added
    (COST, {"cost.source.rows[1].item": None}, ["cost.source.rows[1]"]),
    (COST, {"cost.source.rows[1].awsService": "s3"}, ["cost.source.rows[1]"]),
    (COST, {"cost.source.rows[1].item": "inv-003"}, ["cost.source.rows[1].item"]),
    (COST, {"cost.source.rows[1].monthly": monthly(currency="USD")},
        ["cost.source.rows[1].monthly.currency"]),
    (COST, {"cost.target.rows[1].monthly": monthly(currency="USD")},
        ["cost.target.rows[1].monthly.currency"]),
    # the plan of the exit
    (PLAN, {"exitPlan.steps[+]": {**STEP, "seq": 5}}, ["exitPlan.steps[4].pointOfNoReturn"]),
    (
        PLAN,
        {
            "exitPlan.steps[2].pointOfNoReturn": True,
            "exitPlan.steps[3].pointOfNoReturn": False,
            "dataAndState.stores.rows[0].pointOfNoReturn": 3,
            "dataAndState.stores.rows[1].pointOfNoReturn": None,
        },
        ["exitPlan.steps[2].pointOfNoReturn"],
    ),
    (
        PLAN,
        {
            "exitPlan.steps[3].pointOfNoReturn": False,
            "dataAndState.stores.rows[0].pointOfNoReturn": None,
            "dataAndState.stores.rows[1].pointOfNoReturn": None,
        },
        ["exitPlan.steps[3].pointOfNoReturn"],
    ),
    (PLAN, {"exitPlan.steps[1].requires": ["step-3"]}, ["exitPlan.steps[1].requires[0]"]),
    (PLAN, {"exitPlan.steps[1].requires": ["step-2"]}, ["exitPlan.steps[1].requires[0]"]),
    (PLAN, {"dataAndState.stores.rows[0].pointOfNoReturn": 3},
        ["dataAndState.stores.rows[0].pointOfNoReturn"]),
    # what was tested
    (EVIDENCE, {"evidence.tested": False}, ["evidence.tested"]),
    (EVIDENCE, {"evidence.tests[0].result": "not_verified"}, ["evidence.tested"]),
]  # fmt: skip


def _canary(node: Any) -> Any:
    """``node`` with a canary in every free text, identifier and key of a map."""
    if isinstance(node, dict):
        return {_canary(key): _canary(value) for key, value in node.items()}
    if isinstance(node, list):
        return [_canary(item) for item in node]
    if not isinstance(node, str):
        return node
    if re.match(r"made-up|inv-|gap-|test-|limitation-|managed-|serverless-p", node):
        return f"canary-{node}"
    if node.startswith("customer:"):
        return node.replace("made-up", "canary")
    return f"Canary {node}" if " " in node else node


def test_a_file_with_the_canary_passes() -> None:
    assert findings(written(_canary(data()))) == []


@pytest.mark.parametrize(("code", "change", "expected"), REFUSED)
def test_a_rule_refuses_and_repeats_no_value(
    code: str, change: Change, expected: list[str]
) -> None:
    found = findings(written(_canary(changed(change))))
    assert {(f.source, f.severity, f.code) for f in found} == {("readiness", "error", code)}
    assert sorted(map(str, fields(found))) == sorted(expected)
    assert not any("canary" in f.model_dump_json().lower() for f in found)


ACCEPTED: list[Change] = [
    {"sources.made-up-page.ref": "hashicorp/terraform-provider-aws@v6.74.0:x.md"},
    {"exitPlan.steps[3].requires": ["step-1", "gap-003"]},
    {"evidence.requirements[0].evidence": ["section:cost"]},
    {"evidence.tests[0].plan": None},
    {"mapping[5].alternatives": [], "mapping[5].option": "x"},
    {"cost.source.rows[1].item": None, "cost.source.rows[1].awsService": "s3"},
    {"gaps[1].sources": []},  # an assessment
    {"differences.made-up-tool-limit.sources": []},  # a boundary
    {"mapping[2].parameters.rows[0].sources": []},  # not assessed
    {"meta.mode": "mixed", "meta.toolVersion": "0.1.0", "gaps[0].origin": "tool"},
    {"meta.mode": "tool", "meta.toolVersion": "0.1.0", "gaps[0].origin": "tool"},
    {"mapping[0].otherTargets": [
        {"provider": "b", "targetService": None, "toolScope": "outside",
         "equivalent": {**RATED, "value": "full"}}]},
    {"gaps[0].severity": "accept"},  # the weight of a gap is for the author
    {"mapping[2].parameters.rows[3].state": "absent"},  # limits: no protection
    {"meta.priority": "undeclared", "mapping[3].optionReason.text": None}
    | {f"mapping[{n}].optionReason": {"value": "default", "text": None} for n in (0, 2, 4)},
    {"cost.oneOff.rows[0].cost": {k: v for k, v in monthly(currency="USD").items()
        if k not in {"period", "method"}}},
    {"cost.source.rows[1].monthly": monthly(period="year")},
    {"exitPlan": NOT_ASSESSED, "dataAndState.stores": NOT_ASSESSED},
    {"exitPlan.steps[3].kind": "monitor", "exitPlan.steps[3].pointOfNoReturn": False,
        "dataAndState.stores": NOT_ASSESSED},
    {"exitPlan.steps[3].kind": "decommission"},  # a plan without cutover
    {"evidence.tested": False, "evidence.tests[0].result": "not_verified"},
    {"evidence.tested": False, "evidence.tests": [], "evidence.requirements": []},
]  # fmt: skip


@pytest.mark.parametrize("change", ACCEPTED)
def test_a_rule_accepts(change: Change) -> None:
    assert findings(written(changed(change))) == []


# --- the proof of a rating (M11, conditions 29 and 31) ------------------------------------

ROWS = {row["parameter"]: n for n, row in enumerate(SAME["rows"])}
OTHER = {"id": "b", "targetService": "x", "differences": [], "parameters": SAME, "sources": []}


def state(parameter: str, value: str) -> Change:
    row = {"parameter": parameter, "state": value, "reason": "x", "sources": ["made-up-page"]}
    return {f"parameters.rows[{ROWS[parameter]}]": row}


NO_PROOF: list[tuple[str, Change, str]] = [
    ("full", {"differences": ["made-up-one-zone"]}, "differences[0]"),
    ("full", {"parameters": NOT_ASSESSED}, "parameters.status"),
    ("full", {"targetService": None}, "targetService"),
    ("partial", {"targetService": None, "differences": ["made-up-one-zone"]}, "targetService"),
    ("partial", {"differences": []}, "differences"),
    ("partial", {"differences": ["made-up-tool-limit"]}, "differences"),
    *(
        ("full", state(p, value), f"parameters.rows[{ROWS[p]}].state")
        for p in PARAMETERS
        for value in ("differs", "absent", "not-assessed")
    ),
    *(
        ("full", state(p, "not-applicable"), f"parameters.rows[{ROWS[p]}].state")
        for p in ("encryption", "private-network", "backups", "high-availability")
    ),
]
PROOF: list[tuple[str, Change]] = [
    ("full", {}),
    ("full", {"differences": ["made-up-tool-limit"]}),
    ("full", {**state("size", "same"), **state("limits", "not-applicable")}),
    ("partial", {"differences": ["made-up-tool-limit", "made-up-one-zone"]}),
    ("partial", {"differences": ["made-up-one-zone"], "parameters": NOT_ASSESSED}),
    ("none", {"targetService": None, "parameters": NOT_ASSESSED}),
    ("none", {}),
]


def rated(place: str, value: str, change: Change) -> list[str | None]:
    """The fields with EQUIVALENT when the option at ``place`` has this rating."""
    base: Change = {
        "mapping[0].alternatives": [{**OTHER, "equivalent": {**RATED, "value": "none"}}]
    }
    base[f"{place}.equivalent.value"] = value
    made = changed(base | {f"{place}.{k}": v for k, v in change.items()})
    found = findings(written(_canary(made)))
    assert not any("canary" in f.model_dump_json().lower() for f in found)
    return fields([f for f in found if f.code == EQUIVALENT])


PLACES = ["mapping[0]", "mapping[0].alternatives[0]"]


@pytest.mark.parametrize("place", PLACES)
def test_a_rating_needs_its_proof(place: str) -> None:
    for value, change, field in NO_PROOF:
        assert rated(place, value, change) == [f"{place}.{field}"], (value, change)
    for value, change in PROOF:
        assert rated(place, value, change) == [], (value, change)
    every: Change = {}
    for parameter in PARAMETERS:
        every |= state(parameter, "not-applicable")
    assert len(rated(place, "full", every)) == len(PROTECTIVE) == 4


def test_full_excludes_a_weaker_aspect() -> None:
    assert rated("mapping[0]", "full", {"weaker": ["security"]}) == ["mapping[0].weaker"]
    assert rated("mapping[0]", "partial", {"weaker": ["security"]}) == ["mapping[0].differences"]


# --- redaction (conditions 3, 4, 5 and 11) ------------------------------------------------

LEAKS = [
    "123456789012",
    "1234-5678-9012",
    "1234 5678 9012",
    "account_123456789012",
    "acct123456789012-1",
    "a1234-5678-9012-1",
    "\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669\u0660\u0661\u0662",
    "x@123456789012:y",  # a commit has this form in the ref of a source only
    "arn:aws:s3:::x",
    "arn:aws-cn:iam::x",
    "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
    "0A1B2C3D-4E5F-4A6B-8C7D-9E0F1A2B3C4D",
    "someone@example.com",
    "vpc-1a2b3c4d",
    "subnet-0123456789abcdef0",
    "sg-0123456789abcdef0",
    "i-0123456789abcdef0",
    "vol-1a2b3c4d",
    "eni-1a2b3c4d",
    "fs-1a2b3c4d",
    "rtbassoc-1a2b3c4d",
    "nat-0123456789abcdef0",
    "x.eu-central-1.rds.amazonaws.com",
    "10.0.0.5",
    "10.0.0.0/16",
]
HARMLESS = [
    "1234567890123",
    "12345678901",
    "x1234567890123",
    "on 2026-11-02",
    "1.2.3",
    "1.2.3.4.5",
    "docs.aws.amazon.com",
    "wifi-1a2b3c4d",
    "test-20261102",
    "a@b",
    "hashicorp/terraform-provider-aws@v6.74.0:x.md",
    "db.t4g.small",
    "ab" * 32,
]


def test_an_identifier_of_the_account_is_refused_in_a_text() -> None:
    texts = [form.format(leak) for leak in LEAKS for form in ("{}", "see {}.", "({})")]
    found = findings(written(changed({"scope.notExamined": texts})))
    assert {f.code for f in found} == {REDACTION}
    assert fields(found) == [f"scope.notExamined[{n}]" for n in range(len(texts))]
    assert not any(leak in f.model_dump_json() for f in found for leak in LEAKS)
    assert findings(written(changed({"scope.notExamined": HARMLESS}))) == []


def test_redaction_reads_values_keys_and_comments() -> None:
    line = TEXT[: TEXT.index("made-up-page:")].count("\n") + 1
    cases = [  # (text, its replacement, the field)
        ('"Made-up page"', '"12345678\\\n      9012"', "sources.<key>.title"),
        ('"Made-up page"', '"\\u0031\\u003234\\x35678-9012"', "sources.<key>.title"),
        ('"Made-up page"', '"x@123456789012:y"', "sources.<key>.title"),
        ('"customer:made-up-export"', '"customer:1234-5678-9012"', "sources.<key>.ref"),
        ('"https://example.com/made-up"', '"https://example.com/10.0.0.5"', "sources.<key>.ref"),
        ("callList: null", 'callList: "x.ec2.amazonaws.com"', "scope.callList"),
        ('label: "account-1"', 'label: "a1234-5678-9012-1"', "scope.accounts[0].label"),
        ("reportId: ", 'reportId: "1234-5678-9012" # ', "meta.reportId"),
        ("  mode: ", "  vpc-1a2b3c4d: 1\n  mode: ", "meta.<key>"),
        ("made-up-tool-limit", "vpc-1a2b3c4d", "differences.<key>"),
        ("made-up-policy", "1234-5678-9012", "sources.<key>"),
    ]
    for old, new, field in cases:
        found = [f for f in findings(TEXT.replace(old, new)) if fields([f]) == [field]]
        assert [f.code for f in found] == [REDACTION], (old, new)
    for comment in ("# 123456789012", "#x 1234-5678-9012", "# me@example.com"):
        inside = TEXT.replace("  made-up-page:", f"  made-up-page: {comment}", 1)
        for text, place in ((inside, line), (f"{TEXT}{comment}\n", TEXT.count("\n") + 1)):
            [hit] = findings(text)
            assert (hit.code, fields([hit])) == (REDACTION, [None])
            assert comment.split()[1] not in hit.model_dump_json()
            assert hit.location is not None and hit.location.line == place
        [hit] = findings(TEXT.replace("\n", "\r\n") + comment)
        assert hit.location is not None and hit.location.line == TEXT.count("\n") + 1


def test_redaction_reads_a_file_of_the_wrong_shape() -> None:
    text = TEXT.replace('  mode: "manual"\n', "", 1).replace("Made-up page", "10.0.0.5")
    assert {f.code for f in findings(text)} == {"INPUT-SCHEMA-001", REDACTION}


def test_a_number_and_a_digest_are_no_identifier() -> None:
    numbers: Change = {
        "inventory.items[0].dataVolume.objectCount": 123456789012,
        "cost.source.rows[0].monthly.amount": "123456789012",
        "sources.made-up-page.ref": "boto/botocore@123456789012:data/x.json",
    }
    assert findings(written(changed(numbers))) == []
    leak: Change = {"sources.made-up-page.ref": "boto/botocore@1.43.127:data/123456789012/x.json"}
    assert [f.code for f in findings(written(changed(leak)))] == [REDACTION]
    digests = [hashlib.sha256(str(n).encode()).hexdigest() for n in range(1000)]
    test = data()["evidence"]["tests"][0]
    tests = [
        {**test, "id": f"t-{n}", "manifests": {"source": x, "target": x, "objectCount": 1},
         "logEntries": [x]}
        for n, x in enumerate(digests)
    ]  # fmt: skip
    change: Change = {"evidence.tests": tests, "evidence.requirements": []}
    assert findings(written(changed(change))) == []


def test_a_finding_points_at_the_place_before_sorting() -> None:
    text = FIXTURE.read_text(encoding="utf-8")
    first, last = text.index('  - id: "gap-001"'), text.index('  - id: "gap-003"')
    end = text.index("dataAndState:")
    moved = text[:first] + text[last:end] + text[first:last] + text[end:]
    old = 'items: ["inv-003"]\n    covers: ["encryption"'
    moved = moved.replace(old, old.replace('"]', '", "x"]', 1))
    _, [found], _ = check_readiness(moved, "r.yaml")
    assert fields([found]) == ["gaps[7].items[1]"]
    assert found.location is not None
    assert found.location.line == moved[: moved.index('"x"]')].count("\n") + 1
