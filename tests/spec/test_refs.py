"""References: their syntax and the rules of one file (plan Z1.3.3, D1, D2, D5, D10).

The syntax has three forms; the schema pattern takes a superset of the validator, and the
cases only the schema takes are named (review r1, condition 1). The rules of one file
decide the whole of ``component.…`` and the source stage of ``stage.…``; each reference
gives one finding at most, at ``spec.components[i].network.ref`` with its line, and no
message repeats a value of the file (conditions 6, 9 and 10).
"""

import dataclasses
import re
from dataclasses import dataclass

import pytest
from pydantic import ValidationError

from infra.domain.results import Finding
from infra.domain.spec import rules
from infra.domain.spec.check import COMPONENT_HINTS, check_stack_text
from infra.domain.spec.components import Postgres
from infra.domain.spec.models import FIELD_NAMES
from infra.domain.spec.refs import (
    OUTPUT_MAX,
    REF_FORMAT,
    REF_SCHEMA_PATTERN,
    Ref,
    RefField,
    RefTarget,
    parse_ref,
)
from infra.domain.tenancy.ids import ID_MAX, STAGE_MAX
from spec.spec_repo import DATA_SHOWN, DATA_TEXT, SHOWN, TEXT, edit
from spec.test_components import POSTGRES

REF_PATH = "spec.components[0].network.ref"
REF_LINE = 19  # the line of network in the data stage of the fixture repository
FIXTURE_REF = "stage.net.main.privateNetwork"
SCHEMA = re.compile(REF_SCHEMA_PATTERN)

# --- syntax --------------------------------------------------------------------------------

VALID = [
    "component.main.privateNetwork",
    "stage.net.main.privateNetwork",
    "project.bootstrap.main.privateNetwork",
    "component.a1.ab",
    "stage." + "s" * STAGE_MAX + "." + "c" * ID_MAX + "." + "o" * OUTPUT_MAX,
    "stage.bootstrap-dev.main.privateNetwork",  # the form; the rule refuses the stage
    "component.stage.privateNetwork",  # a component may be named like a keyword
    "component.component.privateNetwork",
]
# The schema has no lookahead: '--' and the device names Windows reserves stay with the
# validator (condition 1).
SCHEMA_ONLY = [
    "component.a--b.privateNetwork",
    "component.con.privateNetwork",
    "stage.net--x.main.privateNetwork",
    "stage.lpt1.main.privateNetwork",
    "project.bootstrap.nul.privateNetwork",
]
INVALID = [
    "",
    "main",
    "component.main",
    "component.main.privateNetwork.x",
    "stage.net.main",
    "stage.net.main.privateNetwork.x",
    "env.dev.net.main.privateNetwork",
    "project.net.main.privateNetwork",
    "project.bootstrap-dev.main.privateNetwork",
    "stage.Net.main.privateNetwork",
    "component.Main.privateNetwork",
    "component.a.privateNetwork",  # a segment of one character
    "component.main.p",
    "component.main-.privateNetwork",
    "component.main.PrivateNetwork",
    "component.main.private-network",
    "component.main.private_network",
    "component.main.1network",
    "component.main.privateNetwork.",
    ".component.main.privateNetwork",
    "component..privateNetwork",
    "component.main.private Network",
    " component.main.privateNetwork",
    "component.main.privateNetwork\n",
    "${var.x}",
    "component.main.${x}",
    "%{x}",
    'component.main."x"',
    "stage." + "s" * (STAGE_MAX + 1) + ".main.privateNetwork",
    "component." + "c" * (ID_MAX + 1) + ".privateNetwork",
    "component.main." + "o" * (OUTPUT_MAX + 1),
    "component.main.priv" + chr(0x430) + "teNetwork",  # a Cyrillic letter
    "component.ma" + chr(0xFF49) + "n.privateNetwork",  # a full-width letter
]


@pytest.mark.parametrize("text", VALID)
def test_valid_references(text: str) -> None:
    assert Ref.model_validate({"ref": text}).ref == text
    assert SCHEMA.fullmatch(text)


@pytest.mark.parametrize("text", SCHEMA_ONLY)
def test_references_only_the_schema_takes(text: str) -> None:
    assert SCHEMA.fullmatch(text)
    with pytest.raises(ValidationError) as caught:
        Ref.model_validate({"ref": text})
    (error,) = caught.value.errors()
    message = str(error["msg"])
    assert message.startswith("Value error, the ")
    assert "--" in message or "Windows" in message


@pytest.mark.parametrize("text", INVALID)
def test_invalid_references(text: str) -> None:
    assert not SCHEMA.fullmatch(text)
    with pytest.raises(ValidationError) as caught:
        Ref.model_validate({"ref": text})
    (error,) = caught.value.errors()
    assert error["msg"] == f"Value error, {REF_FORMAT}"


def test_the_schema_pattern_is_anchored_ascii() -> None:
    assert REF_SCHEMA_PATTERN.startswith("^(?:")
    assert REF_SCHEMA_PATTERN.endswith(")$")
    assert not re.search(r"\\[dwsDWS]", REF_SCHEMA_PATTERN)
    assert REF_SCHEMA_PATTERN.isascii()
    inner = REF_SCHEMA_PATTERN[1:-1]  # braces stay: they are quantifiers
    for character in "$%\"' ":
        assert character not in inner


@pytest.mark.parametrize(
    ("text", "target"),
    [
        ("component.main.privateNetwork", RefTarget("component", None, "main", "privateNetwork")),
        ("stage.net.main.privateNetwork", RefTarget("stage", "net", "main", "privateNetwork")),
        (
            "project.bootstrap.alerts.topicArn",
            RefTarget("project", "bootstrap", "alerts", "topicArn"),
        ),
    ],
)
def test_parse_ref(text: str, target: RefTarget) -> None:
    assert parse_ref(text) == target


def test_parse_ref_refuses_what_the_model_refuses() -> None:
    with pytest.raises(ValueError, match="passed the model"):
        parse_ref("env.dev.net.main.privateNetwork")


# --- the field network of postgres (D2) -----------------------------------------------------


def _errors(data: object) -> list[tuple[tuple[int | str, ...], str]]:
    with pytest.raises(ValidationError) as caught:
        Postgres.model_validate(data)
    return [(tuple(e["loc"]), str(e["type"])) for e in caught.value.errors()]


@pytest.mark.parametrize(
    ("value", "error"),
    [
        (None, "model_type"),
        ("stage.net.main.privateNetwork", "model_type"),
        (["component.main.privateNetwork"], "model_type"),
        ({}, "missing"),
        ({"ref": "component.main.privateNetwork", "extra": 1}, "extra_forbidden"),
        ({"ref": 1}, "string_type"),
    ],
)
def test_the_network_field(value: object, error: str) -> None:
    found = _errors({**POSTGRES, "network": value})
    assert [kind for _, kind in found] == [error]
    assert found[0][0][0] == "network"


def test_the_network_is_required() -> None:
    data = {k: v for k, v in POSTGRES.items() if k != "network"}
    assert _errors(data) == [(("network",), "missing")]


@dataclass(frozen=True)
class Bad:
    ref: str
    message: str  # a part of the message
    value: str | None = None  # a value of the file the message must not contain


SCHEMA_CASES: dict[str, Bad] = {
    "no output": Bad("stage.net.main", "must be component.<component>.<output>"),
    "another environment": Bad("env.prod.net.main.privateNetwork", "must be component."),
    "uppercase stage": Bad("stage.Zqnet.main.privateNetwork", "must be component.", "Zqnet"),
    "one character": Bad("component.z.privateNetwork", "must be component."),
    "interpolation": Bad("${zqvar}", "must be component.", "zqvar"),
    "space": Bad("component.main.zq Out", "must be component.", "zq Out"),
    "trailing dot": Bad("component.main.privateNetwork.", "must be component."),
    "dash in the output": Bad("component.main.zq-out", "must be component.", "zq-out"),
    "reserved name": Bad("component.con.privateNetwork", "Windows reserves"),
    "double dash": Bad("stage.zq--net.main.privateNetwork", "must not contain '--'", "zq--net"),
}


@pytest.mark.parametrize("case", sorted(SCHEMA_CASES))
def test_an_invalid_reference_in_the_file(case: str) -> None:
    bad = SCHEMA_CASES[case]
    text = edit((FIXTURE_REF, bad.ref), text=DATA_TEXT)
    stack, findings, _ = check_stack_text(text, DATA_SHOWN)
    assert stack is None
    (finding,) = findings
    assert finding.code == "INPUT-SCHEMA-001"
    assert finding.location is not None
    assert (finding.location.field, finding.location.line) == (REF_PATH, REF_LINE)
    assert bad.message in finding.message
    if bad.value is not None:
        assert bad.value not in finding.message


def test_a_reference_as_text_asks_for_a_mapping() -> None:
    text = edit((f'{{ref: "{FIXTURE_REF}"}}', f'"{FIXTURE_REF}"'), text=DATA_TEXT)
    _, findings, _ = check_stack_text(text, DATA_SHOWN)
    assert [(f.code, f.message) for f in findings] == [("INPUT-SCHEMA-001", "Must be a mapping.")]
    assert findings[0].location is not None
    assert findings[0].location.field == "spec.components[0].network"


def test_a_postgres_without_network() -> None:
    text = edit((f'      network: {{ref: "{FIXTURE_REF}"}}\n', ""), text=DATA_TEXT)
    _, findings, _ = check_stack_text(text, DATA_SHOWN)
    assert [(f.code, f.location.field if f.location else None) for f in findings] == [
        ("INPUT-SCHEMA-001", "spec.components[0].network")
    ]
    assert findings[0].message == "This field is required."


# --- hints for fields of the network of one platform (D10; condition 11) -------------------

NETWORK_HINTS = sorted(key for key, text in COMPONENT_HINTS.items() if "network" in text)


def test_no_hint_names_a_field_of_the_format() -> None:
    assert set(COMPONENT_HINTS) & FIELD_NAMES == set()
    assert {"subnetIds", "vpcSecurityGroupIds", "publiclyAccessible"} <= set(COMPONENT_HINTS)


@pytest.mark.parametrize("key", NETWORK_HINTS)
def test_a_network_hint_in_every_type_of_component(key: str) -> None:
    """The same text in a postgres, a bucket and a network, true in each."""
    database = edit(("      version:", f"      {key}: true\n      version:"), text=DATA_TEXT)
    bucket = DATA_TEXT + f"      {key}: true\n"
    network = TEXT + f"      {key}: true\n"
    for text, shown in ((database, DATA_SHOWN), (bucket, DATA_SHOWN), (network, SHOWN)):
        _, findings, _ = check_stack_text(text, shown)
        (finding,) = findings
        assert finding.message == COMPONENT_HINTS[key]


def test_the_hint_inside_the_reference() -> None:
    text = edit(
        (f'{{ref: "{FIXTURE_REF}"}}', f'{{ref: "{FIXTURE_REF}", subnetIds: 1}}'), text=DATA_TEXT
    )
    _, findings, _ = check_stack_text(text, DATA_SHOWN)
    (finding,) = findings
    assert finding.message == COMPONENT_HINTS["subnetIds"]


# --- rules of one file (D5) ------------------------------------------------------------------

# The data stage with a network of its own, after the bucket.
OWN_NETWORK = (
    '    - type: "network"\n      name: "main"\n      cidr: "10.0.0.0/20"\n      egress: "none"\n'
)


def _with(ref: str, *, depends: str = '["net"]', extra: str = OWN_NETWORK) -> str:
    text = edit((FIXTURE_REF, ref), ('dependsOn: ["net"]', f"dependsOn: {depends}"), text=DATA_TEXT)
    return text + extra


def _ref_findings(text: str) -> list[Finding]:
    stack, findings, _ = check_stack_text(text, DATA_SHOWN)
    assert stack is not None, findings
    return [f for f in findings if f.code.startswith("SPEC-REF-")]


HITS: dict[str, tuple[str, str, str]] = {
    # name: (ref, code, part of the message)
    "no component": ("component.zqcomp.privateNetwork", rules.REF_COMPONENT, "no component"),
    "no output": ("component.main.zqOut", rules.REF_OUTPUT, "has the outputs privateNetwork"),
    "no output of postgres": ("component.db.zqOut", rules.REF_TARGET, "network takes"),
    "a bucket": ("component.assets.privateNetwork", rules.REF_TARGET, "network takes"),
    "the database itself": ("component.db.privateNetwork", rules.REF_TARGET, "network takes"),
    "project.bootstrap": ("project.bootstrap.zqcomp.privateNetwork", rules.REF_TARGET, "takes"),
    "the own stage": ("stage.data.main.privateNetwork", rules.REF_STAGE, "own stage"),
    "a bootstrap stage": ("stage.bootstrap-dev.main.privateNetwork", rules.REF_STAGE, "bootstrap"),
    "outside dependsOn": ("stage.zqstage.main.privateNetwork", rules.REF_STAGE, "dependsOn"),
}


@pytest.mark.parametrize("case", sorted(HITS))
def test_a_reference_rule_hits(case: str) -> None:
    ref, code, message = HITS[case]
    found = _ref_findings(_with(ref))
    assert [(f.code, f.location.field if f.location else None) for f in found] == [(code, REF_PATH)]
    (finding,) = found
    assert finding.location is not None
    assert finding.location.line == REF_LINE
    assert message in finding.message
    for value in ("zqcomp", "zqOut", "zqstage", "assets"):
        assert value not in finding.message


@pytest.mark.parametrize(
    "ref",
    [
        "component.main.privateNetwork",
        "stage.net.main.privateNetwork",
        "stage.net.zqcomp.privateNetwork",  # the other stage is the environment's rule
        "stage.net.main.zqOut",
    ],
)
def test_a_reference_rule_misses(ref: str) -> None:
    assert _ref_findings(_with(ref)) == []


def test_the_fixtures_have_no_findings() -> None:
    for text, shown in ((DATA_TEXT, DATA_SHOWN), (TEXT, SHOWN)):
        stack, findings, _ = check_stack_text(text, shown)
        assert stack is not None
        assert findings == []


def test_the_first_component_of_a_repeated_name_counts() -> None:
    """D6: with SPEC-COMPONENT-001, the reference resolves to the first of the name."""
    bucket_main = '    - type: "bucket"\n      name: "main"\n' + (
        "      versioning: true\n      lifecycle:\n        expireAfterDays: null\n"
        "        noncurrentExpireAfterDays: null\n"
    )
    first_network = _with("component.main.privateNetwork", extra=OWN_NETWORK + bucket_main)
    assert _ref_findings(first_network) == []
    first_bucket = _with("component.main.privateNetwork", extra=bucket_main + OWN_NETWORK)
    assert [f.code for f in _ref_findings(first_bucket)] == [rules.REF_TARGET]


def test_a_bootstrap_entry_and_its_reference() -> None:
    """dependsOn with a bootstrap stage is SPEC-DEPENDS-001; the reference is SPEC-REF-004."""
    text = _with("stage.bootstrap-dev.main.privateNetwork", depends='["net", "bootstrap-dev"]')
    _, findings, _ = check_stack_text(text, DATA_SHOWN)
    assert sorted(f.code for f in findings) == [rules.DEPENDS, rules.REF_STAGE]


def test_the_stage_of_the_directory_is_the_own_stage() -> None:
    """A reference to the directory's stage is the own stage even when the metadata differ
    (condition 4); the metadata give SPEC-CONTEXT-001."""
    text = edit(('stage: "data"', 'stage: "other"'), text=_with("stage.data.main.privateNetwork"))
    _, findings, _ = check_stack_text(text, DATA_SHOWN)
    assert sorted(f.code for f in findings) == [rules.CONTEXT, rules.REF_STAGE]


def test_the_name_of_a_component_never_shows() -> None:
    """Condition 9: the field path ends with network.ref, without the component's name."""
    text = edit(('name: "db"', 'name: "zqdb"'), text=_with("component.zqnone.privateNetwork"))
    (finding,) = _ref_findings(text)
    assert finding.location is not None
    assert finding.location.field == REF_PATH
    assert "zq" not in finding.message


def test_an_output_of_the_catalogue_the_field_does_not_take() -> None:
    """Step 7 of the order (condition 6): no field of the model reaches it yet, so a
    stand-in field that takes another output of a network."""
    stack, _, _ = check_stack_text(_with("component.main.privateNetwork"), DATA_SHOWN)
    assert stack is not None
    (ref,) = rules.stack_refs(stack)
    other = RefField(
        sources=frozenset({"component"}),
        accepts=frozenset({("network", "zqOther")}),
        same_place=True,
    )
    stand_in = dataclasses.replace(ref, field=other)
    assert rules.ref_target_problem(stand_in, stack) == (rules.REF_TARGET, other.takes("network"))
    assert rules.ref_target_problem(ref, stack) is None
