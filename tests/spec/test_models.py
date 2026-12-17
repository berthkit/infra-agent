"""Valid and invalid envelopes (plan Z1.3.1, acceptance criterion; proof 1).

Every invalid envelope gives its code, field path, line and column, and a message without
the value from the file.
"""

from dataclasses import dataclass
from typing import get_args

import pytest

import infra
from infra.domain.blueprints.params import SPEC_VARIANTS
from infra.domain.catalog.models import PLATFORMS
from infra.domain.spec import rules
from infra.domain.spec.canonical import spec_hash
from infra.domain.spec.check import check_stack_text, stack_findings
from infra.domain.spec.models import (
    FIELD_NAMES,
    AwsStackSpec,
    ScalewayStackSpec,
    Stack,
    StackSpec,
)
from spec.spec_repo import (
    DATA_SHOWN,
    DATA_TEXT,
    END,
    SHOWN,
    TEXT,
    TODAY,
    catalogs,
    check,
    edit,
    load,
    tenancy,
)


def test_the_fixture_spec_loads() -> None:
    stack = load()
    assert (stack.metadata.stage, stack.spec.cloud, stack.spec.data_class) == (
        "net",
        "aws",
        "internal",
    )
    assert stack.spec.depends_on == ()


@pytest.mark.parametrize("data_class", ["internal", "personal"])
def test_both_data_classes_load(data_class: str) -> None:
    stack = load(edit(('dataClass: "internal"', f'dataClass: "{data_class}"')))
    assert stack.spec.data_class == data_class


def test_depends_on_given_and_empty() -> None:
    given = load(TEXT + '  dependsOn: ["db", "dns"]\n')
    assert given.spec.depends_on == ("db", "dns")
    assert load(TEXT + "  dependsOn: []\n").spec.depends_on == ()


def test_a_stage_of_30_characters_loads() -> None:
    stage = "s" * 30
    text = edit(('stage: "net"', f'stage: "{stage}"'))
    shown = f"projects/shop/envs/dev/stages/{stage}/spec.yaml"
    assert load(text, shown).metadata.stage == stage


NETWORK = {"type": "network", "name": "main", "cidr": "10.0.0.0/20", "egress": "nat"}


def test_validation_by_alias_only() -> None:
    data = {
        "apiVersion": "infra/v0",
        "kind": "Stack",
        "metadata": {
            "client": "acme",
            "project": "shop",
            "environment": "dev",
            "stage": "net",
            "owner": "platform-team",
        },
        "spec": {
            "cloud": "aws",
            "region": "eu-west-1",
            "dataClass": "internal",
            "components": [NETWORK],
        },
    }
    assert Stack.model_validate(data).api_version == "infra/v0"
    data["spec"] = {
        "cloud": "aws",
        "region": "eu-west-1",
        "data_class": "internal",
        "components": [NETWORK],
    }
    with pytest.raises(ValueError, match="Extra inputs are not permitted"):
        Stack.model_validate(data)


def _without(*keys: str) -> str:
    """The fixture without the lines that start with these keys (after the indent)."""
    lines = TEXT.splitlines(keepends=True)
    return "".join(line for line in lines if line.strip().split(":")[0] not in keys)


def _without_block(key: str) -> str:
    lines = TEXT.splitlines(keepends=True)
    start = lines.index(f"{key}:\n")
    end = start + 1
    while end < len(lines) and lines[end].startswith("  "):
        end += 1
    return "".join(lines[:start] + lines[end:])


@dataclass(frozen=True)
class Bad:
    text: str
    field: str | None
    line: int | None
    message: str | None = None  # a part of the message, when it matters
    value: str | None = None  # a value from the file that the message must not contain


BUDGET = "spec.yaml has no budget"
OTHER_CLOUDS = "Other clouds are not supported in this version (ADR-027)"
# Plan Z1.3.7, D9: routes are in project.yaml, in both variants of spec.
ROUTES = "routes are in project.yaml"
MONITORING = "  monitoring: {routes: [{type: email, address: ops@example.com}]}\n"
CASES: dict[str, Bad] = {
    "monitoring at the top": Bad(TEXT + MONITORING[2:], "monitoring", END, ROUTES, "example"),
    "monitoring in spec": Bad(TEXT + MONITORING, "spec.monitoring", END, ROUTES, "example"),
    "monitoring in a scaleway spec": Bad(
        edit(('"aws"', '"scaleway"'), ('"eu-west-1"', '"fr-par"'), text=TEXT + MONITORING),
        "spec.monitoring",
        END,
        ROUTES,
        "example",
    ),
    "apiVersion": Bad(edit(('"infra/v0"', '"infra/v1"')), "apiVersion", 2, "'infra/v0'", "v1"),
    "kind": Bad(edit(('"Stack"', '"Stak"')), "kind", 3, "'Stack'", "Stak"),
    "missing apiVersion": Bad(_without("apiVersion"), "apiVersion", None, "required"),
    "missing kind": Bad(_without("kind"), "kind", None, "required"),
    "missing metadata": Bad(_without_block("metadata"), "metadata", None, "required"),
    "missing spec": Bad(_without_block("spec"), "spec", None, "required"),
    "missing client": Bad(_without("client"), "metadata.client", 4, "required"),
    "missing project": Bad(_without("project"), "metadata.project", 4, "required"),
    "missing environment": Bad(_without("environment"), "metadata.environment", 4, "required"),
    "missing stage": Bad(_without("stage"), "metadata.stage", 4, "required"),
    "missing owner": Bad(_without("owner"), "metadata.owner", 4, "required"),
    "missing cloud": Bad(_without("cloud"), "spec.cloud", 10, "cloud selects the platform"),
    "missing region": Bad(_without("region"), "spec.region", 10, "required"),
    "missing dataClass": Bad(_without("dataClass"), "spec.dataClass", 10, "required"),
    # A key outside the format that is no identifier is never shown (review r1, note 5).
    "depends_on": Bad(TEXT + '  depends_on: ["db"]\n', "spec.<key>", END, "Unknown field"),
    "name": Bad(edit(("  owner:", '  name: "shop-net"\n  owner:')), "metadata.name", 9),
    "budget at the top": Bad(TEXT + "budget: 100\n", "budget", END, BUDGET),
    "budget in metadata": Bad(edit(("  owner:", "  budget: 100\n  owner:")), "metadata.budget", 9),
    "budget in spec": Bad(TEXT + "  budget: 100\n", "spec.budget", END, BUDGET),
    "cloud gcp": Bad(edit(('"aws"', '"gcp"')), "spec.cloud", 11, OTHER_CLOUDS, "gcp"),
    # Plan Z1.2.8c: the region's form is of the stage's platform, at spec.region.
    "scaleway with an AWS region": Bad(
        edit(('"aws"', '"scaleway"')), "spec.region", 12, "Scaleway region", "eu-west-1"
    ),
    "aws with a Scaleway region": Bad(
        edit(('"eu-west-1"', '"fr-par"')), "spec.region", 12, "AWS region", "fr-par"
    ),
    "region outside partitions": Bad(
        edit(('"eu-west-1"', '"xx-west-1"')), "spec.region", 12, "AWS region", "xx-west-1"
    ),
    "dataClass": Bad(
        edit(('"internal"', '"secret"')), "spec.dataClass", 13, "'internal' or 'personal'", "secret"
    ),
    "number as text": Bad(edit(('"platform-team"', "9876")), "metadata.owner", 9, "quotes", "9876"),
    "uppercase": Bad(edit(('"net"', '"Net"')), "metadata.stage", 8, "lowercase", "Net"),
    "double dash": Bad(edit(('"net"', '"n--t"')), "metadata.stage", 8, "'--'", "n--t"),
    "too short": Bad(edit(('"acme"', '"a"')), "metadata.client", 5, "2 to 20"),
    "too long": Bad(
        edit(('"net"', '"' + "s" * 31 + '"')), "metadata.stage", 8, "2 to 30", "s" * 31
    ),
    "owner too long": Bad(
        edit(('"platform-team"', '"' + "o" * 64 + '"')), "metadata.owner", 9, "2 to 63", "o" * 64
    ),
    "duplicate dependsOn": Bad(
        TEXT + '  dependsOn: ["dbase", "dbase"]\n', "spec.dependsOn", END, "twice", "dbase"
    ),
}


EU_TEXT = edit(('"aws"', '"scaleway"'), ('"eu-west-1"', '"fr-par"'))


def test_a_stage_of_the_eu_provider_is_a_model() -> None:
    """Plan Z1.2.8c, D1: the variant scaleway with the fields of AWS's in the same order."""
    stack, findings, _ = check(EU_TEXT)
    assert findings == []
    assert stack is not None
    assert type(stack.spec) is ScalewayStackSpec
    assert (stack.spec.cloud, stack.spec.region, stack.spec.data_class) == (
        "scaleway",
        "fr-par",
        "internal",
    )
    assert list(ScalewayStackSpec.model_fields) == list(AwsStackSpec.model_fields)
    assert stack.spec.components == load().spec.components


def test_an_unknown_cloud_lists_both_platforms() -> None:
    """F6: the expected tags come from the union; no value from the file."""
    _, findings, _ = check(edit(('"aws"', '"gcp"')))
    (finding,) = findings
    assert "'aws', 'scaleway'" in finding.message
    assert OTHER_CLOUDS in finding.message


def test_the_tags_of_spec_are_the_platforms_of_the_catalogues() -> None:
    """D7 (deferral of plan Z1.3.4, assumption 1): a value of spec.cloud is the key of its
    platform in the catalogue model and the platform of a catalogue in the package."""
    union, *_ = get_args(StackSpec)
    tags = [get_args(m.model_fields["cloud"].annotation)[0] for m in get_args(union)]
    assert tags == list(PLATFORMS) == [c.platform for c in catalogs().values()]
    assert list(SPEC_VARIANTS) == tags
    # Deferral of Z1.3.4b (2): every platform has its title in messages, so none is a
    # RuntimeError at validation.
    assert set(rules._CLOUD_TITLES) == set(PLATFORMS)


def test_the_field_names_hold_both_variants() -> None:
    for model in (AwsStackSpec, ScalewayStackSpec):
        assert {info.alias or name for name, info in model.model_fields.items()} <= FIELD_NAMES


@pytest.mark.parametrize("case", sorted(CASES))
def test_an_invalid_envelope(case: str) -> None:
    bad = CASES[case]
    stack, findings, _ = check(bad.text)
    assert stack is None
    assert [f.code for f in findings] == ["INPUT-SCHEMA-001"], findings
    (finding,) = findings
    assert finding.source == "spec"
    assert finding.location is not None
    assert finding.location.field == bad.field
    assert finding.location.line == bad.line
    assert (finding.location.column is None) == (bad.line is None)
    if bad.message is not None:
        assert bad.message in finding.message
    if case.startswith("budget"):
        assert BUDGET in finding.message
    if bad.value is not None:
        assert bad.value not in finding.message
        assert bad.value not in (finding.location.field or "")


# --- metadata.blueprint (plan Z1.3.10, D2; decision P6 of 2026-11-26) ---------------------

ORIGIN = '  owner: "platform-team"\n  blueprint:\n    name: "{}"\n    version: "{}"\n'


def with_origin(name: str = "data", version: str = "0.1.0", text: str = TEXT) -> str:
    return edit(('  owner: "platform-team"\n', ORIGIN.format(name, version)), text=text)


@pytest.mark.parametrize(
    "version", ["0.1.0", "0.1.0.dev0", "1.2.3", "1.0.0rc1", "1.0.0a2", "1.0.0.post1", "10.20.30"]
)
def test_a_release_of_infra_is_a_version(version: str) -> None:
    origin = load(with_origin(version=version)).metadata.blueprint
    assert origin is not None
    assert (origin.name, origin.version) == ("data", version)


@pytest.mark.parametrize(
    "version",
    [
        "1!1.0.0",
        "1.0.0+local",
        "v1.0.0",
        "1.0",
        "1.0.0.0",
        "01.0.0",
        "",
        "1.0.0\n",  # a YAML escape: the value ends with a newline
        "1.0.0 ",
        "1.0.0-rc1",
        "1." + "1" * 40 + ".0",
    ],
)
def test_other_text_is_not_a_version(version: str) -> None:
    stack, findings, _ = check(with_origin(version=version))
    assert stack is None
    assert [(f.code, f.location.field if f.location else None) for f in findings] == [
        ("INPUT-SCHEMA-001", "metadata.blueprint.version")
    ]
    assert "release of infra" in findings[0].message


def test_the_running_version_of_infra_is_a_version() -> None:
    """Review r2 of the plan, condition 14: a release outside the pattern fails CI first."""
    assert load(with_origin(version=infra.__version__)).metadata.blueprint is not None


@pytest.mark.parametrize(
    ("old", "new", "field"),
    [
        ('    version: "0.1.0"\n', '    version: "0.1.0"\n    commit: "abc"\n', "commit"),
        ('    version: "0.1.0"\n', "", "version"),
        ('    name: "data"\n', '    name: "Data"\n', "name"),
    ],
)
def test_the_origin_is_closed_and_complete(old: str, new: str, field: str) -> None:
    stack, findings, _ = check(edit((old, new), text=with_origin()))
    assert stack is None
    assert [(f.code, f.location.field if f.location else None) for f in findings] == [
        ("INPUT-SCHEMA-001", f"metadata.blueprint.{field}")
    ]


def test_the_origin_counts_in_the_hash_and_its_absence_does_not() -> None:
    plain = load()
    assert spec_hash(load(with_origin())) != spec_hash(plain)
    assert spec_hash(load(with_origin(version="0.2.0"))) != spec_hash(load(with_origin()))
    assert spec_hash(load(edit(("  owner:", "  blueprint: null\n  owner:")))) == spec_hash(plain)


def _codes(text: str, shown: str) -> list[tuple[str, str | None]]:
    checked = check_stack_text(text, shown)
    found = stack_findings(checked, tenancy(), catalogs(), today=TODAY)
    return sorted((f.code, f.location.field if f.location else None) for f in found)


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        (TEXT, SHOWN),
        (DATA_TEXT, DATA_SHOWN),
        (edit(("storageGb: 20", "storageGb: 10"), text=DATA_TEXT), DATA_SHOWN),
        (edit(('"eu-west-1"', '"us-east-1"'), ('"internal"', '"personal"')), SHOWN),
    ],
)
def test_the_origin_changes_no_finding(text: str, shown: str) -> None:
    """P6: data from a human's file that no rule reads; also with findings in the file."""
    for name, version in (("data", "0.1.0"), ("web-app", "9.9.9.dev1")):
        assert _codes(with_origin(name, version, text), shown) == _codes(text, shown)
