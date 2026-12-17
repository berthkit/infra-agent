"""Components of spec.yaml: network, postgres, bucket (plan Z1.3.2; acceptance criterion).

Each type has a valid file in the fixture repository (stages/net, stages/data) and invalid
edits of it, each with its code, field path, line and a message without the value from the
file. Then the strict types, the CIDR, storageGb, the rule SPEC-COMPONENT-001, the hints for
known fields that components do not have, and the absence of defaults.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from infra.cli.exit_codes import exit_code_for
from infra.domain.results import Failed
from infra.domain.spec import components as c
from infra.domain.spec import rules
from infra.domain.spec.check import COMPONENT_HINTS, check_stack_text, stack_in
from infra.domain.spec.components import Bucket, Network, Postgres
from infra.domain.spec.models import FIELD_NAMES, Stack
from spec.spec_repo import (
    DATA_SHOWN,
    DATA_TEXT,
    END,
    SHOWN,
    TEXT,
    TODAY,
    catalogs,
    edit,
    load,
    tenancy,
)

DATA_END = DATA_TEXT.count("\n") + 1
WHOLE = "Must be a whole number, without quotes."
BOOL = "Must be true or false, without quotes."
REQUIRED = "This field is required."


def test_the_valid_files_load() -> None:
    """The acceptance criterion's valid file of each type, without findings."""
    net = load()
    (network,) = net.spec.components
    assert isinstance(network, Network)
    assert (network.name, network.cidr, network.egress) == ("main", "10.0.0.0/20", "nat")
    data = load(DATA_TEXT, DATA_SHOWN)
    db, assets = data.spec.components
    assert isinstance(db, Postgres)
    assert isinstance(assets, Bucket)
    assert (db.version, db.size, db.storage_gb, db.high_availability) == ("16", "small", 20, False)
    assert db.backup.retention_days == 7
    assert db.network.ref == "stage.net.main.privateNetwork"
    assert (assets.versioning, assets.lifecycle.expire_after_days) == (True, None)
    assert assets.lifecycle.noncurrent_expire_after_days == 90
    assert data.spec.depends_on == ("net",)


@dataclass(frozen=True)
class Bad:
    text: str
    field: str | None
    line: int | None
    message: str  # a part of the message
    value: str | None = None  # a value from the file that the message must not contain
    shown: str = SHOWN


def _net(*changes: tuple[str, str]) -> str:
    return edit(*changes, text=TEXT)


def _data(*changes: tuple[str, str]) -> str:
    return edit(*changes, text=DATA_TEXT)


NET = "spec.components[0]"
DB = "spec.components[0]"
BKT = "spec.components[1]"
# At least five invalid edits per type (acceptance criterion), more where the type has
# more fields.
NETWORK_CASES: dict[str, Bad] = {
    "host bits": Bad(
        _net(("10.0.0.0/20", "10.0.0.1/20")), f"{NET}.cidr", 18, c.CIDR_HOST_BITS, "10.0.0.1"
    ),
    "public block": Bad(
        _net(("10.0.0.0/20", "8.8.8.0/24")), f"{NET}.cidr", 18, c.CIDR_PRIVATE, "8.8.8.0"
    ),
    "prefix /25": Bad(_net(("10.0.0.0/20", "10.0.0.0/25")), f"{NET}.cidr", 18, c.CIDR_PREFIX),
    "leading zero": Bad(_net(("10.0.0.0/20", "010.0.0.0/20")), f"{NET}.cidr", 18, c.CIDR_FORM),
    "cidr as a number": Bad(_net(('"10.0.0.0/20"', "10")), f"{NET}.cidr", 18, "quotes"),
    "egress": Bad(_net(('"nat"', '"gateway"')), f"{NET}.egress", 19, "'nat' or 'none'", "gateway"),
    "missing egress": Bad(_net(('      egress: "nat"\n', "")), f"{NET}.egress", 16, REQUIRED),
    "unknown type": Bad(
        _net(('"network"', '"vpc"')), f"{NET}.type", 16, "'network', 'postgres', 'bucket'", "vpc"
    ),
    "missing type": Bad(
        _net(('    - type: "network"\n      name: "main"', '    - name: "main"')),
        f"{NET}.type",
        16,
        "type selects the kind of component",
    ),
    "uppercase name": Bad(_net(('"main"', '"Main"')), f"{NET}.name", 17, "lowercase", "Main"),
    # A key that is an identifier is shown; one that is not (multiAz) is <key>.
    "zones": Bad(TEXT + "      zones: 3\n", f"{NET}.zones", END, "one platform only"),
    "field of another type": Bad(
        TEXT + "      versioning: true\n", f"{NET}.versioning", END, "Unknown field"
    ),
    "no components": Bad(TEXT.split("  # Added")[0], "spec.components", 10, REQUIRED),
    "empty components": Bad(
        TEXT.split("  # Added")[0] + "  components: []\n",
        "spec.components",
        14,
        "at least one component",
    ),
}
POSTGRES_CASES: dict[str, Bad] = {
    "version as a number": Bad(
        _data(('"16"', "16")), f"{DB}.version", 20, 'quotes, e.g. "16"', shown=DATA_SHOWN
    ),
    "minor version": Bad(
        _data(('"16"', '"16.2"')), f"{DB}.version", 20, c.MAJOR_FORMAT, "16.2", DATA_SHOWN
    ),
    "size": Bad(_data(('"small"', '"xl"')), f"{DB}.size", 21, "'small'", "xl", DATA_SHOWN),
    "storage not a multiple": Bad(
        _data(("storageGb: 20", "storageGb: 12")),
        f"{DB}.storageGb",
        22,
        "Must be a multiple of 5.",
        "12",
        DATA_SHOWN,
    ),
    "storage in quotes": Bad(
        _data(("storageGb: 20", 'storageGb: "20"')), f"{DB}.storageGb", 22, WHOLE, None, DATA_SHOWN
    ),
    "missing storage": Bad(
        _data(("      storageGb: 20\n", "")), f"{DB}.storageGb", 17, REQUIRED, None, DATA_SHOWN
    ),
    "high availability in quotes": Bad(
        _data(("highAvailability: false", 'highAvailability: "false"')),
        f"{DB}.highAvailability",
        23,
        BOOL,
        None,
        DATA_SHOWN,
    ),
    "retention 0": Bad(
        _data(("retentionDays: 7", "retentionDays: 0")),
        f"{DB}.backup.retentionDays",
        25,
        "Must be at least 1.",
        None,
        DATA_SHOWN,
    ),
    "retention 36": Bad(
        _data(("retentionDays: 7", "retentionDays: 36")),
        f"{DB}.backup.retentionDays",
        25,
        "Must be at most 35.",
        "36",
        DATA_SHOWN,
    ),
    "multiAz": Bad(
        _data(("      backup:\n", "      multiAz: true\n      backup:\n")),
        f"{DB}.<key>",
        24,
        "use highAvailability",
        None,
        DATA_SHOWN,
    ),
    "backup.crossAccount": Bad(
        _data(("retentionDays: 7\n", "retentionDays: 7\n        crossAccount: true\n")),
        f"{DB}.backup.<key>",
        26,
        "one platform only",
        None,
        DATA_SHOWN,
    ),
}
BUCKET_CASES: dict[str, Bad] = {
    "versioning": Bad(
        _data(("versioning: true", 'versioning: "yes"')),
        f"{BKT}.versioning",
        28,
        BOOL,
        "yes",
        DATA_SHOWN,
    ),
    "expiry 0": Bad(
        _data(("expireAfterDays: null", "expireAfterDays: 0")),
        f"{BKT}.lifecycle.expireAfterDays",
        30,
        "Must be at least 1.",
        None,
        DATA_SHOWN,
    ),
    "noncurrent expiry too long": Bad(
        _data(("noncurrentExpireAfterDays: 90", "noncurrentExpireAfterDays: 36501")),
        f"{BKT}.lifecycle.noncurrentExpireAfterDays",
        31,
        "Must be at most 36500.",
        "36501",
        DATA_SHOWN,
    ),
    "noncurrent expiry in quotes": Bad(
        _data(("noncurrentExpireAfterDays: 90", 'noncurrentExpireAfterDays: "90"')),
        f"{BKT}.lifecycle.noncurrentExpireAfterDays",
        31,
        WHOLE,
        None,
        DATA_SHOWN,
    ),
    "missing expiry": Bad(
        _data(("        expireAfterDays: null\n", "")),
        f"{BKT}.lifecycle.expireAfterDays",
        29,
        REQUIRED,
        None,
        DATA_SHOWN,
    ),
    "missing lifecycle": Bad(
        DATA_TEXT.split("      lifecycle:")[0], f"{BKT}.lifecycle", 26, REQUIRED, None, DATA_SHOWN
    ),
    "public": Bad(
        DATA_TEXT + "      public: true\n",
        f"{BKT}.public",
        DATA_END,
        "always private",
        None,
        DATA_SHOWN,
    ),
    "encrypted": Bad(
        DATA_TEXT + "      encrypted: false\n",
        f"{BKT}.encrypted",
        DATA_END,
        "encryption at rest is always on",
        None,
        DATA_SHOWN,
    ),
}
CASES = {
    **{f"network: {k}": v for k, v in NETWORK_CASES.items()},
    **{f"postgres: {k}": v for k, v in POSTGRES_CASES.items()},
    **{f"bucket: {k}": v for k, v in BUCKET_CASES.items()},
}


def test_every_type_has_five_invalid_files_or_more() -> None:
    assert min(len(NETWORK_CASES), len(POSTGRES_CASES), len(BUCKET_CASES)) >= 5


@pytest.mark.parametrize("case", sorted(CASES))
def test_an_invalid_component(case: str) -> None:
    bad = CASES[case]
    stack, findings, _ = check_stack_text(bad.text, bad.shown)
    assert stack is None
    assert [f.code for f in findings] == ["INPUT-SCHEMA-001"], findings
    (finding,) = findings
    assert finding.source == "spec"
    assert finding.location is not None
    assert (finding.location.field, finding.location.line) == (bad.field, bad.line)
    assert bad.message in finding.message
    if bad.value is not None:
        assert bad.value not in finding.message
        assert bad.value not in (finding.location.field or "")


# --- the walk along the model on real components (review r1, condition 4) -----------------


@pytest.mark.parametrize("name", ["bucket", "type", "postgres", "name", "lifecycle"])
def test_a_name_equal_to_a_tag_or_a_field(name: str) -> None:
    text = _data(('name: "assets"', f'name: "{name}"'), ("versioning: true", "versioning: 1"))
    _, findings, _ = check_stack_text(text, DATA_SHOWN)
    assert [(f.location.field, f.location.line) for f in findings if f.location] == [
        (f"{BKT}.versioning", 28)
    ]
    text = _data(('name: "db"', f'name: "{name}"'), ("storageGb: 20", "storageGb: 21"))
    _, findings, _ = check_stack_text(text, DATA_SHOWN)
    assert [(f.location.field, f.location.line) for f in findings if f.location] == [
        (f"{DB}.storageGb", 22)
    ]


# --- strict types and limits on the models -------------------------------------------------


def _errors(model: type[BaseModel], data: dict[str, Any]) -> list[tuple[tuple[Any, ...], str]]:
    with pytest.raises(ValidationError) as caught:
        model.model_validate(data)
    return [(e["loc"], e["type"]) for e in caught.value.errors()]


POSTGRES = {
    "type": "postgres",
    "name": "db",
    "network": {"ref": "component.main.privateNetwork"},
    "version": "16",
    "size": "small",
    "storageGb": 20,
    "highAvailability": False,
    "backup": {"retentionDays": 7},
}
BUCKET = {
    "type": "bucket",
    "name": "assets",
    "versioning": True,
    "lifecycle": {"expireAfterDays": None, "noncurrentExpireAfterDays": 90},
}
NETWORK = {"type": "network", "name": "main", "cidr": "10.0.0.0/20", "egress": "none"}


@pytest.mark.parametrize("value", ["20", 20.0, True])
def test_storage_is_a_strict_whole_number(value: object) -> None:
    assert _errors(Postgres, {**POSTGRES, "storageGb": value}) == [(("storageGb",), "int_type")]


@pytest.mark.parametrize(
    ("value", "error"),
    [
        (0, "greater_than_equal"),
        (12, "multiple_of"),
        (21, "multiple_of"),
        (100005, "less_than_equal"),
    ],
)
def test_storage_limits(value: int, error: str) -> None:
    assert _errors(Postgres, {**POSTGRES, "storageGb": value}) == [(("storageGb",), error)]


@pytest.mark.parametrize("value", [c.STORAGE_GB_MIN, 20, c.STORAGE_GB_MAX])
def test_storage_within_limits(value: int) -> None:
    assert Postgres.model_validate({**POSTGRES, "storageGb": value}).storage_gb == value


@pytest.mark.parametrize(
    ("value", "error"),
    [
        ("14", "int_type"),
        (14.0, "int_type"),
        (True, "int_type"),
        (0, "greater_than_equal"),
        (36, "less_than_equal"),
    ],
)
def test_retention(value: object, error: str) -> None:
    data = {**POSTGRES, "backup": {"retentionDays": value}}
    assert _errors(Postgres, data) == [(("backup", "retentionDays"), error)]


@pytest.mark.parametrize("value", [1, 35])
def test_retention_within_limits(value: int) -> None:
    data = {**POSTGRES, "backup": {"retentionDays": value}}
    assert Postgres.model_validate(data).backup.retention_days == value


@pytest.mark.parametrize(
    ("value", "error"),
    [
        ("30", "int_type"),
        (30.0, "int_type"),
        (False, "int_type"),
        (0, "greater_than_equal"),
        (36501, "less_than_equal"),
    ],
)
def test_expiry(value: object, error: str) -> None:
    data = {**BUCKET, "lifecycle": {"expireAfterDays": value, "noncurrentExpireAfterDays": None}}
    assert _errors(Bucket, data) == [(("lifecycle", "expireAfterDays"), error)]


@pytest.mark.parametrize("value", [None, 1, 36500])
def test_expiry_within_limits(value: int | None) -> None:
    data = {**BUCKET, "lifecycle": {"expireAfterDays": value, "noncurrentExpireAfterDays": value}}
    assert Bucket.model_validate(data).lifecycle.expire_after_days == value


@pytest.mark.parametrize(("field", "value"), [("versioning", "true"), ("versioning", 1)])
def test_booleans_are_strict(field: str, value: object) -> None:
    assert _errors(Bucket, {**BUCKET, field: value}) == [((field,), "bool_type")]
    data = {**POSTGRES, "highAvailability": value}
    assert _errors(Postgres, data) == [(("highAvailability",), "bool_type")]


@pytest.mark.parametrize(
    ("model", "data", "field"),
    [
        (Postgres, POSTGRES, "highAvailability"),
        (Postgres, POSTGRES, "backup"),
        (Postgres, POSTGRES, "storageGb"),
        (Postgres, POSTGRES, "network"),
        (Network, NETWORK, "egress"),
        (Bucket, BUCKET, "versioning"),
        (Bucket, BUCKET, "lifecycle"),
    ],
)
def test_null_where_the_model_does_not_allow_it(
    model: type[BaseModel], data: dict[str, Any], field: str
) -> None:
    assert len(_errors(model, {**data, field: None})) == 1


def _reachable(model: type[BaseModel]) -> Iterator[type[BaseModel]]:
    """The model and every model in its fields' annotations (models only, no unions)."""
    yield model
    for info in model.model_fields.values():
        nested = info.annotation
        if isinstance(nested, type) and issubclass(nested, BaseModel):
            yield from _reachable(nested)


@pytest.mark.parametrize(
    ("model", "data"), [(Network, NETWORK), (Postgres, POSTGRES), (Bucket, BUCKET)]
)
def test_no_field_of_a_component_has_a_default(
    model: type[BaseModel], data: dict[str, Any]
) -> None:
    """D3 (review r1, condition 6): every field reachable from a component is required."""
    models = list(_reachable(model))
    assert set(models) <= set(c.COMPONENT_MODELS)
    for each in models:
        optional = [name for name, info in each.model_fields.items() if not info.is_required()]
        assert optional == [], each.__name__
    for field in data:
        errors = _errors(model, {k: v for k, v in data.items() if k != field})
        assert ((field,), "missing") in errors


def test_every_field_name_of_the_schema_is_shown() -> None:
    """Condition 8: the alias of every field of every model in spec.yaml is in FIELD_NAMES,
    taken from the schema, not from the list of models."""
    schema = Stack.model_json_schema(by_alias=True)
    names = set(schema["properties"])
    for definition in schema["$defs"].values():
        names |= set(definition.get("properties", {}))
    assert names - FIELD_NAMES == set()
    assert {"storageGb", "retentionDays", "noncurrentExpireAfterDays"} <= FIELD_NAMES


# --- network.cidr (review r1, condition 9) ---------------------------------------------------

SCHEMA_PATTERN = re.compile(c.CIDR_SCHEMA_PATTERN)
FULL_WIDTH_TEN = chr(0xFF11) + chr(0xFF10)  # digits outside ASCII


@pytest.mark.parametrize(
    "cidr", ["10.0.0.0/20", "172.16.0.0/24", "192.168.0.0/22", "172.31.240.0/20", "10.255.0.0/24"]
)
def test_valid_cidr(cidr: str) -> None:
    assert Network.model_validate({**NETWORK, "cidr": cidr}).cidr == cidr
    assert SCHEMA_PATTERN.fullmatch(cidr)


@pytest.mark.parametrize(
    ("cidr", "message"),
    [
        ("10.0.0.1/20", c.CIDR_HOST_BITS),
        ("192.168.1.0/22", c.CIDR_HOST_BITS),
        ("10.0.0.0/19", c.CIDR_PREFIX),
        ("10.0.0.0/25", c.CIDR_PREFIX),
        ("10.0.0.0/28", c.CIDR_PREFIX),
        ("10.0.0.0/16", c.CIDR_PREFIX),
        ("8.8.8.0/24", c.CIDR_PRIVATE),
        ("100.64.0.0/20", c.CIDR_PRIVATE),
        ("172.15.0.0/20", c.CIDR_PRIVATE),
        ("172.32.0.0/20", c.CIDR_PRIVATE),
        ("192.169.0.0/24", c.CIDR_PRIVATE),
        ("11.0.0.0/20", c.CIDR_PRIVATE),
        ("010.0.0.0/20", c.CIDR_FORM),
        ("10.0.0.0/020", c.CIDR_FORM),
        (FULL_WIDTH_TEN + ".0.0.0/20", c.CIDR_FORM),
        ("10.0.0.0", c.CIDR_FORM),
        ("10.0.0.0/20\n", c.CIDR_FORM),
        (" 10.0.0.0/20", c.CIDR_FORM),
        ("256.0.0.0/20", c.CIDR_FORM),
        ("10.0.0/20", c.CIDR_FORM),
        ("fd00::/20", c.CIDR_FORM),
    ],
)
def test_invalid_cidr(cidr: str, message: str) -> None:
    with pytest.raises(ValidationError) as caught:
        Network.model_validate({**NETWORK, "cidr": cidr})
    (error,) = caught.value.errors()
    assert error["msg"] == f"Value error, {message}"  # fixed text, never the input
    if message != c.CIDR_HOST_BITS:  # the schema cannot see host bits
        assert not SCHEMA_PATTERN.fullmatch(cidr)


def test_the_cidr_messages_differ_and_name_the_limits() -> None:
    messages = {c.CIDR_FORM, c.CIDR_PREFIX, c.CIDR_PRIVATE, c.CIDR_HOST_BITS}
    assert len(messages) == 4
    assert f"/{c.CIDR_PREFIX_MIN} to /{c.CIDR_PREFIX_MAX}" in c.CIDR_PREFIX
    assert (c.CIDR_PREFIX_MIN, c.CIDR_PREFIX_MAX) == (20, 24)


@pytest.mark.parametrize("pattern", [c.CIDR_SCHEMA_PATTERN, c.MAJOR_SCHEMA_PATTERN])
def test_schema_patterns_are_anchored_ascii(pattern: str) -> None:
    assert pattern.startswith("^")
    assert pattern.endswith("$")
    assert not re.search(r"\\[dwsDWS]", pattern)


def test_a_number_as_cidr_asks_for_quotes() -> None:
    assert _errors(Network, {**NETWORK, "cidr": 10}) == [(("cidr",), "string_type")]


@pytest.mark.parametrize("version", ["16.2", "7", "016", "v16", FULL_WIDTH_TEN, "16\n"])
def test_invalid_versions(version: str) -> None:
    with pytest.raises(ValidationError) as caught:
        Postgres.model_validate({**POSTGRES, "version": version})
    (error,) = caught.value.errors()
    assert error["msg"] == f"Value error, {c.MAJOR_FORMAT}"


# --- SPEC-COMPONENT-001 (D12; review r1, condition 11) ---------------------------------------

THIRD = (
    '    - type: "network"\n      name: "db"\n      cidr: "10.0.16.0/20"\n      egress: "none"\n'
)


def _component_findings(text: str) -> list[tuple[str, str | None, int | None]]:
    _, findings, _ = check_stack_text(text, DATA_SHOWN)
    return [(f.code, f.location.field, f.location.line) for f in findings if f.location]


def test_a_repeated_name() -> None:
    found = _component_findings(_data(('name: "assets"', 'name: "db"')))
    assert found == [(rules.COMPONENT, f"{BKT}.name", 27)]


def test_three_uses_of_a_name_give_two_findings_in_order() -> None:
    text = _data(('name: "assets"', 'name: "db"')) + THIRD
    found = _component_findings(text)
    assert found == [
        (rules.COMPONENT, f"{BKT}.name", 27),
        (rules.COMPONENT, "spec.components[2].name", 33),
    ]


def test_the_same_name_in_another_type_repeats_too() -> None:
    assert [code for code, _, _ in _component_findings(DATA_TEXT + THIRD)] == [rules.COMPONENT]


def test_different_names_pass() -> None:
    assert _component_findings(DATA_TEXT + THIRD.replace('"db"', '"vpc"')) == []


def test_the_rule_shows_no_name() -> None:
    text = _data(('name: "db"', 'name: "zqname"'), ('name: "assets"', 'name: "zqname"'))
    _, findings, _ = check_stack_text(text, DATA_SHOWN)
    (finding,) = findings
    assert "zqname" not in finding.message
    assert finding.location is not None
    assert "zqname" not in (finding.location.field or "")
    with pytest.raises(Failed) as caught:
        stack_in((None, findings, None), tenancy(), catalogs(), today=TODAY)
    assert exit_code_for(caught.value.findings) == 1


# --- hints for known fields that components do not have (D7; condition 12) -----------------


@pytest.mark.parametrize("key", sorted(COMPONENT_HINTS))
def test_a_known_field_in_a_component_gets_its_hint(key: str) -> None:
    _, findings, _ = check_stack_text(TEXT + f"      {key}: true\n", SHOWN)
    (finding,) = findings
    assert finding.message == COMPONENT_HINTS[key]


@pytest.mark.parametrize("key", ["multiAz", "public", "encrypted", "crossAccount", "zones"])
def test_the_same_key_outside_a_component_gets_the_generic_message(key: str) -> None:
    for text in (TEXT + f"  {key}: true\n", TEXT + f"{key}: true\n"):
        _, findings, _ = check_stack_text(text, SHOWN)
        (finding,) = findings
        assert finding.message == "Unknown field; see docs/formats/ for the fields of this file."


def test_a_credential_in_a_component_is_still_a_secret() -> None:
    _, findings, _ = check_stack_text(TEXT + '      password: "x"\n', SHOWN)
    assert {f.code for f in findings} == {"SPEC-SECRET-001", "INPUT-SCHEMA-001"}


# --- the eval scenario of Z1.12.3 (plan Z1.3.2, step 9) -------------------------------------


def test_eval_scenario_repeated_name_and_multi_az() -> None:
    """Two components with one name and multiAz in the postgres give exit code 1 and no
    value in the output. The model fails first, so the rules wait: the first run gives
    INPUT-SCHEMA-001 with the hint, the run after the fix SPEC-COMPONENT-001."""
    repeated = _data(('name: "assets"', 'name: "zqdb"'), ('name: "db"', 'name: "zqdb"'))
    first = edit(("      backup:\n", "      multiAz: true\n      backup:\n"), text=repeated)
    for text, codes in ((first, ["INPUT-SCHEMA-001"]), (repeated, [rules.COMPONENT])):
        with pytest.raises(Failed) as caught:
            stack_in(check_stack_text(text, DATA_SHOWN), tenancy(), catalogs(), today=TODAY)
        findings = caught.value.findings
        assert [f.code for f in findings] == codes
        assert exit_code_for(findings) == 1
        assert "zqdb" not in str(caught.value)
        assert all("zqdb" not in f.message for f in findings)
    with pytest.raises(Failed) as caught:
        stack_in(check_stack_text(first, DATA_SHOWN), tenancy(), catalogs(), today=TODAY)
    assert "highAvailability" in caught.value.findings[0].message
