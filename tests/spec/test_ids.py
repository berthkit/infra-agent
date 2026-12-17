"""Stage and owner identifiers, and the schema patterns of identifiers and regions.

Plan Z1.3.1, D6, D7; review r1 of the plan, conditions 10 and 11.
"""

import json
from pathlib import Path
from typing import Annotated, Any

import pytest
from pydantic import Field, TypeAdapter, ValidationError

from infra.domain.human_file import SCHEMA
from infra.domain.spec.check import check_stack_text
from infra.domain.tenancy import ids
from infra.domain.tenancy.models import Project
from spec.spec_repo import DATA_SHOWN, DATA_TEXT, SHOWN, TEXT, edit

REF = "spec.components[0].network.ref"

STAGE = TypeAdapter(ids.StageId)
OWNER = TypeAdapter(ids.OwnerId)


def test_the_stage_limit_fits_bootstrap_of_the_longest_environment() -> None:
    assert ids.STAGE_MAX == len("bootstrap-") + ids.ID_MAX == 30
    longest = "bootstrap-" + "e" * ids.ID_MAX
    assert STAGE.validate_python(longest) == longest


@pytest.mark.parametrize(
    ("adapter", "high"), [(STAGE, ids.STAGE_MAX), (OWNER, ids.OWNER_MAX)], ids=["stage", "owner"]
)
def test_length_limits_and_their_messages(adapter: TypeAdapter[str], high: int) -> None:
    assert adapter.validate_python("x" * high) == "x" * high
    for value in ("x" * (high + 1), "x"):
        with pytest.raises(ValidationError) as caught:
            adapter.validate_python(value)
        assert caught.value.errors()[0]["msg"] == f"Value error, must have 2 to {high} characters"


@pytest.mark.parametrize("value", ["Net", "a--b", "con", "net-", "1net", "jan.kowalski", "a@b"])
def test_stage_and_owner_follow_the_identifier_rules(value: str) -> None:
    for adapter in (STAGE, OWNER):
        with pytest.raises(ValidationError) as caught:
            adapter.validate_python(value)
        assert all(value not in error["msg"] for error in caught.value.errors())


@pytest.mark.parametrize(
    ("adapter", "high"),
    [(TypeAdapter(ids.Identifier), ids.ID_MAX), (STAGE, ids.STAGE_MAX), (OWNER, ids.OWNER_MAX)],
    ids=["identifier", "stage", "owner"],
)
def test_the_schema_limits_come_from_the_validator_constants(
    adapter: TypeAdapter[str], high: int
) -> None:
    schema = adapter.json_schema()
    assert schema["pattern"] == ids.ID_SCHEMA_PATTERN
    assert (schema["minLength"], schema["maxLength"]) == (ids.ID_MIN, high)


def _schema_check(schema: dict[str, Any]) -> TypeAdapter[str]:
    """The schema's pattern and limits run by Pydantic's regex engine (anchored as written)."""
    return TypeAdapter(
        Annotated[
            str,
            Field(
                pattern=schema["pattern"],
                min_length=schema.get("minLength"),
                max_length=schema.get("maxLength"),
            ),
        ]
    )


def _passes(adapter: TypeAdapter[str], value: str) -> bool:
    try:
        adapter.validate_python(value)
    except ValidationError:
        return False
    return True


ARABIC_ONE = chr(0x0661)
CYRILLIC_A = chr(0x0430)


@pytest.mark.parametrize(
    ("value", "schema_passes"),
    [
        ("ab", True),
        ("shop-eu", True),
        ("x" * 20, True),
        ("Ab", False),
        ("a" + ARABIC_ONE, False),
        ("ab\n", False),
        ("x" * 21, False),
        ("a", False),
        ("a--b", True),  # only the validator rejects '--' (no lookahead in the schema)
        ("con", True),  # and Windows device names
    ],
)
def test_the_identifier_schema_agrees_with_the_validator(value: str, schema_passes: bool) -> None:
    adapter = TypeAdapter(ids.Identifier)
    schema = _schema_check(adapter.json_schema())
    assert _passes(schema, value) is schema_passes
    validator_only = value in {"a--b", "con"}
    assert _passes(adapter, value) is (schema_passes and not validator_only)


@pytest.mark.parametrize(
    "value",
    [
        "eu-central-1",
        "us-gov-west-1",
        "cn-north-1",
        "eusc-de-east-1",
        "us-isob-east-1",
        "EU-central-1",
        "eu-central-1\n",
        "eu-centr" + CYRILLIC_A + "l-1",
        "eu-central-" + ARABIC_ONE,
        "xx-central-1",
        "eu-central",
    ],
)
def test_the_region_schema_agrees_with_the_validator(value: str) -> None:
    adapter = TypeAdapter(ids.AwsRegion)
    schema = _schema_check(adapter.json_schema())
    assert _passes(schema, value) is _passes(adapter, value)


def test_environment_keys_stay_closed_in_the_project_schema() -> None:
    environments = Project.model_json_schema(by_alias=True)["properties"]["environments"]
    assert environments["additionalProperties"] is False
    assert list(environments["patternProperties"]) == [ids.ID_SCHEMA_PATTERN]
    names = dict(environments["propertyNames"])
    assert "'project' is reserved" in names.pop("description")  # plan Z1.3.6, decision 6
    assert json.dumps(names, sort_keys=True) == '{"maxLength": 20, "minLength": 2}'


def _keys(value: object) -> set[str]:
    if isinstance(value, dict):
        return set(value) | {key for item in value.values() for key in _keys(item)}
    if isinstance(value, list):
        return {key for item in value for key in _keys(item)}
    return set()


@pytest.mark.parametrize("name", ["project", "spec"])
def test_the_golden_schemas_have_no_not(name: str) -> None:
    """Decision 6 of 2026-11-26 (review r1 of plan Z1.3.6, condition 12): the reservation
    of 'project' is in the validator and the description of the field, not in "not"."""
    path = Path(__file__).resolve().parents[1] / "golden" / f"{name}.schema.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    assert "not" not in _keys(schema)
    assert "'project' is reserved" in path.read_text(encoding="utf-8")


def _schema_fields(text: str) -> tuple[set[str], str]:
    _, findings, _ = check_stack_text(text, SHOWN)
    fields = {f.location.field or "" for f in findings if f.code == SCHEMA and f.location}
    return fields, " ".join(f.message for f in findings)


def test_eval_scenario_the_environment_project_in_spec_yaml() -> None:
    """Plan Z1.3.6, D7: metadata.environment: project is INPUT-SCHEMA-001."""
    fields, messages = _schema_fields(edit(('environment: "dev"', 'environment: "project"')))
    assert fields == {"metadata.environment"}
    assert "reserved for the resources of the project level" in messages


@pytest.mark.parametrize("owner", ["a@b.c", "jan.kowalski"])
def test_eval_scenario_an_owner_like_an_e_mail_address(owner: str) -> None:
    """Plan Z1.3.6, D11: an e-mail address or a dotted name is not an owner (tag
    infra:owner); INPUT-SCHEMA-001 at metadata.owner, without the value."""
    fields, messages = _schema_fields(edit(('owner: "platform-team"', f'owner: "{owner}"')))
    assert fields == {"metadata.owner"}
    assert owner not in messages


def test_a_name_as_an_identifier_passes_as_owner() -> None:
    """Passed through until the list of teams (DC6, Z1.3.10): a person's name in the form
    of an identifier is a valid owner today."""
    fields, _ = _schema_fields(edit(('owner: "platform-team"', 'owner: "jan-kowalski"')))
    assert fields == set()


# --- the limits of identifiers in spec.yaml, through the check of the file (DC2 of plan
# Z1.3.5; review r1, condition 7) ---------------------------------------------------------


def _field_schema(text: str, shown: str) -> tuple[bool, set[str]]:
    """Whether the file has a model, and the fields with INPUT-SCHEMA-001."""
    model, findings, _ = check_stack_text(text, shown)
    fields = {f.location.field or "" for f in findings if f.code == SCHEMA and f.location}
    return model is not None, fields


@pytest.mark.parametrize(
    ("old", "template", "field", "low", "high", "text"),
    [
        ('client: "acme"', 'client: "{}"', "metadata.client", 2, 20, TEXT),
        ('project: "shop"', 'project: "{}"', "metadata.project", 2, 20, TEXT),
        ('environment: "dev"', 'environment: "{}"', "metadata.environment", 2, 20, TEXT),
        ('stage: "net"', 'stage: "{}"', "metadata.stage", 2, 30, TEXT),
        ('owner: "platform-team"', 'owner: "{}"', "metadata.owner", 2, 63, TEXT),
        ('name: "main"', 'name: "{}"', "spec.components[0].name", 2, 20, TEXT),
        ('dependsOn: ["net"]', 'dependsOn: ["{}"]', "spec.dependsOn[0]", 2, 30, DATA_TEXT),
        ('"stage.net.', '"stage.{}.', REF, 2, 30, DATA_TEXT),
        (".main.privateNetwork", ".{}.privateNetwork", REF, 2, 20, DATA_TEXT),
        (".privateNetwork", ".p{}", REF, 2, 40, DATA_TEXT),
    ],
    ids=[
        "client",
        "project",
        "environment",
        "stage",
        "owner",
        "name",
        "dependsOn",
        "ref-stage",
        "ref-component",
        "ref-output",
    ],
)
def test_the_limits_of_identifiers_in_the_file(
    old: str, template: str, field: str, low: int, high: int, text: str
) -> None:
    """The shortest and longest values pass the model; one character less or more does not."""
    shown = DATA_SHOWN if text == DATA_TEXT else SHOWN
    output = template.startswith(".p")  # an output is lowerCamelCase: "p" and the rest
    for length, passes in ((low, True), (high, True), (low - 1, False), (high + 1, False)):
        value = "x" * (length - 1) if output else "a" * length
        valid, fields = _field_schema(edit((old, template.format(value)), text=text), shown)
        assert (valid, field in fields) == (passes, not passes), (length, fields)
