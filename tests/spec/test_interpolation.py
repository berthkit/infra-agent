"""``${`` and ``%{`` in every text field of spec.yaml (ADR-045; plan Z1.3.5, D9; review r1,
condition 7): the acceptance criterion "a value with ``${`` or ``%{`` in a text field gives
an error of validation".

The text fields come from the schema of ``Stack`` (nodes of type string, also those with
``const`` or ``enum``), not from a list written here, so a new text field without a case in
``CASES`` fails ``test_every_text_field_has_a_case``. Each case runs the check of the whole
file (``check_stack_text``): no model, ``INPUT-SCHEMA-001`` at the field, and the injected
value in no message.

The walk knows every keyword it meets: one outside its own list, or a node that does not say
its type, is an error and not a skipped field.
"""

import re
from collections.abc import Iterator
from typing import Any

import pytest

from infra.domain.human_file import SCHEMA
from infra.domain.spec.check import check_stack_text
from infra.domain.spec.models import Stack
from spec.spec_repo import DATA_SHOWN, DATA_TEXT, SHOWN, TEXT, edit

INJECTED = ("${x}", "%{x}", "a${x}")

# The keywords the walk understands, written here and not taken from the code of infra.
NOTES = frozenset({"title", "description", "default"})  # the only ones beside a $ref
UNIONS = frozenset({"oneOf", "anyOf"})
KNOWN = (NOTES | UNIONS) | {
    *("$defs", "properties", "patternProperties", "additionalProperties", "items"),
    *("type", "const", "enum", "pattern", "required", "discriminator"),
    *("minLength", "maxLength", "minimum", "maximum", "multipleOf", "minItems", "uniqueItems"),
}


def text_fields(node: dict[str, Any], defs: dict[str, Any], owner: str, path: str) -> Iterator[str]:
    """``<model>.<path>`` of every text node below ``node``, through ``$ref``, unions, objects
    and lists; ``<model>.<path>*`` for a map with free keys."""
    unknown = sorted(node.keys() - ({"$ref"} | NOTES if "$ref" in node else KNOWN))
    assert not unknown, f"{owner}.{path}: the walk does not know {unknown}"
    if "$ref" in node:
        name = node["$ref"].rsplit("/", 1)[-1]
        yield from text_fields(defs[name], defs, name, "")
        return
    typed = isinstance(node.get("type"), str) or ("type" not in node and UNIONS & node.keys())
    assert typed, f"{owner}.{path}: the walk needs one type"
    items = node.get("items", None if node.get("type") == "array" else {})
    assert isinstance(items, dict), f"{owner}.{path}: the walk needs one items"
    free = node.get("additionalProperties", node.get("type") == "object")
    assert free is False or isinstance(free, dict), f"{owner}.{path}: the walk needs closed keys"
    for variant in node.get("oneOf", []) + node.get("anyOf", []):
        yield from text_fields(variant, defs, owner, path)
    if node.get("type") == "string" or "const" in node or "enum" in node:
        yield f"{owner}.{path}"
    if isinstance(node.get("additionalProperties"), dict) or node.get("patternProperties"):
        yield f"{owner}.{path}*"
    for key, child in node.get("properties", {}).items():
        yield from text_fields(child, defs, owner, f"{path}.{key}" if path else key)
    if "items" in node:
        yield from text_fields(node["items"], defs, owner, f"{path}[]")


def schema_fields() -> set[str]:
    schema = Stack.model_json_schema(by_alias=True)
    return set(text_fields(schema, schema.get("$defs", {}), "Stack", ""))


# The place of each text field in the fixtures: the file, the text to replace (once) with
# the value in its place, and the field path of the finding.
NET, DATA = (TEXT, SHOWN), (DATA_TEXT, DATA_SHOWN)
# The same stages on the EU provider (plan Z1.2.8c): the model alone, before any rule.
_EU = (('cloud: "aws"', 'cloud: "scaleway"'), ('region: "eu-west-1"', 'region: "fr-par"'))
EU_NET, EU_DATA = (edit(*_EU), SHOWN), (edit(*_EU, text=DATA_TEXT), DATA_SHOWN)
CASES: dict[str, tuple[tuple[str, str], str, str, str]] = {
    "Stack.apiVersion": (NET, 'apiVersion: "infra/v0"', 'apiVersion: "{}"', "apiVersion"),
    "Stack.kind": (NET, 'kind: "Stack"', 'kind: "{}"', "kind"),
    "StackMetadata.client": (NET, 'client: "acme"', 'client: "{}"', "metadata.client"),
    "StackMetadata.project": (NET, 'project: "shop"', 'project: "{}"', "metadata.project"),
    "StackMetadata.environment": (
        NET,
        'environment: "dev"',
        'environment: "{}"',
        "metadata.environment",
    ),
    "StackMetadata.stage": (NET, 'stage: "net"', 'stage: "{}"', "metadata.stage"),
    "StackMetadata.owner": (NET, 'owner: "platform-team"', 'owner: "{}"', "metadata.owner"),
    "BlueprintOrigin.name": (
        NET,
        '  owner: "platform-team"\n',
        '  owner: "platform-team"\n  blueprint:\n    name: "{}"\n    version: "0.1.0"\n',
        "metadata.blueprint.name",
    ),
    "BlueprintOrigin.version": (
        NET,
        '  owner: "platform-team"\n',
        '  owner: "platform-team"\n  blueprint:\n    name: "data"\n    version: "{}"\n',
        "metadata.blueprint.version",
    ),
    "AwsStackSpec.cloud": (NET, 'cloud: "aws"', 'cloud: "{}"', "spec.cloud"),
    "AwsStackSpec.region": (NET, 'region: "eu-west-1"', 'region: "{}"', "spec.region"),
    "AwsStackSpec.dataClass": (NET, 'dataClass: "internal"', 'dataClass: "{}"', "spec.dataClass"),
    "AwsStackSpec.dependsOn[]": (
        DATA,
        'dependsOn: ["net"]',
        'dependsOn: ["{}"]',
        "spec.dependsOn[0]",
    ),
    "ScalewayStackSpec.cloud": (EU_NET, 'cloud: "scaleway"', 'cloud: "{}"', "spec.cloud"),
    "ScalewayStackSpec.region": (EU_NET, 'region: "fr-par"', 'region: "{}"', "spec.region"),
    "ScalewayStackSpec.dataClass": (
        EU_NET,
        'dataClass: "internal"',
        'dataClass: "{}"',
        "spec.dataClass",
    ),
    "ScalewayStackSpec.dependsOn[]": (
        EU_DATA,
        'dependsOn: ["net"]',
        'dependsOn: ["{}"]',
        "spec.dependsOn[0]",
    ),
    "Network.type": (NET, 'type: "network"', 'type: "{}"', "spec.components[0].type"),
    "Network.name": (NET, 'name: "main"', 'name: "{}"', "spec.components[0].name"),
    "Network.cidr": (NET, 'cidr: "10.0.0.0/20"', 'cidr: "{}"', "spec.components[0].cidr"),
    "Network.egress": (NET, 'egress: "nat"', 'egress: "{}"', "spec.components[0].egress"),
    "Postgres.type": (DATA, 'type: "postgres"', 'type: "{}"', "spec.components[0].type"),
    "Postgres.name": (DATA, 'name: "db"', 'name: "{}"', "spec.components[0].name"),
    "Postgres.version": (DATA, 'version: "16"', 'version: "{}"', "spec.components[0].version"),
    "Postgres.size": (DATA, 'size: "small"', 'size: "{}"', "spec.components[0].size"),
    "Ref.ref": (
        DATA,
        'ref: "stage.net.main.privateNetwork"',
        'ref: "{}"',
        "spec.components[0].network.ref",
    ),
    "Bucket.type": (DATA, 'type: "bucket"', 'type: "{}"', "spec.components[1].type"),
    "Bucket.name": (DATA, 'name: "assets"', 'name: "{}"', "spec.components[1].name"),
}


def test_every_text_field_has_a_case() -> None:
    """The fields of the schema are the fields of the cases, and no map has free keys."""
    fields = schema_fields()
    assert not any(field.endswith("*") for field in fields), "a map with free keys"
    assert fields == set(CASES)


def test_the_walk_reports_a_map_with_free_keys() -> None:
    """The negative trial of the walk: a map of texts by free keys is reported."""
    tags = {"type": "object", "additionalProperties": {"type": "string"}}
    node = {"type": "object", "additionalProperties": False, "properties": {"tags": tags}}
    assert set(text_fields(node, {}, "M", "")) == {"M.tags*"}


_TEXT = {"type": "string"}


@pytest.mark.parametrize(
    ("node", "says"),
    [
        ({"allOf": [_TEXT]}, "does not know ['allOf']"),
        ({"type": "array", "prefixItems": [_TEXT]}, "does not know ['prefixItems']"),
        ({"type": "string", "not": {"const": "x"}}, "does not know ['not']"),
        ({"$ref": "#/$defs/D", "x-note": 1}, "does not know ['x-note']"),
        ({"$ref": "#/$defs/D", "anyOf": [_TEXT]}, "does not know ['anyOf']"),
        ({"type": ["string", "null"]}, "needs one type"),
        ({"title": "Any value"}, "needs one type"),
        ({"type": "array", "items": [_TEXT]}, "needs one items"),
        ({"type": "array"}, "needs one items"),
        ({"type": "object"}, "needs closed keys"),
        ({"type": "object", "additionalProperties": True}, "needs closed keys"),
    ],
)
def test_the_walk_fails_on_what_it_does_not_know(node: dict[str, Any], says: str) -> None:
    """Below a field, where a skipped node would be a text field without a case."""
    parent = {"type": "object", "additionalProperties": False, "properties": {"field": node}}
    with pytest.raises(AssertionError, match=re.escape(f"M.field: the walk {says}")):
        set(text_fields(parent, {"D": _TEXT}, "M", ""))


@pytest.mark.parametrize("value", INJECTED)
@pytest.mark.parametrize("field", sorted(CASES))
def test_interpolation_in_a_text_field_is_an_error(field: str, value: str) -> None:
    (text, shown), old, template, path = CASES[field]
    model, findings, _ = check_stack_text(edit((old, template.format(value)), text=text), shown)
    assert model is None
    assert [(f.code, f.location.field if f.location else None) for f in findings] == [
        (SCHEMA, path)
    ]
    assert value not in findings[0].message
    assert "{x}" not in findings[0].message
