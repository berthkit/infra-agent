"""The JSON schema of spec.yaml (plan Z1.3.1, D1, D7; ADR-022, ADR-045).

A golden of the whole schema; every text field with a pattern, an enum or a const; the
order of spec's fields; a visible default for dependsOn (review r1, conditions 8 and 11).
"""

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any

import pytest
from pydantic import BaseModel, Field

from infra.domain.serialization import dumps_json
from infra.domain.spec.models import AwsStackSpec, BlueprintOrigin, StackMetadata
from infra.domain.spec.schema import stack_schema
from infra.domain.tenancy.ids import Identifier
from infra.domain.tenancy.models import Client, Project

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "spec.schema.json"
CONSTRAINED = ("pattern", "enum", "const")


def _schema() -> dict[str, Any]:
    return stack_schema()


def test_schema_matches_golden() -> None:
    actual = dumps_json(_schema())
    if os.environ.get("INFRA_UPDATE_GOLDEN") == "1":
        GOLDEN.write_text(actual, encoding="utf-8", newline="\n")
        pytest.fail(
            "Schema golden rewritten; review the diff, then run without INFRA_UPDATE_GOLDEN."
        )
    assert GOLDEN.read_text(encoding="utf-8") == actual, (
        "The JSON schema of spec.yaml changed. If intended, run with INFRA_UPDATE_GOLDEN=1, "
        "review the diff and add the change to the register in docs/formats/README.md "
        "(ADR-022)."
    )


def test_the_golden_is_ascii() -> None:
    """docs/commands/spec-schema.md saves it in PowerShell as text in any encoding."""
    assert GOLDEN.read_bytes().isascii()


def _subschemas(node: object, where: str = "#") -> Iterator[tuple[str, dict[str, Any]]]:
    """Every schema object: $defs, properties, patternProperties, items, anyOf, oneOf and
    allOf branches, and the values of additionalProperties."""
    if not isinstance(node, dict):
        return
    yield where, node
    for key in ("$defs", "properties", "patternProperties"):
        for name, child in (node.get(key) or {}).items():
            yield from _subschemas(child, f"{where}/{key}/{name}")
    for key in ("items", "additionalProperties"):
        yield from _subschemas(node.get(key), f"{where}/{key}")
    for key in ("anyOf", "oneOf", "allOf"):
        for index, child in enumerate(node.get(key) or []):
            yield from _subschemas(child, f"{where}/{key}/{index}")


def _free_keys(node: dict[str, Any]) -> bool:
    """A mapping whose keys may be any text: keys are text fields too.

    With patternProperties, only additionalProperties: false keeps other keys out; without
    them, propertyNames needs a pattern, an enum or a const.
    """
    if "patternProperties" in node:
        return node.get("additionalProperties") is not False
    if isinstance(node.get("additionalProperties"), dict):
        names = node.get("propertyNames") or {}
        return not any(key in names for key in CONSTRAINED)
    return False


def unconstrained_text(schema: dict[str, Any]) -> list[str]:
    """Places of text without a pattern, an enum or a const (ADR-045)."""
    found = []
    for where, node in _subschemas(schema):
        if node.get("type") == "string" and not any(key in node for key in CONSTRAINED):
            found.append(where)
        if _free_keys(node):
            found.append(f"{where}/<keys>")
    return found


def test_every_text_field_is_constrained() -> None:
    assert unconstrained_text(_schema()) == []


class _Loose(BaseModel):
    name: str
    tags: list[str]
    note: str | None = None
    by_name: dict[str, int]
    by_id: dict[Identifier, int]


class _Nested(BaseModel):
    closed: Annotated[
        dict[Identifier, int], Field(json_schema_extra={"additionalProperties": False})
    ]
    loose: _Loose


def test_the_walk_finds_free_text_anywhere() -> None:
    """The walk fails on free text (review r1, condition 11)."""
    assert unconstrained_text(_Loose.model_json_schema()) == [
        "#/properties/name",
        "#/properties/tags/items",
        "#/properties/note/anyOf/0",
        "#/properties/by_name/<keys>",
        "#/properties/by_id/<keys>",  # patternProperties alone let other keys through
    ]
    found = unconstrained_text(_Nested.model_json_schema())
    assert "#/$defs/_Loose/properties/name" in found
    assert not any(where.startswith("#/properties/closed") for where in found)


# The two places a runtime check still guards; their patterns come in Z1.5.8a (human decision
# 2026-12-04, plan Z1.3.7, "Przekroczenie progu"). Any new free text fails here (ADR-045).
TENANCY_EXCEPTIONS = {
    Project: ["#/$defs/AwsRole/properties/role/anyOf/0"],
    Client: ["#/$defs/SsoLogin/properties/start_url"],
}


@pytest.mark.parametrize("model", list(TENANCY_EXCEPTIONS), ids=lambda m: m.__name__)
def test_every_text_field_of_tenancy_is_constrained_but_the_exceptions(model: Any) -> None:
    schema = model.model_json_schema(by_alias=True)
    assert unconstrained_text(schema) == TENANCY_EXCEPTIONS[model]


def test_the_tenancy_maps_are_closed() -> None:
    project = Project.model_json_schema(by_alias=True)
    assert not _free_keys(project["properties"]["environments"])


def test_the_fields_of_spec_keep_their_order() -> None:
    """The order infra writes them in (Z1.3.10, ADR-020)."""
    assert list(AwsStackSpec.model_json_schema(by_alias=True)["properties"]) == [
        "cloud",
        "region",
        "dataClass",
        "dependsOn",
        "components",
    ]
    assert list(_schema()["properties"]) == ["apiVersion", "kind", "metadata", "spec"]
    # The origin is last in metadata (plan Z1.3.10, D2; review r1, condition 8).
    assert list(StackMetadata.model_json_schema(by_alias=True)["properties"]) == [
        "client",
        "project",
        "environment",
        "stage",
        "owner",
        "blueprint",
    ]
    assert list(BlueprintOrigin.model_json_schema()["properties"]) == ["name", "version"]
    # Plan Z1.3.2, D1: type, name, then the fields of the type.
    defs = _schema()["$defs"]
    assert list(defs["Network"]["properties"]) == ["type", "name", "cidr", "egress"]
    assert list(defs["Postgres"]["properties"]) == [
        "type",
        "name",
        "network",
        "version",
        "size",
        "storageGb",
        "highAvailability",
        "backup",
    ]
    assert list(defs["Bucket"]["properties"]) == ["type", "name", "versioning", "lifecycle"]


def test_the_variants_of_spec_in_the_schema() -> None:
    """Plan Z1.2.8c, D1, D2 (review r1, condition 4): one variant per platform by its tag,
    without the base; both in the same order with the same shared fields (invariant 6) and
    their own region."""
    schema = _schema()
    defs = schema["$defs"]
    spec = schema["properties"]["spec"]
    assert spec["discriminator"] == {
        "propertyName": "cloud",
        "mapping": {"aws": "#/$defs/AwsStackSpec", "scaleway": "#/$defs/ScalewayStackSpec"},
    }
    assert spec["oneOf"] == [
        {"$ref": "#/$defs/AwsStackSpec"},
        {"$ref": "#/$defs/ScalewayStackSpec"},
    ]
    assert not [name for name in defs if "Base" in name]
    aws, eu = defs["AwsStackSpec"], defs["ScalewayStackSpec"]
    assert list(eu["properties"]) == list(aws["properties"])
    assert eu["required"] == aws["required"]
    for field in ("dataClass", "dependsOn", "components"):
        assert eu["properties"][field] == aws["properties"][field], field
    assert eu["properties"]["cloud"]["const"] == "scaleway"
    assert eu["properties"]["region"]["pattern"] == "^[a-z]{2}-[a-z]{3,7}$"
    assert "clouds.scaleway" in eu["properties"]["region"]["description"]
    assert "clouds.aws" in aws["properties"]["region"]["description"]


def test_components_in_the_schema() -> None:
    """Plan Z1.3.2: one variant per type by its tag, at least one component (condition 5),
    storageGb a multiple of 5 (condition 17) and an explicit null in lifecycle."""
    defs = _schema()["$defs"]
    components = defs["AwsStackSpec"]["properties"]["components"]
    assert components["minItems"] == 1
    assert components["items"]["discriminator"] == {
        "propertyName": "type",
        "mapping": {
            "network": "#/$defs/Network",
            "postgres": "#/$defs/Postgres",
            "bucket": "#/$defs/Bucket",
        },
    }
    assert "components" in defs["AwsStackSpec"]["required"]
    storage = defs["Postgres"]["properties"]["storageGb"]
    assert (storage["type"], storage["minimum"], storage["maximum"], storage["multipleOf"]) == (
        "integer",
        5,
        100000,
        5,
    )
    expire = defs["BucketLifecycle"]["properties"]["expireAfterDays"]
    assert expire["anyOf"][1] == {"type": "null"}
    assert defs["BucketLifecycle"]["required"] == ["expireAfterDays", "noncurrentExpireAfterDays"]


def test_no_component_field_has_a_default() -> None:
    """Plan Z1.3.2, D3: nothing in a component has a default, in the schema either."""
    defs = _schema()["$defs"]
    for name in ("Network", "Postgres", "PostgresBackup", "Bucket", "BucketLifecycle", "Ref"):
        properties = defs[name]["properties"]
        assert defs[name]["required"] == list(properties), name
        assert [field for field, node in properties.items() if "default" in node] == [], name


def test_depends_on_shows_its_default() -> None:
    """A changed default shows in the golden's diff (review r1, condition 8)."""
    depends_on = _schema()["$defs"]["AwsStackSpec"]["properties"]["dependsOn"]
    assert depends_on["default"] == []
    assert depends_on["uniqueItems"] is True


def test_the_envelope_is_closed() -> None:
    schema = _schema()
    for where, node in _subschemas(schema):
        if node.get("type") == "object":
            assert node.get("additionalProperties") is False, where
