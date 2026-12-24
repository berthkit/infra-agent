"""The section ``switches`` of the catalogue: each setting of an AWS service compared with the
options of a platform. Facts only: a text of the tests is made up, and an assessment, a text in
another language or a mark of our work has no key in the model."""

import json
import re
from typing import Any

import pytest
from pydantic import ValidationError

from catalog.catalog_data import catalog, data
from infra.adapters.catalog import catalog_from_text
from infra.domain.catalog.models import Catalog
from spec.eu_data import named_sources

# What the public catalogue never holds.
FORBIDDEN = ("gives", "loses", "impact", "blocksWhen", "pl", "reviewedBy", "inventory")


def option(state: str = "absent", **changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "state": state,
        "basis": None if state == "not-assessed" else "explicit",
        "difference": None if state == "same" else "A made-up difference.",
        "caveat": None,
        "sources": [] if state == "not-assessed" else ["scw-regions"],
    }
    return base | changes


def switch(**changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "row": 1,
        "group": "made-up",
        "name": "A made-up switch",
        "appliesTo": ["s3"],
        "aws": {"fields": ["s3.GetMadeUp.Rules[].Value"], "sources": ["scw-regions"]},
        "aspects": ["security"],
        "options": {"object-storage": option()},
    }
    return base | changes


def value_with(switches: dict[str, Any], **changes: Any) -> Any:
    """The data of the platform with other switches, and only the sources it then uses."""
    value = data("scaleway") | {"switches": switches} | changes
    used = set(named_sources({k: v for k, v in value.items() if k != "sources"}))
    value["sources"] = {k: v for k, v in value["sources"].items() if k in used}
    return value


def load(switches: dict[str, Any]) -> Catalog:
    """Through the reader of the files: JSON is YAML, but for the quotes of a date."""
    text = json.dumps(value_with(switches), default=str)
    return catalog_from_text("scaleway", re.sub(r'"(\d{4}-\d\d-\d\d)"', r"\1", text))


@pytest.mark.parametrize("key", FORBIDDEN)
@pytest.mark.parametrize("place", ["entry", "aws", "option"])
def test_no_private_field_in_the_catalogue(place: str, key: str) -> None:
    entry = switch()
    assert load({"made-up": entry}).switches["made-up"].row == 1
    {"entry": entry, "aws": entry["aws"], "option": entry["options"]["object-storage"]}[place][
        key
    ] = "made up"
    with pytest.raises(ValueError, match="Extra inputs are not permitted"):
        load({"made-up": entry})


@pytest.mark.parametrize("platform", ["aws", "scaleway"])
def test_the_section_has_no_default(platform: str) -> None:
    value = data(platform)
    del value["switches"]
    with pytest.raises(ValidationError, match="switches"):
        catalog(value)


@pytest.mark.parametrize(
    "good",
    [
        option("same"),
        option("same", caveat="Only in one made-up case."),
        option("differs"),
        option("absent", basis="list"),
        option("not-assessed"),
        option("not-assessed", sources=["scw-regions"]),
    ],
)
def test_a_state_with_its_proof(good: dict[str, Any]) -> None:
    found = catalog(value_with({"made-up": switch(options={"object-storage": good})}))
    assert found.switches["made-up"].options["object-storage"].state == good["state"]


@pytest.mark.parametrize(
    ("bad", "message"),
    [
        (option("same", basis="list"), "same needs the basis explicit"),
        (option("not-assessed", basis="list"), "null belongs to not-assessed"),
        (option("differs", basis=None), "null belongs to not-assessed"),
        (option("absent", sources=[]), "needs a source"),
        (option("same", sources=[]), "needs a source"),
        (option("same", difference="Made up."), "difference is null at same"),
        (option("absent", difference=None), "difference is null at same"),
        (option("not-assessed", difference=None), "difference is null at same"),
        (option("differs", caveat="Made up."), "caveat is only for same"),
        (option(difference="a <b>made-up</b> text"), "string_pattern_mismatch"),
        (option(difference={"en": "made up"}), "string_type"),
        (option(sources=["scw-regions", "scw-regions"]), "must not repeat"),
    ],
)
def test_a_state_without_its_proof(bad: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError) as caught:
        catalog(value_with({"made-up": switch(options={"object-storage": bad})}))
    (error,) = caught.value.errors()
    assert message in f"{error['type']} {error['msg']}"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"row": 0}, "greater than or equal to 1"),
        ({"appliesTo": []}, "at least one item"),
        ({"appliesTo": ["sqs"]}, "Input should be"),
        ({"aspects": []}, "at least one item"),
        ({"aspects": ["price"]}, "Input should be"),
        ({"aws": {"fields": ["s3:GetMadeUp"], "sources": ["scw-regions"]}}, "match pattern"),
        ({"aws": {"fields": [], "sources": []}}, "at least one item"),
        ({"aws": {"fields": [], "sources": ["no-such"]}}, "must be in sources"),
        ({"options": {}}, "made-up: a state for each option of its services"),
        (
            {"options": dict.fromkeys(("object-storage", "kapsule"), option())},
            "made-up: a state for each option of its services",
        ),
        ({"appliesTo": ["s3", "vpc"]}, "made-up: a state for each option of its services"),
    ],
)
def test_a_switch_that_does_not_load(change: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        catalog(value_with({"made-up": switch(**change)}))


def test_a_service_without_options_has_no_switch() -> None:
    with pytest.raises(ValidationError, match="made-up: a state for each option"):
        catalog(value_with({"made-up": switch(options={})}, equivalents={}))
