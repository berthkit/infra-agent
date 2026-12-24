"""The section ``switches`` of the catalogue: each setting of an AWS service compared with the
options of a platform. Facts only: a text of the tests is made up, and an assessment, a text in
another language or a mark of our work has no key in the model."""

import json
import re
from collections.abc import Iterator
from typing import Any

import pytest
from pydantic import ValidationError

from catalog.catalog_data import catalog, data
from infra.adapters.catalog import catalog_dir, catalog_from_text, load_catalogs
from infra.domain.catalog.models import PLATFORMS, Catalog, DifferenceFact
from spec.eu_data import named_sources

# What the public catalogue never holds.
FORBIDDEN = ("gives", "loses", "impact", "blocksWhen", "pl", "reviewedBy", "inventory")
SCALEWAY = load_catalogs()["scaleway"]
# Every compared setting of Amazon S3 with its state, in the order of the rows: a change of a
# state, a new row or a lost one changes this list too.
S3 = {
    "same": "read-after-write-consistency object-lock lifecycle-incomplete-multipart cors-rules",
    "differs": """object-size-and-multipart bucket-count-and-names request-rate storage-classes
        zone-failure archive-restore versioning lifecycle-expiration lifecycle-transitions
        default-encryption customer-key-encryption customer-provided-key-block bucket-policy-model
        tls-required-by-policy private-access-from-vpc static-website
        conditional-writes-and-checksums object-and-bucket-tags request-logs metrics-and-alarms""",
    "absent": """bucket-replication dual-layer-encryption block-public-access object-ownership
        cross-account-access access-points event-notifications configuration-change-record
        storage-analytics-and-transfer""",
    "not-assessed": """durability-and-sla mfa-delete object-lock-bypass-and-event-hold
        lifecycle-retained-versions encryption-required-by-policy presigned-url-validity
        website-redirects""",
}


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
        (option("same", caveat="a <b>made-up</b> text"), "string_pattern_mismatch"),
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
        ({"name": "a <b>made-up</b> name"}, "match pattern"),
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


# --- the packaged data ----------------------------------------------------------------------


def keys_of(node: object) -> Iterator[str]:
    if isinstance(node, dict):
        yield from node
        for child in node.values():
            yield from keys_of(child)
    elif isinstance(node, list):
        for child in node:
            yield from keys_of(child)


def test_the_files_hold_facts_only() -> None:
    """Only the files of the platforms, since the reader skips a directory without a word."""
    assert sorted(entry.name for entry in catalog_dir().iterdir()) == [
        f"{platform}.yaml" for platform in PLATFORMS
    ]
    for platform in PLATFORMS:
        assert not set(FORBIDDEN) & set(keys_of(data(platform)))
    assert load_catalogs()["aws"].switches == {}


def test_every_switch_of_s3_has_its_state() -> None:
    found = {
        key: switch.options["object-storage"].state for key, switch in SCALEWAY.switches.items()
    }
    assert found == {key: state for state, keys in S3.items() for key in keys.split()}
    assert len(found) == 40
    assert {switch.applies_to for switch in SCALEWAY.switches.values()} == {("s3",)}
    assert [switch.row for switch in SCALEWAY.switches.values()] == list(range(1, 41))


def test_the_sources_prove_their_side() -> None:
    """AWS is proved by its own pages, the platform by its documentation at a commit."""
    documentation = r"scaleway/docs-content@[0-9a-f]{12,40}:\S+"
    for key, switch in SCALEWAY.switches.items():
        for source in switch.aws.sources:
            host = SCALEWAY.sources[source].ref.split("/")[2]
            assert host in {"docs.aws.amazon.com", "aws.amazon.com"}, key
        for option_of in switch.options.values():
            for source in option_of.sources:
                assert re.fullmatch(documentation, SCALEWAY.sources[source].ref), key
        assert all(SCALEWAY.sources[source].read.year >= 2026 for source in switch.used_sources())


def test_nothing_ties_a_parameter_to_the_switches_yet() -> None:
    for service in {service for s in SCALEWAY.switches.values() for service in s.applies_to}:
        for found in SCALEWAY.equivalents[service].options:
            states = {entry.state for entry in (found.parameters or {}).values()}
            assert found.value != "full" and "same" not in states, (
                f"{service} {found.id}: a parameter that is the same, or an option that is full, "
                "needs a rule that ties the parameters to the switches, and ADR-038 has to say so"
            )


@pytest.mark.parametrize(
    ("difference", "switches", "numbers"),
    [
        ("bucket-limits", ["object-size-and-multipart"], "48.8 5 10,000 1,000"),
        ("bucket-limits", ["bucket-count-and-names", "request-rate"], "10,000 100 1,000 3,000"),
        ("bucket-tags-map", ["object-and-bucket-tags"], "50 10"),
        ("bucket-request-logs-without-identity", ["request-logs"], "7 1 1825"),
        ("bucket-policy-allow-only", ["bucket-policy-model"], "2023-04-17"),
    ],
)
def test_a_fact_told_twice_has_the_same_numbers(
    difference: str, switches: list[str], numbers: str
) -> None:
    fact = SCALEWAY.differences[difference]
    assert isinstance(fact, DifferenceFact)
    told = " ".join(
        SCALEWAY.switches[key].options["object-storage"].difference or "" for key in switches
    )
    for number in numbers.split():
        for text in (fact.text, told):
            assert re.search(rf"(?<![\d.,]){re.escape(number)}(?![\d]|[.,]\d)", text), number
