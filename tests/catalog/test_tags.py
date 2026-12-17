"""The section tags of a catalogue (plan Z1.3.6d: criterion 3, D2-D4; review r1, conditions
15, 16 and 18).

Hits are edits of the packaged data that the model or ``catalog_problems`` rejects; misses
are the packaged files and edits they accept.
"""

import io
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError
from ruamel.yaml import YAML

from catalog.catalog_data import catalog, data
from infra.adapters.catalog import catalog_from_text, load_catalogs
from infra.domain.naming import TAG_KEYS
from infra.domain.spec.platform import catalog_problems

Edit = Callable[[Any], None]
CATALOGS = load_catalogs()


def _tags(**changes: Any) -> Any:
    value = data()
    value["tags"].update(changes)
    return value


def _without(key: str, inner: str | None = None) -> Any:
    value = data()
    if inner is None:
        del value[key]
    else:
        value[key]["sources"].remove(inner)
    return value


REJECTED: dict[str, Any] = {
    "no section at all": _without("tags"),
    "an unused source": _without("tags", "iam-tags"),
    "an unknown field": _tags(maxTags=50),
    "a length as text": _tags(keyMaxLength="127"),
    "a length as a boolean": _tags(valueMinLength=True),
    "a key of no characters": _tags(keyMaxLength=0),
    "a negative least value": _tags(valueMinLength=-1),
    "the least value above the greatest": _tags(valueMinLength=257),
    "a letter in punctuation": _tags(punctuation="_.:/=+-@a"),
    "a digit in punctuation": _tags(punctuation="_.:/=+-@1"),
    "a space in punctuation": _tags(punctuation="_.:/=+-@ "),
    "a repeated character": _tags(punctuation="_.:/=+-@-"),
    "a repeated prefix": _tags(reservedPrefixes=["aws:", "aws:"]),
    "an empty prefix": _tags(reservedPrefixes=["aws:", ""]),
    "a prefix with a space": _tags(reservedPrefixes=["a ws:"]),
    # Deferral of Z1.3.4b (:438): the other bounds of TagRules.
    "a prefix of 21 characters": _tags(reservedPrefixes=["a" * 20 + ":"]),
    "an empty punctuation": _tags(punctuation=""),
    "a value of no characters": _tags(valueMinLength=0, valueMaxLength=0),
    "a source not in sources": _tags(sources=["ec2-api-tag", "nowhere"]),
}


@pytest.mark.parametrize("name", REJECTED)
def test_the_model_rejects(name: str) -> None:
    with pytest.raises(ValidationError):
        catalog(REJECTED[name])


def test_the_packaged_files_load_with_and_without_rules() -> None:
    aws = CATALOGS["aws"].tags
    assert aws is not None
    assert (aws.key_max_length, aws.value_min_length, aws.value_max_length) == (127, 1, 256)
    assert aws.punctuation == "_.:/=+-@"
    assert aws.reserved_prefixes == ("aws:", "rds:")
    assert aws.sources == ("ec2-api-tag", "iam-tags", "rds-tagging", "tag-editor")
    assert catalog_problems(CATALOGS["aws"]) == []
    assert CATALOGS["scaleway"].tags is None  # unknown: limits with Z1.4.8, rules with Z1.4.10
    assert catalog_problems(CATALOGS["scaleway"]) == []


def test_each_source_names_its_values() -> None:
    """Condition 16: each number and prefix has a source whose title names it; the page of
    IAM is not given lengths it does not state."""
    sources = CATALOGS["aws"].sources
    assert "127" in sources["ec2-api-tag"].title
    assert "1 to 256" in sources["rds-tagging"].title
    assert "rds:" in sources["rds-tagging"].title
    assert "256" in sources["tag-editor"].title
    assert "_ . : / = + - @" in sources["tag-editor"].title
    assert "aws:" in sources["iam-tags"].title
    assert not any(char.isdigit() for char in sources["iam-tags"].title)


def test_a_platform_without_reserved_prefixes() -> None:
    """Condition 15: an empty list loads and fits (the EU provider may need it)."""
    loaded = catalog(_tags(reservedPrefixes=[]))
    assert loaded.tags is not None
    assert loaded.tags.reserved_prefixes == ()
    assert catalog_problems(loaded) == []


def _key(key: str, limit: int) -> str:
    return f"aws tags: the key {key} is longer than keyMaxLength ({limit})"


def _short(key: str) -> str:
    return f"aws tags: a value of {key} may have 2 characters, fewer than valueMinLength (3)"


def _prefix(key: str, prefix: str) -> str:
    return f"aws tags: the key {key} starts with the reserved prefix {prefix}"


def _value_prefix(prefix: str) -> str:
    return (
        f"aws tags: a value infra:* may start with the reserved prefix {prefix}, whose "
        "characters a value may have"
    )


PROBLEMS: dict[str, tuple[Any, list[str]]] = {
    "a key too long": (
        _tags(keyMaxLength=12),
        [_key("infra:project", 12)],
    ),
    "a value too short": (
        _tags(valueMinLength=3),
        [_short(key) for key in TAG_KEYS[:5]],
    ),
    "a value too long": (
        _tags(valueMaxLength=92),
        ["aws tags: a value of infra:stack may have 93 characters, more than valueMaxLength (92)"],
    ),
    "no '/'": (
        _tags(punctuation="_.:=+-@"),
        ["aws tags: the values infra:* use '/', which punctuation does not allow"],
    ),
    "no '-'": (
        _tags(punctuation="_.:/=+@"),
        ["aws tags: the values infra:* use '-', which punctuation does not allow"],
    ),
    "no ':'": (
        _tags(punctuation="_./=+-@"),
        ["aws tags: the keys infra:* use ':', which punctuation does not allow"],
    ),
    "the prefix infra:": (
        _tags(reservedPrefixes=["aws:", "infra:"]),
        [_prefix(key, "infra:") for key in TAG_KEYS],
    ),
    "the prefix INFRA: of another case": (
        _tags(reservedPrefixes=["INFRA:"]),
        [_prefix(key, "INFRA:") for key in TAG_KEYS],
    ),
    "the prefix infra:s of two keys": (
        _tags(reservedPrefixes=["infra:s"]),
        [_prefix("infra:stage", "infra:s"), _prefix("infra:stack", "infra:s")],
    ),
    "the prefix acme of a value": (_tags(reservedPrefixes=["acme"]), [_value_prefix("acme")]),
    "the prefix ACME of another case": (
        _tags(reservedPrefixes=["ACME"]),
        [_value_prefix("ACME")],
    ),
    "several rules at once, in a fixed order": (
        _tags(keyMaxLength=12, valueMaxLength=92, punctuation="_.=+-@", reservedPrefixes=["a"]),
        [
            _key("infra:project", 12),
            "aws tags: a value of infra:stack may have 93 characters, more than "
            "valueMaxLength (92)",
            "aws tags: the keys infra:* use ':', which punctuation does not allow",
            "aws tags: the values infra:* use '/', which punctuation does not allow",
            _value_prefix("a"),
        ],
    ),
}


@pytest.mark.parametrize("name", PROBLEMS)
def test_a_catalogue_that_does_not_hold_the_tags(name: str) -> None:
    value, problems = PROBLEMS[name]
    assert catalog_problems(catalog(value)) == problems


@pytest.mark.parametrize(
    "changes",
    [
        {"keyMaxLength": 13},
        {"valueMinLength": 2},
        {"valueMaxLength": 93},
        {"reservedPrefixes": ["acme:", "aws:"]},  # ':' is in no value
        {"punctuation": ":/-"},
    ],
    ids=str,
)
def test_a_catalogue_that_holds_the_tags_just(changes: dict[str, Any]) -> None:
    assert catalog_problems(catalog(_tags(**changes))) == []


def test_the_adapter_refuses_a_catalogue_that_does_not_hold_the_tags() -> None:
    out = io.StringIO()
    YAML(typ="safe", pure=True).dump(_tags(keyMaxLength=12), out)
    with pytest.raises(ValueError, match=r"the catalogue does not match spec\.yaml") as caught:
        catalog_from_text("aws", out.getvalue())
    assert _key("infra:project", 12) in str(caught.value)
