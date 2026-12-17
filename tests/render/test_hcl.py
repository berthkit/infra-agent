"""Identifiers, module calls and the contract of inputs (plan Z1.5.2a, T4, T5)."""

import re
from typing import Any

import pytest

from infra.domain.render import InputField, ModuleCall
from infra.domain.render.calls import contract_values
from infra.domain.render.hcl import component_variable, hcl_identifier

# Names OpenTofu reserves for a variable (research F11), then words of HCL and of OpenTofu
# (plan-rv-security, trial B): all of them are valid identifiers of a component.
WORDS = (
    *("source", "version", "providers", "provider", "count", "locals", "lifecycle"),
    *("null", "true", "false", "for", "in", "if", "each", "self", "path", "terraform", "var"),
    *("local", "module", "data", "resource", "depends-on", "for-each"),
)


class Sly(str):
    """Text that passes a check by its characters and is something else in an f-string."""

    def __str__(self) -> str:
        return "${marker}"


class SlyList(list[str]):
    """A list that its own class could change after a check."""


NOT_IDENTIFIERS = (
    *("${x}", 'a"b', "assets\n", "a_b", "a.b", "", "a--b", "nul", "a" * 21, "Assets"),
    chr(0x0430) + "ssets",  # the Cyrillic letter that looks like a
    Sly("assets"),
)
TEXT, NUMBER = InputField("string", False), InputField("number", True)
CALL: dict[str, Any] = {
    "component": "assets",
    "variable": "component_assets",
    "module": "aws/s3-bucket",
    "fields": (("age", NUMBER), ("name", TEXT)),
}
MARK = "marker-value"


@pytest.mark.parametrize("word", WORDS)
def test_a_reserved_word_gives_a_valid_variable(word: str) -> None:
    assert hcl_identifier(word) == word
    assert component_variable(word) == f"component_{word}"
    assert re.fullmatch(r"component_[a-z][a-z0-9-]*", component_variable(word))


@pytest.mark.parametrize("value", NOT_IDENTIFIERS)
def test_anything_else_is_refused_without_its_value(value: str) -> None:
    for make in (hcl_identifier, component_variable):
        with pytest.raises(ValueError, match="must be an identifier") as caught:
            make(value)
        assert not value or value not in str(caught.value)


def test_the_limits_of_the_length() -> None:
    for length in (2, 20):
        assert hcl_identifier("a" * length) == "a" * length
    for length in (1, 21):
        with pytest.raises(ValueError, match="must be an identifier"):
            hcl_identifier("a" * length)


def test_a_call_with_valid_fields() -> None:
    assert ModuleCall(**CALL).component == "assets"


@pytest.mark.parametrize(
    "change",
    [
        {"component": "${x}", "variable": "component_${x}"},
        {"variable": "component_logs"},
        {"variable": "assets"},
        {"module": "../s3-bucket"},
        {"module": "aws/../s3-bucket"},
        {"module": "aws/s3-bucket\n"},
        {"module": 'aws/s3"bucket'},
        {"fields": ()},
        {"fields": (("name", TEXT), ("age", NUMBER))},
        {"fields": (("name", TEXT), ("name", TEXT))},
        {"fields": (("na-me", TEXT),)},
        {"fields": (("name\n", TEXT),)},
        {"fields": (("name", InputField("any", False)),)},  # type: ignore[arg-type]
        {"fields": (("name", InputField("string", "no")),)},  # type: ignore[arg-type]
        # Equal to valid values, but of another class (impl-rv-security, D1).
        {"component": Sly("assets")},
        {"variable": Sly("component_assets")},
        {"module": Sly("aws/s3-bucket")},
        {"fields": [("age", NUMBER), ("name", TEXT)]},
        {"fields": (["name", TEXT],)},
        {"fields": (("name", TEXT, TEXT),)},
        {"fields": ((Sly("name"), TEXT),)},
        {"fields": (("name", InputField(Sly("string"), False)),)},  # type: ignore[arg-type]
    ],
)
def test_a_call_refuses_every_wrong_field(change: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"module call|must be an identifier") as caught:
        ModuleCall(**(CALL | change))
    for value in change.values():
        assert not isinstance(value, str) or value not in str(caught.value)


CONTRACT = {
    "name": TEXT,
    "on": InputField("bool", False),
    "age": NUMBER,
    "to": InputField("list(string)", False),
}
VALUES: dict[str, Any] = {"to": [MARK], "name": MARK, "on": True, "age": 1}


def test_values_of_the_contract_come_back_sorted() -> None:
    assert list(contract_values(CONTRACT, VALUES).items()) == sorted(VALUES.items())
    assert contract_values(CONTRACT, VALUES | {"age": None, "to": []})["age"] is None


@pytest.mark.parametrize(
    "values",
    [
        {name: value for name, value in VALUES.items() if name != "age"},
        VALUES | {MARK: MARK},
        VALUES | {"name": None},
        VALUES | {"on": None},
        VALUES | {"to": None},
        VALUES | {"age": True},
        VALUES | {"age": 1.0},
        VALUES | {"age": MARK},
        VALUES | {"on": 1},
        VALUES | {"name": 1},
        VALUES | {"to": MARK},
        VALUES | {"to": [MARK, 1]},
        VALUES | {"to": SlyList([MARK])},
    ],
)
def test_values_outside_the_contract_are_refused(values: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="of its contract") as caught:
        contract_values(CONTRACT, values)
    assert MARK not in str(caught.value)
