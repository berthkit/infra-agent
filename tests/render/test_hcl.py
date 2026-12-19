"""Identifiers, module calls and the contract of inputs (plan Z1.5.2a, T4, T5); the labels,
names, references, types and sources of the files of a stage (plan Z1.5.3a, T6, T8)."""

import re
from typing import Any, get_args

import pytest

from infra.domain.render import InputField, ModuleCall
from infra.domain.render.calls import InputType, contract_values
from infra.domain.render.hcl import (
    INPUT_TYPES,
    HclText,
    attribute_names,
    component_variable,
    hcl_identifier,
    input_reference,
    input_type,
    label,
    module_source,
    variable_label,
)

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


# --- the labels, names, references and types of plan Z1.5.3a (T8) ---------------------------


@pytest.mark.parametrize("word", ["assets", "for-each", "in", "logs-archive"])
def test_the_labels_and_the_reference_of_a_component(word: str) -> None:
    assert label(word) == HclText(f'"{word}"')
    assert variable_label(word) == HclText(f'"component_{word}"')
    assert input_reference(word, "bucket_name") == HclText(f"var.component_{word}.bucket_name")


@pytest.mark.parametrize("value", NOT_IDENTIFIERS)
def test_a_label_takes_only_an_identifier(value: str) -> None:
    for make in (label, variable_label, lambda v: input_reference(v, "base_name")):
        with pytest.raises(ValueError, match="must be an identifier") as caught:
            make(value)
        assert not value or value not in str(caught.value)


def test_the_names_of_attributes_are_padded_to_one_width() -> None:
    found = attribute_names(("a", "abc", "ab_c1"))
    assert found == (HclText("a    "), HclText("abc  "), HclText("ab_c1"))
    assert attribute_names(()) == ()


NOT_NAMES = ("A", "a-b", "a b", "_a", "1a", "", "a\n", "a.b", "a=b", '"a"', Sly("ab"))
QUOTED = ('a"b', "a${b}")  # past the first letter too (Security D2, impl-rv r1)


@pytest.mark.parametrize("value", (*NOT_NAMES, *QUOTED))
def test_a_name_of_an_attribute_is_checked_without_its_value(value: str) -> None:
    for make in (lambda v: attribute_names(("ok", v)), lambda v: input_reference("assets", v)):
        with pytest.raises(ValueError, match="outside its pattern") as caught:
            make(value)
        assert not value or value not in str(caught.value)


def test_the_names_of_attributes_are_a_tuple() -> None:
    with pytest.raises(ValueError, match="must be a tuple"):
        attribute_names(["a"])  # type: ignore[arg-type]


def test_the_types_of_inputs_are_those_of_the_calls() -> None:
    assert set(get_args(InputType)) == INPUT_TYPES
    for name in sorted(INPUT_TYPES):
        assert input_type(name) == HclText(name)


@pytest.mark.parametrize(
    "value", ["map(string)", "any", "string\n", "object({})", "", Sly("string"), None]
)
def test_any_other_type_is_refused(value: str) -> None:
    with pytest.raises(ValueError, match="no type of the generated code") as caught:
        input_type(value)
    assert not value or str(value) not in str(caught.value)


# --- the source of a module (T6; ADR-005) ---------------------------------------------------

DIGEST = "sha256:" + "a" * 64
SOURCE = f"oci://ghcr.io/example/infra-modules//aws/s3-bucket?digest={DIGEST}"


@pytest.mark.parametrize(
    "value",
    [
        SOURCE,
        f"oci://registry.example:5000/a/b.c/d_e//aws/s3-bucket?digest={DIGEST}",
        f"oci://localhost/x//scaleway/object-bucket?digest={DIGEST}",
    ],
)
def test_a_source_of_a_package_pinned_by_its_digest(value: str) -> None:
    assert module_source(value) == HclText(f'"{value}"')


@pytest.mark.parametrize(
    "value",
    [
        SOURCE.replace("a" * 64, "A" * 64),
        SOURCE.replace("a" * 64, "a" * 63),
        SOURCE.replace("a" * 64, "a" * 65),
        SOURCE.split("?")[0],
        SOURCE.replace("sha256", "sha512"),
        SOURCE.replace("ghcr.io", "GHCR.io"),
        SOURCE.replace("oci://", "git::https://"),
        "git::https://github.com/x/infra-modules//aws/s3-bucket?ref=v1",
        "../modules/aws/s3-bucket",
        "./aws/s3-bucket",
        SOURCE.replace("/example/", "/../"),
        SOURCE.replace("example", 'exa"mple'),
        SOURCE.replace("example", "exa${x}mple"),
        SOURCE + "\n",
        SOURCE + "&x=1",
        SOURCE.replace("//aws", "/aws"),
        SOURCE.replace("aws/s3-bucket", "aws/s3-bucket/x"),
        Sly(SOURCE),
    ],
)
def test_any_other_source_is_refused_without_its_value(value: str) -> None:
    with pytest.raises(ValueError, match="pinned by its digest") as caught:
        module_source(value)
    assert value not in str(caught.value) and "example" not in str(caught.value)
