"""The field path of a finding from a walk along the model (plan Z1.3.2, D8).

The heuristic before Z1.3.2 took a union tag for a key when the data had a key of that name
(research Z1.3.2, F35, F36). The walk looks at the model's types only, so the stand-ins
below give their own path and line whatever the values are.
"""

import json
from typing import Annotated, Literal

import pytest
from pydantic import BaseModel, ConfigDict, Discriminator, Field, StrictBool, StrictInt, Tag

from infra.domain import human_file
from infra.domain.human_file import data_path, unsupported_unions
from infra.domain.results import Failed, Finding, Location
from infra.domain.spec.models import Stack
from infra.domain.tenancy import check as tenancy_check
from infra.domain.tenancy.models import Client, Project
from spec import spec_repo
from tenancy.tenancy_repo import VALID


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class _Bucket(_Base):
    type: Literal["bucket"]
    bucket: int  # a field named like the variant's tag (F35)
    versioning: StrictBool


class _Queue(_Base):
    type: Literal["queue"]
    name: str


_Item = Annotated[_Bucket | _Queue, Field(discriminator="type")]


class _Doc(_Base):
    components: tuple[_Item, ...] = ()
    by_name: Annotated[dict[str, _Item], Field(alias="byName")] = {}
    one: Annotated[_Bucket, Field(discriminator="type")] | None = None


_KIND = human_file.HumanFile(
    source="spec",
    key_name_code="SPEC-SECRET-001",
    value_code="SPEC-SECRET-002",
    credentials="a secret goes in as a reference only.",
    field_names=frozenset({"components", "byName", "one", "type", "bucket", "versioning"}),
    quote_example="16",
)
SHOWN = "projects/shop/envs/dev/stages/net/spec.yaml"


def _findings(text: str) -> list[tuple[str | None, int | None]]:
    model, findings, _ = human_file.check_text(text, SHOWN, _Doc, _KIND)
    assert model is None
    return [(f.location.field, f.location.line) for f in findings if f.location]


def test_a_field_named_like_the_tag() -> None:
    """F35: components[0].bucket at the field's line, not components[0].bucket.bucket."""
    text = 'components:\n  - type: "bucket"\n    bucket: "x"\n    versioning: true\n'
    assert _findings(text) == [("components[0].bucket", 3)]


def test_a_neighbour_of_a_field_named_like_the_tag() -> None:
    """F36: the neighbour keeps its own path and line."""
    text = 'components:\n  - type: "bucket"\n    bucket: 1\n    versioning: "maybe"\n'
    assert _findings(text) == [("components[0].versioning", 4)]


def test_a_union_in_the_values_of_a_mapping() -> None:
    text = 'byName:\n  bucket:\n    type: "bucket"\n    bucket: 1\n    versioning: 1\n'
    # The key equals the tag: still one step of the data.
    assert _findings(text) == [("byName.bucket.versioning", 5)]


def test_a_union_of_one_inside_optional() -> None:
    text = 'one:\n  type: "bucket"\n  bucket: 1\n  versioning: "no"\n'
    assert _findings(text) == [("one.versioning", 4)]


@pytest.mark.parametrize(
    ("loc", "path"),
    [
        (("components", 0, "bucket", "bucket"), ("components", 0, "bucket")),
        (("components", 1, "queue", "name"), ("components", 1, "name")),
        (("byName", "q", "queue", "name"), ("byName", "q", "name")),
        (("one", "bucket", "versioning"), ("one", "versioning")),
        # [key] is left out, as before.
        (("byName", "Q", "[key]"), ("byName", "Q")),
        # Steps that leave the model stay as they are (review r1, condition 2).
        (("nothing", "bucket", "x"), ("nothing", "bucket", "x")),
        (("components", "bucket"), ("components", "bucket")),
        (("components", 0, "other", "name"), ("components", 0, "other", "name")),
        (
            ("components", 0, "bucket", "versioning", "deeper"),
            ("components", 0, "versioning", "deeper"),
        ),
        ((0, "components"), (0, "components")),
        ((), ()),
    ],
)
def test_the_walk(loc: tuple[int | str, ...], path: tuple[int | str, ...]) -> None:
    assert data_path(_Doc, loc) == path


@pytest.mark.parametrize(
    ("model", "loc", "path"),
    [
        (Project, ("backend", "s3", "account"), ("backend", "account")),
        (Project, ("backend",), ("backend",)),
        (
            Project,
            ("environments", "dev", "aws", "account"),
            ("environments", "dev", "aws", "account"),
        ),
        (Project, ("environments", "Dev", "[key]"), ("environments", "Dev")),
        (
            Project,
            ("identities", "aws", "apply", 0, "account"),
            ("identities", "aws", "apply", 0, "account"),
        ),
        (
            Client,
            ("clouds", "aws", "login", "sso", "start_url"),
            ("clouds", "aws", "login", "start_url"),
        ),
        (Client, ("clouds", "aws", "accounts", 2), ("clouds", "aws", "accounts", 2)),
        (Stack, ("spec", "aws", "dependsOn", 1), ("spec", "dependsOn", 1)),
        (Stack, ("spec", "aws", "region"), ("spec", "region")),
        # A tag that is no variant: the error is at the union itself, so this never comes
        # from Pydantic; the walk keeps the steps.
        (Stack, ("spec", "gcp", "region"), ("spec", "gcp", "region")),
        # A missing field named like a value next to it (review r1 of plan Z1.3.1, 2).
        (Stack, ("metadata", "owner"), ("metadata", "owner")),
        # The reference of a postgres (plan Z1.3.3, condition 10).
        (
            Stack,
            ("spec", "aws", "components", 0, "postgres", "network", "ref"),
            ("spec", "components", 0, "network", "ref"),
        ),
        (
            Stack,
            ("spec", "aws", "components", 2, "postgres", "network"),
            ("spec", "components", 2, "network"),
        ),
    ],
)
def test_the_walk_on_the_formats(
    model: type[BaseModel], loc: tuple[int | str, ...], path: tuple[int | str, ...]
) -> None:
    assert data_path(model, loc) == path


@pytest.mark.parametrize("name", ["network", "ref", "postgres", "stage"])
def test_a_component_named_like_the_reference(name: str) -> None:
    """A component named network or ref keeps the path and line of its reference."""
    text = spec_repo.edit(
        ('name: "db"', f'name: "{name}"'),
        ("stage.net.main.privateNetwork", "stage.net.main"),
        text=spec_repo.DATA_TEXT,
    )
    _, findings, _ = spec_repo.check(text, spec_repo.DATA_SHOWN)
    assert [(f.location.field, f.location.line) for f in findings if f.location] == [
        ("spec.components[0].network.ref", 19)
    ]


def test_every_union_of_the_formats_can_be_walked() -> None:
    """Condition 3: each union of two or more members besides None has a discriminator that
    names a field, so data_path can leave its tag out."""
    assert unsupported_unions(Client, Project, Stack) == []


class _A(_Base):
    kind: Literal["a"]


class _B(_Base):
    kind: Literal["b"]


class _FieldDiscriminator(_Base):
    value: _A | _B = Field(discriminator="kind")


class _ItemDiscriminator(_Base):
    values: tuple[Annotated[_A | _B, Field(discriminator="kind")], ...]


class _OneVariant(_Base):
    value: Annotated[_A, Field(discriminator="kind")]


class _InsideOptional(_Base):
    value: Annotated[_A | _B, Field(discriminator="kind")] | None = None


class _NoDiscriminator(_Base):
    value: _A | _B


class _TextOrNumber(_Base):
    value: str | int


class _NestedNoDiscriminator(_Base):
    inner: tuple[_NoDiscriminator, ...]


def _kind_of(value: object) -> str:
    return str(value.get("kind") if isinstance(value, dict) else getattr(value, "kind", ""))


class _Callable(_Base):
    """F37: a callable discriminator with tags, out of scope (plan Z1.3.2, decision 4)."""

    value: Annotated[Annotated[_A, Tag("a")] | Annotated[_B, Tag("b")], Discriminator(_kind_of)]


@pytest.mark.parametrize(
    "model", [_FieldDiscriminator, _ItemDiscriminator, _OneVariant, _InsideOptional]
)
def test_supported_unions(model: type[BaseModel]) -> None:
    assert unsupported_unions(model) == []


@pytest.mark.parametrize(
    ("model", "found"),
    [
        (_NoDiscriminator, ["_NoDiscriminator.value"]),
        (_TextOrNumber, ["_TextOrNumber.value"]),
        (_NestedNoDiscriminator, ["_NoDiscriminator.value"]),
        (_Callable, ["_Callable.value"]),
    ],
)
def test_unsupported_unions(model: type[BaseModel], found: list[str]) -> None:
    assert unsupported_unions(model) == found


@pytest.mark.parametrize(
    ("model", "loc", "path"),
    [
        (_FieldDiscriminator, ("value", "b", "kind"), ("value", "kind")),
        (_ItemDiscriminator, ("values", 3, "a", "kind"), ("values", 3, "kind")),
        (_OneVariant, ("value", "a", "kind"), ("value", "kind")),
        (_InsideOptional, ("value", "b", "kind"), ("value", "kind")),
    ],
)
def test_the_walk_of_each_supported_form(
    model: type[BaseModel], loc: tuple[int | str, ...], path: tuple[int | str, ...]
) -> None:
    assert data_path(model, loc) == path


# --- messages (plan Z1.3.2, D9, D10) ------------------------------------------------------


def test_the_quote_example_of_tenancy_is_an_account_number() -> None:
    text = (VALID / "s3" / "client.yaml").read_text(encoding="utf-8")
    text = text.replace('"012345678901", ', "12345, ", 1)
    _, findings, _ = tenancy_check.check_text(text, "client.yaml", Client)
    assert [f.message for f in findings] == [
        'Must be text: put the value in quotes, e.g. "012345678901".'
    ]


def test_the_quote_example_of_spec_is_a_version() -> None:
    _, findings, _ = spec_repo.check(spec_repo.edit(('"platform-team"', "123")))
    assert [f.message for f in findings] == ['Must be text: put the value in quotes, e.g. "16".']


class _Numbers(_Base):
    days: Annotated[StrictInt, Field(ge=1, le=35)] | None
    size: Annotated[StrictInt, Field(ge=5, le=100000, multiple_of=5)]
    flag: StrictBool


_NUMBERS_KIND = human_file.HumanFile(
    source="spec",
    key_name_code="SPEC-SECRET-001",
    value_code="SPEC-SECRET-002",
    credentials="a secret goes in as a reference only.",
    field_names=frozenset({"days", "size", "flag"}),
    quote_example="16",
)
WHOLE = "Must be a whole number, without quotes."


@pytest.mark.parametrize(
    ("days", "size", "flag", "messages"),
    [
        ('"14"', "20", "true", {"days": WHOLE}),
        ("14.0", "20", "true", {"days": WHOLE}),
        ("true", "20", "true", {"days": WHOLE}),
        ("0", "20", "true", {"days": "Must be at least 1."}),
        ("36", "20", "true", {"days": "Must be at most 35."}),
        ("null", "0", "true", {"size": "Must be at least 5."}),
        ("null", "100005", "true", {"size": "Must be at most 100000."}),
        ("null", "12", "true", {"size": "Must be a multiple of 5."}),
        ("null", "21", "true", {"size": "Must be a multiple of 5."}),
        ("null", '"20"', "true", {"size": WHOLE}),
        ("null", "20.0", "true", {"size": WHOLE}),
        ("null", "20", '"true"', {"flag": "Must be true or false, without quotes."}),
        ("null", "20", "1", {"flag": "Must be true or false, without quotes."}),
    ],
)
def test_messages_of_numbers_name_the_limit_not_the_value(
    days: str, size: str, flag: str, messages: dict[str, str]
) -> None:
    text = f"days: {days}\nsize: {size}\nflag: {flag}\n"
    model, findings, _ = human_file.check_text(text, SHOWN, _Numbers, _NUMBERS_KIND)
    assert model is None
    found = {f.location.field: f.message for f in findings if f.location and f.location.field}
    assert found == messages
    for value in (days, size, flag):
        # The limits and words of the messages themselves aside, no value is repeated.
        if value not in {"1", "5", "35", "100000", "true", '"true"', "null", "20"}:
            assert all(value.strip('"') not in message for message in found.values())


@pytest.mark.parametrize("model", [Client, Project])
def test_the_tenancy_formats_have_no_numbers_but_budgets(model: type[BaseModel]) -> None:
    """Condition 10: the new messages of numbers cannot change an older message of
    client.yaml or project.yaml. The only number is a budget's amount (plan Z1.3.10b, D2),
    whose messages are the limits."""
    schema = model.model_json_schema(by_alias=True)
    budget = schema.get("$defs", {}).pop("Budget", None)
    assert (budget is None) == (model is Client)
    text = json.dumps(schema)
    for word in ('"integer"', '"number"', "minimum", "maximum", "multipleOf"):
        assert word not in text
    if budget is not None:
        assert budget["properties"]["amount"]["type"] == "integer"


# --- raise_findings and Validated (plan Z1.3.5, D3; review r1, condition 1) ---------------


def _finding(severity: str, code: str, line: int) -> Finding:
    location = Location(path=SHOWN, line=line)
    return Finding.model_validate(
        {
            "source": "spec",
            "severity": severity,
            "code": code,
            "message": "m.",
            "location": location,
        }
    )


def test_raise_findings_returns_warnings_unique_in_canonical_order() -> None:
    late, early, info = (
        _finding("warning", "SPEC-B-001", 9),
        _finding("warning", "SPEC-A-001", 3),
        _finding("info", "SPEC-A-002", 1),
    )
    assert human_file.raise_findings([info, late, early, late]) == (early, late, info)


def test_raise_findings_of_nothing_is_empty() -> None:
    assert human_file.raise_findings([]) == ()


def test_an_error_raises_with_the_warnings() -> None:
    warning, error = _finding("warning", "SPEC-A-001", 1), _finding("error", "SPEC-B-001", 2)
    with pytest.raises(Failed) as caught:
        human_file.raise_findings([warning, error, warning])
    assert caught.value.findings == (error, warning)


@pytest.mark.parametrize("severity", ["blocked", "approval_required"])
def test_a_decision_in_a_check_of_a_file_is_a_bug(severity: str) -> None:
    found = [_finding("error", "SPEC-A-001", 1), _finding(severity, "SPEC-B-001", 2)]
    with pytest.raises(ValueError, match="no blocked or approval_required"):
        human_file.raise_findings(found)


def _valid(name: str) -> str:
    return (VALID / "s3" / name).read_text(encoding="utf-8")


def test_a_warning_of_tenancy_is_never_lost() -> None:
    """Condition 1: the rules of client.yaml and project.yaml give errors only, so a warning
    reaching client_of, project_of or tenancy_of is a bug, not a silent pass."""
    warning = [_finding("warning", "TENANCY-A-001", 1)]
    client, _, parsed = tenancy_check.check_text(_valid("client.yaml"), "client.yaml", Client)
    shown = "projects/shop/project.yaml"
    project, _, project_parsed = tenancy_check.check_text(_valid(shown), shown, Project)
    assert client is not None and project is not None
    with pytest.raises(RuntimeError, match="warning"):
        tenancy_check.client_of((client, warning, parsed))
    with pytest.raises(RuntimeError, match="warning"):
        tenancy_check.project_of((project, warning, project_parsed))
    with pytest.raises(RuntimeError, match="warning"):
        tenancy_check.tenancy_of((client, warning, parsed), (project, [], project_parsed), "shop")
    assert tenancy_check.client_of((client, [], parsed)) == client
