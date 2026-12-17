"""The tags ``infra:*`` of a stage (plan Z1.3.6d: criteria 1-2, DC2; conditions 10-14 of the
plans Z1.3.6b and Z1.3.6d)."""

import string
from typing import Any

import pytest

from infra.domain import context
from infra.domain.naming import (
    PROJECT_STAGE,
    STACK_SEPARATOR,
    TAG_KEY_PUNCTUATION,
    TAG_KEYS,
    TAG_VALUE_LENGTHS,
    TAG_VALUE_PUNCTUATION,
    stack_tags,
)
from infra.domain.naming.tags import (
    TAG_CLIENT,
    TAG_ENV,
    TAG_OWNER,
    TAG_PROJECT,
    TAG_STACK,
    TAG_STAGE,
)
from infra.domain.tenancy.ids import BOOTSTRAP_PREFIX, RESERVED_PREFIX

BASE: dict[str, Any] = {
    "client": "acme",
    "project": "shop",
    "environment": "dev",
    "stage": "app",
    "owner": "platform-team",
}


def _tags(**changes: Any) -> dict[str, str]:
    return dict(stack_tags(**(BASE | changes)))


@pytest.mark.parametrize(
    ("environment", "stage", "stack"),
    [
        ("dev", "app", "acme/shop/dev/app"),
        ("project", "bootstrap", "acme/shop/project/bootstrap"),
        ("dev", "bootstrap-dev", "acme/shop/dev/bootstrap-dev"),
    ],
)
def test_infra_stack_joins_the_other_tags(environment: str, stage: str, stack: str) -> None:
    tags = stack_tags(
        client="acme", project="shop", environment=environment, stage=stage, owner="jan-kowalski"
    )
    assert tuple(tags) == TAG_KEYS
    assert dict(tags) == {
        TAG_CLIENT: "acme",
        TAG_PROJECT: "shop",
        TAG_ENV: environment,
        TAG_STAGE: stage,
        TAG_OWNER: "jan-kowalski",
        TAG_STACK: stack,
    }
    members = (tags[TAG_CLIENT], tags[TAG_PROJECT], tags[TAG_ENV], tags[TAG_STAGE])
    assert tags[TAG_STACK] == STACK_SEPARATOR.join(members)


def test_the_keys_and_the_order() -> None:
    assert TAG_KEYS == (
        "infra:client",
        "infra:project",
        "infra:env",
        "infra:stage",
        "infra:owner",
        "infra:stack",
    )


def test_the_tags_are_read_only() -> None:
    tags: Any = stack_tags(**BASE)
    with pytest.raises(TypeError):
        tags[TAG_OWNER] = "someone-else"


def test_one_constant_names_the_stage_of_the_project_level() -> None:
    """Condition 14: the directory, the reservation and bootstrap-<env> agree."""
    assert context.BOOTSTRAP == PROJECT_STAGE
    assert RESERVED_PREFIX == PROJECT_STAGE
    assert BOOTSTRAP_PREFIX == PROJECT_STAGE + "-"


@pytest.mark.parametrize(
    ("environment", "stage"),
    [
        ("dev", "bootstrap"),
        ("prod", "bootstrap-dev"),
        ("project", "bootstrap-dev"),
        ("project", "bootstrap-project"),
        ("dev", "bootstrap-project"),
        ("dev", "bootstrapper"),
        ("project", "bootstrapper"),
        ("project", "app"),
        ("project", "bootstrap2"),
    ],
)
def test_a_stage_takes_only_its_environment(environment: str, stage: str) -> None:
    """DC2: the same reservation as SPEC-STAGE-001; bootstrapper is no ordinary stage."""
    with pytest.raises(ValueError, match=r"stage|environment"):
        _tags(environment=environment, stage=stage)


def test_the_longest_bootstrap_stage_of_an_environment() -> None:
    environment = "e" * 20
    tags = _tags(environment=environment, stage=BOOTSTRAP_PREFIX + environment)
    assert tags[TAG_STAGE] == "bootstrap-" + environment


def test_the_owner_is_required() -> None:
    with pytest.raises(TypeError):
        stack_tags(client="acme", project="shop", environment="dev", stage="app")  # type: ignore[call-arg]


@pytest.mark.parametrize("owner", [None, "", "a@b.c", "jan.kowalski", "x" * 64, "Jan"])
def test_an_owner_outside_owner_id(owner: object) -> None:
    with pytest.raises(ValueError, match="owner") as caught:
        _tags(owner=owner)
    if isinstance(owner, str) and owner:
        assert owner not in str(caught.value)


@pytest.mark.parametrize("owner", ["jan-kowalski", "x" * 63])
def test_an_owner_of_owner_id(owner: str) -> None:
    assert _tags(owner=owner)[TAG_OWNER] == owner


@pytest.mark.parametrize(
    ("argument", "value"),
    [
        (argument, value)
        for argument in ("client", "project")
        for value in ("a/b", "Acme", "x" * 21, "con")
    ]
    + [("stage", "x" * 31), ("stage", "a/b")],
)
def test_every_identifier_is_checked(argument: str, value: str) -> None:
    """Condition 10: the function checks what a model would."""
    with pytest.raises(ValueError, match="identifier") as caught:
        _tags(**{argument: value})
    assert value not in str(caught.value)


@pytest.mark.parametrize("argument", sorted(BASE))
@pytest.mark.parametrize("value", [None, 7, "acme\n", "${x}", 'ac"me'])
def test_every_argument_refuses_a_foreign_value(argument: str, value: object) -> None:
    """Condition 13 (ADR-045): ValueError, never TypeError, for each argument, without the
    value in the message."""
    with pytest.raises(ValueError) as caught:
        _tags(**{argument: value})
    if isinstance(value, str):
        assert value not in str(caught.value)


def test_the_bounds_are_reached() -> None:
    """Condition 12: the longest and the shortest inputs give the bounds the catalogue
    checks, 93 for infra:stack and 63 for infra:owner."""
    longest = stack_tags(
        client="c" * 20, project="p" * 20, environment="e" * 20, stage="s" * 30, owner="o" * 63
    )
    bootstrap = stack_tags(
        client="c" * 20,
        project="p" * 20,
        environment="e" * 20,
        stage=BOOTSTRAP_PREFIX + "e" * 20,
        owner="o" * 63,
    )
    shortest = stack_tags(client="cc", project="pp", environment="ee", stage="ss", owner="oo")
    for key in TAG_KEYS:
        low, high = TAG_VALUE_LENGTHS[key]
        assert len(longest[key]) == high, key
        assert len(shortest[key]) == low, key
        assert len(bootstrap[key]) == high, key
    assert TAG_VALUE_LENGTHS[TAG_STACK] == (11, 93)
    assert TAG_VALUE_LENGTHS[TAG_OWNER] == (2, 63)


def test_the_characters_are_those_of_the_constants() -> None:
    alnum = set(string.ascii_lowercase + string.digits)
    assert TAG_KEY_PUNCTUATION == ":"
    assert TAG_VALUE_PUNCTUATION == "-/"
    assert {char for key in TAG_KEYS for char in key} <= alnum | set(TAG_KEY_PUNCTUATION)
    tags = _tags(environment="project", stage="bootstrap", owner="team-1")
    values = {char for value in tags.values() for char in value}
    assert values <= alnum | set(TAG_VALUE_PUNCTUATION)
    assert {"-", "/"} <= values
