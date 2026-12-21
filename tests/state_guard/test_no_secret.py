"""No value of a decrypted state leaves the readers (invariant 8; plan Z1.7.2a, conditions W1,
S1).

The sentinel lies in the fields the reader skips (outputs, attributes, ``private``,
``sensitive_attributes``, ``check_results``) and, one at a time, in every field it reads.
Every call returns a value, and the sentinel is in no ``repr``, ``str`` or JSON of it.
"""

import json
from collections.abc import Iterator
from typing import Any

import pytest
from pydantic import BaseModel

from infra.domain.state_guard import PulledState, UnreadableState, read_pulled_state
from state_guard.guard_data import FIXTURES, SENTINEL, encoded, fixture, replaced, resource, state

_MARK = SENTINEL.split("-", 1)[0]  # also a cut sentinel counts
_R = ("resources", 0)
_I = (*_R, "instances", 0)
_KINDS: list[object] = [None, True, 0, -1, 1.5, SENTINEL, [], {}, [SENTINEL], {"v": SENTINEL}]


def assert_clean(*results: object) -> None:
    for result in results:
        texts = [repr(result), str(result)]
        if isinstance(result, BaseModel):
            texts.append(result.model_dump_json())
        assert not any(_MARK in text for text in texts), texts


@pytest.mark.parametrize("name", sorted(p.name for p in FIXTURES.glob("*.json")))
def test_no_fixture_shows_a_value(name: str) -> None:
    data = fixture(name)
    assert SENTINEL.encode() in data or name in {"deposed.json", "outside-grammar.json"}
    assert_clean(read_pulled_state(data))


@pytest.mark.parametrize(
    "path",
    [
        ("version",),
        ("serial",),
        ("lineage",),
        (*_R, "mode"),
        (*_R, "type"),
        (*_R, "name"),
        (*_R, "module"),
        (*_I, "index_key"),
        (*_I, "deposed"),
        (*_I, "status"),
    ],
)
def test_a_sentinel_in_a_read_field_is_refused_and_not_shown(path: tuple[Any, ...]) -> None:
    result = read_pulled_state(encoded(replaced(state(resource()), path, SENTINEL)))
    assert isinstance(result, UnreadableState) or (
        isinstance(result, PulledState) and result.outside_grammar > 0
    )
    assert_clean(result)


def test_every_cut_of_a_fixture_is_a_value_without_the_sentinel() -> None:
    data = fixture("first-apply-partial.json")
    assert len(data) <= 1024
    for end in range(len(data)):
        assert_clean(read_pulled_state(data[:end]))


def _paths(node: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    yield path
    if isinstance(node, dict | list):
        for key, child in node.items() if isinstance(node, dict) else enumerate(node):
            yield from _paths(child, (*path, key))


def test_every_value_of_every_json_type_anywhere_is_a_value_without_the_sentinel() -> None:
    document = json.loads(fixture("first-apply-partial.json"))
    for path in list(_paths(document))[1:]:
        for kind in _KINDS:
            assert_clean(read_pulled_state(encoded(replaced(document, path, kind))))
