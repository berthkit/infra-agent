"""The reader of ``tofu state pull`` (plan Z1.7.2a, D2, D3, D10; conditions W3-W5, FW4)."""

import itertools
from typing import Any

import pytest

from infra.domain.approval.resource import MAX_ADDRESS, is_address
from infra.domain.log.entry import SERIAL_MAX
from infra.domain.state_guard import NoState, PulledState, UnreadableState, read_pulled_state
from state_guard.guard_data import (
    BUCKET_ADDRESS,
    EMPTY_LINEAGE,
    FIRST_LINEAGE,
    FULL_ADDRESSES,
    FULL_LINEAGE,
    encoded,
    fixture,
    replaced,
    resource,
    state,
)


def _read(document: object) -> PulledState | NoState | UnreadableState:
    return read_pulled_state(encoded(document))


@pytest.mark.parametrize(
    ("name", "lineage", "serial", "addresses", "outside", "deposed"),
    [
        ("stage-full.json", FULL_LINEAGE, 7, FULL_ADDRESSES, 0, 0),
        ("first-apply-partial.json", FIRST_LINEAGE, 3, (BUCKET_ADDRESS,), 0, 0),
        ("first-apply-empty.json", EMPTY_LINEAGE, 1, (), 0, 0),
        ("outside-grammar.json", FIRST_LINEAGE, 2, (BUCKET_ADDRESS,), 1, 0),
        ("deposed.json", FIRST_LINEAGE, 4, (BUCKET_ADDRESS,), 0, 1),
    ],
)
def test_a_fixture_gives_its_lineage_serial_and_addresses(
    name: str, lineage: str, serial: int, addresses: tuple[str, ...], outside: int, deposed: int
) -> None:
    expected = PulledState(
        lineage=lineage,
        serial=serial,
        addresses=addresses,
        outside_grammar=outside,
        deposed=deposed,
    )
    assert read_pulled_state(fixture(name)) == expected


def test_only_empty_output_is_no_state() -> None:
    assert read_pulled_state(b"") == NoState()
    assert read_pulled_state(b"\n") == UnreadableState(reason="json")


def _with(path: tuple[Any, ...], value: object) -> Any:
    """The minimal state with one value set (or removed, for ``...``) at ``path``."""
    return replaced(state(resource()), path, value)


_R = ("resources", 0)
_I = (*_R, "instances", 0)
_BAD: list[tuple[str, bytes | dict[str, Any]]] = [
    ("json", b"null"),
    ("json", b"[]"),
    ("json", b"\xef\xbb\xbf" + encoded(state())),
    ("json", encoded(state()).decode("utf-8").encode("utf-16")),
    ("json", encoded(state()).decode("utf-8").encode("utf-16-be")),
    ("json", encoded(state()).decode("utf-8").encode("utf-32")),
    ("json", b"\xff\xfe"),
    ("json", b'{"lineage": "%s", "lineage": "%s"}' % (FIRST_LINEAGE.encode(), b"x")),
    ("json", encoded(state())[:-1] + b', "outputs2": NaN}'),
    ("json", encoded(state())[:-1] + b', "outputs2": -Infinity}'),
    ("json", b"[" * 200_000),
    ("json", encoded(state()) + b"{}"),  # a second document after the first
    ("json", encoded(state(outputs={"v": "x"})).replace(b'"x"', b'"\xff"')),  # bad UTF-8
    ("json", b'{"serial": 1' + b"0" * 5000 + b"}"),
    ("json", _with(("Lineage",), FIRST_LINEAGE)),
    ("json", _with(("SERIAL",), 1)),
    ("json", _with(("Resources",), [])),
    ("json", _with(("Version",), 4)),
    ("json", _with(("\u017ferial",), 1)),  # "\u017f" folds to "s" (casefold, O7)
    ("json", _with(("re\u017fources",), [])),
    ("version", _with(("version",), 3)),
    ("version", _with(("version",), 5)),
    ("version", _with(("version",), "4")),
    ("version", _with(("version",), 4.0)),
    ("version", _with(("version",), ...)),
    ("lineage", _with(("lineage",), FIRST_LINEAGE.upper())),
    ("lineage", _with(("lineage",), FIRST_LINEAGE + "\n")),
    ("lineage", _with(("lineage",), FIRST_LINEAGE.replace("-", ""))),
    ("lineage", _with(("lineage",), ...)),
    ("serial", _with(("serial",), True)),
    ("serial", _with(("serial",), -1)),
    ("serial", _with(("serial",), SERIAL_MAX + 1)),
    ("serial", _with(("serial",), "7")),
    ("serial", _with(("serial",), 7.0)),
    ("resources", _with(("resources",), {})),
    ("resources", _with(("resources",), ...)),
    ("resources", _with(_R, "x")),
    ("resources", _with((*_R, "mode"), "ephemeral")),
    ("resources", _with((*_R, "mode"), ...)),
    ("resources", _with((*_R, "type"), 1)),
    ("resources", _with((*_R, "name"), None)),
    ("resources", _with((*_R, "module"), None)),
    ("resources", _with((*_R, "Mode"), "data")),
    ("resources", _with((*_R, "Type"), "aws_x")),
    ("resources", _with((*_R, "Name"), "x")),
    ("resources", _with((*_R, "Module"), "module.a")),
    ("resources", _with((*_R, "Instances"), [])),
    ("resources", _with((*_R, "in\u017ftances"), [])),
    ("instances", _with((*_R, "instances"), {})),
    ("instances", _with((*_R, "instances"), ...)),
    ("instances", _with(_I, [])),
    ("instances", _with((*_I, "index_key"), 1.0)),
    ("instances", _with((*_I, "index_key"), {})),
    ("instances", _with((*_I, "index_key"), True)),
    ("instances", _with((*_I, "index_key"), False)),
    ("instances", _with((*_I, "index_key"), None)),
    ("instances", _with((*_I, "status"), "ready")),
    ("instances", _with((*_I, "deposed"), 1)),
    ("instances", _with((*_I, "deposed"), "1A2B3C4D")),
    ("instances", _with((*_I, "Index_Key"), 0)),
    ("instances", _with((*_I, "Status"), "tainted")),
    ("instances", _with((*_I, "Deposed"), "1a2b3c4d")),
    ("instances", _with((*_I, "\u017ftatus"), "tainted")),
    ("instances", state(resource(instances=[{}, {}]))),
]


@pytest.mark.parametrize(("reason", "data"), _BAD)
def test_a_bad_input_gives_its_reason_and_never_raises(
    reason: str, data: bytes | dict[str, Any]
) -> None:
    raw = data if isinstance(data, bytes) else encoded(data)
    assert read_pulled_state(raw) == UnreadableState(reason=reason)


@pytest.mark.parametrize(
    "fields",
    [
        {"type": "module.a.aws_x"},  # injection with a dot (D3)
        {"name": "a.b"},
        {"name": "x[0]"},
        {"module": "module.a.aws_s3_bucket.b"},
        {"module": ""},
        {"module": "module.a\n"},
        {"type": "AWS_x"},
        {"type": "aws_\u017fx"},  # a letter outside ASCII
        {"type": "data"},
        {"type": ""},
        {"name": "n" * MAX_ADDRESS},
        {"instances": [{"index_key": "Prod Key"}]},
        {"instances": [{"index_key": 'a"]'}]},
        {"instances": [{"index_key": ""}]},
        {"instances": [{"index_key": "\uff10"}]},  # a full-width digit
        {"instances": [{"index_key": -1}]},
        {"instances": [{"index_key": 10**9}]},
    ],
)
def test_a_part_outside_the_grammar_is_counted_and_never_an_address(
    fields: dict[str, Any],
) -> None:
    result = _read(state(resource(**fields)))
    assert isinstance(result, PulledState)
    assert (result.addresses, result.outside_grammar) == ((), 1)


def test_every_address_made_of_valid_parts_is_an_address_of_approvals() -> None:
    modules = [None, "module.a", 'module.a_1[0].module.b-2["x-y"]']
    keys: list[object] = [None, 0, 999_999_999, "a-b", "0"]
    for module, kind, name, key in itertools.product(modules, ["aws_x", "_t"], ["n", "a-1"], keys):
        instance = {} if key is None else {"index_key": key}
        fields: dict[str, Any] = {"type": kind, "name": name, "instances": [instance]}
        result = _read(state(resource(**fields | ({} if module is None else {"module": module}))))
        assert isinstance(result, PulledState)
        assert result.outside_grammar == 0
        assert len(result.addresses) == 1
        assert is_address(result.addresses[0])


def test_data_sources_and_deposed_objects_are_not_addresses() -> None:
    data = resource(mode="data", type="Not A Type", instances="not even a list")
    deposed = resource(instances=[{"deposed": "0a1b2c3d"}, {"status": "tainted"}])
    result = _read(state(data, deposed))
    assert result == PulledState(
        lineage=FIRST_LINEAGE,
        serial=1,
        addresses=("aws_s3_bucket.this",),
        outside_grammar=0,
        deposed=1,
    )


def test_an_empty_deposed_key_is_the_current_object() -> None:
    result = _read(state(resource(instances=[{"deposed": ""}])))
    assert isinstance(result, PulledState)
    assert (result.addresses, result.deposed) == (("aws_s3_bucket.this",), 0)
