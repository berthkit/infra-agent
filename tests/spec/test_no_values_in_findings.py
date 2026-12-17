"""No value of spec.yaml reaches a finding (plan Z1.3.9, D12; conditions 9, R2-1).

Each leaf of the two stages of the fixture in turn becomes a marker, numbers, booleans,
nulls and the selectors ``type`` and ``cloud`` included: one marker that is no identifier and
one shaped like an identifier, so it reaches the rules of the catalogue, of references and of
names. The marker is in no ``message``, ``location.field`` or ``location.address`` of any
finding of the environment, and every ``field`` keeps the syntax of the contract register.
"""

from collections.abc import Iterator

import pytest

from field_syntax import FIELD, check_fields
from infra.domain.results import Failed, Finding
from infra.domain.spec.environment import StageFile, stacks_in
from infra.domain.yaml_input import DataPath, parse
from spec.spec_repo import DATA_SHOWN, DATA_TEXT, SHOWN, TEXT, TODAY, catalogs, check, tenancy

MARKERS = ("ZQ Marker 7F", "zqmarker7f")


def _leaves(data: object, path: DataPath = ()) -> Iterator[DataPath]:
    if isinstance(data, dict):
        for key, value in data.items():
            yield from _leaves(value, (*path, key))
    elif isinstance(data, list):
        for index, value in enumerate(data):
            yield from _leaves(value, (*path, index))
    else:
        yield path


def _offset(text: str, line: int, column: int) -> int:
    return sum(len(row) for row in text.splitlines(keepends=True)[: line - 1]) + column - 1


def _variants(text: str, shown: str) -> Iterator[tuple[str, str]]:
    """``text`` with one leaf after another replaced by each marker, quoted."""
    parsed = parse(text, shown)
    scalars = {scalar.start: scalar for scalar in parsed.scalars}
    for path in _leaves(parsed.data):
        scalar = scalars[parsed.values[path]]
        start, end = _offset(text, *scalar.start), _offset(text, *scalar.end)
        for number, marker in enumerate(MARKERS):
            yield f"{'.'.join(map(str, path))}:{number}", f'{text[:start]}"{marker}"{text[end:]}'


def _findings(net: str, data: str) -> tuple[Finding, ...]:
    files = [StageFile(SHOWN, check(net, SHOWN)), StageFile(DATA_SHOWN, check(data, DATA_SHOWN))]
    try:
        return stacks_in(files, tenancy(), catalogs(), today=TODAY).warnings
    except Failed as exc:
        return exc.findings


CASES = [
    *((f"net:{path}", (variant, DATA_TEXT)) for path, variant in _variants(TEXT, SHOWN)),
    *((f"data:{path}", (TEXT, variant)) for path, variant in _variants(DATA_TEXT, DATA_SHOWN)),
]


def test_every_leaf_is_a_case() -> None:
    leaves = [len(list(_leaves(parse(text, "x").data))) for text in (TEXT, DATA_TEXT)]
    assert len(CASES) == len(MARKERS) * sum(leaves)
    assert {"net:spec.components.0.type:1", "data:spec.cloud:0"} <= {name for name, _ in CASES}


@pytest.mark.parametrize(("net", "data"), [case for _, case in CASES], ids=[n for n, _ in CASES])
def test_no_marker_in_a_finding(net: str, data: str) -> None:
    found = _findings(net, data)
    for finding in found:
        place = finding.location
        shown = (
            [finding.message, place.field or "", place.address or ""]
            if place
            else [finding.message]
        )
        assert not [text for text in shown for marker in MARKERS if marker.lower() in text.lower()]
    check_fields(found)


@pytest.mark.parametrize(
    ("field", "valid"),
    [
        ("spec.components[1].domain", True),
        ("environments.prod.scaleway", True),
        ("spec.<key>", True),
        ("identities.aws.plan_assumers[0].permission_set", True),
        ("--set", False),
        ("aws profile", False),
        ("parameters.", False),
        ("spec..cloud", False),
        ("[0]", False),
        ("a--b", False),
    ],
)
def test_the_pattern_of_the_register(field: str, valid: bool) -> None:
    assert bool(FIELD.fullmatch(field)) is valid
