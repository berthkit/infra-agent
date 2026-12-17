"""docs/formats/log.md against the model of the entry (plan Z1.11.7a, step 8, condition 11)."""

import re
from pathlib import Path
from typing import get_args

from infra.domain.guard.aws_rules import Mfa
from infra.domain.log.entry import ENTRY_TYPES
from infra.domain.stage import STATUSES

PAGE = Path(__file__).resolve().parents[1] / "docs" / "formats" / "log.md"
ROW = re.compile(r"^\| `([a-z_]+)` \| (common|[a-z-]+) \| [^|]+ \|$", re.M)
NAME = re.compile(r"`([a-z-]+)`")


def _text() -> str:
    return PAGE.read_text(encoding="utf-8")


def _line(marker: str) -> list[str]:
    lines = [line for line in _text().splitlines() if line.startswith(marker)]
    assert len(lines) == 1, marker
    return NAME.findall(lines[0][len(marker) :])


def _fields(kind: str) -> set[str]:
    model = ENTRY_TYPES[kind]
    return {field.alias or name for name, field in model.model_fields.items()}


def test_the_table_of_fields_is_the_model() -> None:
    rows = ROW.findall(_text())
    names = [name for name, _ in rows]
    assert len(names) == len(set(names))
    common = {name for name, kind in rows if kind == "common"}
    assert common == set.intersection(*(_fields(kind) for kind in ENTRY_TYPES))
    for kind in ENTRY_TYPES:
        own = {name for name, row_kind in rows if row_kind == kind}
        assert common | own == _fields(kind), kind
    assert {kind for _, kind in rows} == {"common", *ENTRY_TYPES}


def test_the_statuses_are_the_statuses_of_the_code() -> None:
    assert tuple(_line("Order of the statuses:")) == STATUSES


def test_the_values_of_mfa_are_the_values_of_the_guard() -> None:
    assert tuple(_line("Values of the AWS guard:")) == get_args(Mfa)


def test_the_page_states_the_limits_of_the_chain() -> None:
    text = _text()
    for heading in ("## Limits of the chain", "## Foreign names under the prefix"):
        assert heading in text
    assert "a default value, once added, never changes" in text
