"""docs/formats/approval.md against the model of the document (plan Z1.8.3a, step 8)."""

import re
from pathlib import Path

from infra.domain.approval.document import DOCUMENT_TYPES

PAGE = Path(__file__).resolve().parents[1] / "docs" / "formats" / "approval.md"
ROW = re.compile(r"^\| `([a-z_]+)` \| (common|[a-z-]+) \| [^|]+ \|$", re.M)
KIND_ROW = re.compile(r"^\| `([a-z-]+)` \| [^|]+ \| (?:required|`null`)[^|]* \|", re.M)
NAME = re.compile(r"`([a-z-]+)`")


def _text() -> str:
    return PAGE.read_text(encoding="utf-8")


def _fields(kind: str) -> set[str]:
    model = DOCUMENT_TYPES[kind]
    return {field.alias or name for name, field in model.model_fields.items()}


def test_the_table_of_fields_is_the_model() -> None:
    rows = ROW.findall(_text())
    names = [name for name, _ in rows]
    assert len(names) == len(set(names))
    common = {name for name, kind in rows if kind == "common"}
    assert common == set.intersection(*(_fields(kind) for kind in DOCUMENT_TYPES))
    for kind in DOCUMENT_TYPES:
        own = {name for name, row_kind in rows if row_kind == kind}
        assert common | own == _fields(kind), kind
    assert {kind for _, kind in rows} == {"common", *DOCUMENT_TYPES}


def test_the_kinds_are_the_kinds_of_the_code() -> None:
    [line] = [line for line in _text().splitlines() if line.startswith("Kinds in this version:")]
    assert NAME.findall(line) == sorted(DOCUMENT_TYPES)
    assert set(KIND_ROW.findall(_text())) == set(DOCUMENT_TYPES)


def test_the_page_states_what_an_approval_entry_proves() -> None:
    text = _text()
    assert "**An `approval` entry proves the confirmation, not that the operation ran:**" in text
    assert "**first 8 characters**" in text
