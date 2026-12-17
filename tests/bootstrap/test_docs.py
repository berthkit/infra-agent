"""docs/formats/bootstrap.md against the code (plan Z1.3.10b, step 5)."""

import re
from pathlib import Path

from infra.domain.bootstrap.fields import FIELDS

PAGE = Path(__file__).resolve().parents[2] / "docs" / "formats" / "bootstrap.md"
ROW = re.compile(r"^\| `([^`]+)` \| (trust|warning|outside) \| ([^|]+) \| ([^|]+) \|$", re.M)


def _place(cell: str) -> str | None:
    cell = cell.strip()
    return None if cell == "—" else cell.strip("`")


def test_the_table_of_classes_is_the_table_of_the_code() -> None:
    rows = [
        (field, klass, _place(bootstrap), _place(environment))
        for field, klass, bootstrap, environment in ROW.findall(PAGE.read_text(encoding="utf-8"))
    ]
    assert rows == [(r.field, r.klass, r.bootstrap, r.environment) for r in FIELDS]
