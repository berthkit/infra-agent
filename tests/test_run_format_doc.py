"""docs/formats/run.md against the model of the run report."""

import re
from pathlib import Path

from pydantic import BaseModel

from infra.domain.approval.resource import RequiredApproval
from infra.domain.run.report import MAX_REPORT_BYTES, REPORT_FILE, RUN_SCHEMA, RunReport

PAGE = Path(__file__).resolve().parents[1] / "docs" / "formats" / "run.md"
ROW = re.compile(r"^\| `([a-z_]+)` \| [^|]+ \|$", re.M)


def _section(heading: str) -> str:
    return PAGE.read_text(encoding="utf-8").split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]


def _fields(model: type[BaseModel]) -> list[str]:
    return [field.alias or name for name, field in model.model_fields.items()]


def test_the_tables_of_fields_are_the_models() -> None:
    assert ROW.findall(_section("Fields")) == _fields(RunReport)
    assert ROW.findall(_section("Requirements")) == _fields(RequiredApproval)


def test_the_page_names_the_constants_and_the_limits() -> None:
    text = PAGE.read_text(encoding="utf-8")
    assert f"# Run report ({RUN_SCHEMA})" in text and f"`{REPORT_FILE}`" in text
    assert MAX_REPORT_BYTES == 1024 * 1024 and "**1 MiB**" in text
    limits = _section("Limits")
    for start in ("Windows does not", "The report is not", "No human", "No clean-up"):
        assert f"- **{start}" in limits, start
    assert "another user can replace the directory of a run" in limits
