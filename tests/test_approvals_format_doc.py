"""docs/formats/approvals.md against the model of approvals.yaml and the codes (plan Z1.8.3e)."""

import re
from pathlib import Path

from pydantic import BaseModel

from infra.app.approval_report import APPROVAL_RUN
from infra.domain.approval.requests import MAX_REASON, REQUESTS, ApprovalRequest, ApprovalRequests
from infra.domain.run.request_match import APPROVAL_MISSING, APPROVAL_REQUEST
from infra.domain.run.scope import RUN_CONTEXT

PAGE = Path(__file__).resolve().parents[1] / "docs" / "formats" / "approvals.md"
ROW = re.compile(r"^\| `([A-Za-z_]+)` \| [^|]+ \|$", re.M)
CODE = re.compile(r"\b[A-Z]+-[A-Z]+-\d{3}\b")


def _section(heading: str) -> str:
    return PAGE.read_text(encoding="utf-8").split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]


def _fields(model: type[BaseModel]) -> list[str]:
    return [field.alias or name for name, field in model.model_fields.items()]


def test_the_tables_of_fields_are_the_models() -> None:
    assert ROW.findall(_section("Fields")) == _fields(ApprovalRequests)
    assert ROW.findall(_section("Requests")) == _fields(ApprovalRequest)
    assert f"1 to {MAX_REASON} characters" in _section("Requests")


def test_the_codes_on_the_page_are_the_codes_of_the_file() -> None:
    text = PAGE.read_text(encoding="utf-8")
    assert text.startswith(
        "# Requests for approval (approvals.yaml)\n\nA request approves nothing."
    )
    ours = {REQUESTS.key_name_code, REQUESTS.value_code, APPROVAL_MISSING, APPROVAL_REQUEST}
    ours |= {RUN_CONTEXT, APPROVAL_RUN, "CONTEXT-PATH-001"}
    assert set(CODE.findall(text)) == ours
