"""``infra spec schema`` through ``main``; its bytes are in test_entrypoint.py."""

import json
import re
from pathlib import Path

import pytest

from infra.cli.main import main
from infra.cli.output import Envelope
from infra.domain.serialization import dumps_json
from infra.domain.spec.schema import stack_schema

DOCS = Path(__file__).resolve().parents[2] / "docs"


def test_the_text_is_the_schema_alone(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["spec", "schema"]) == 0
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == (dumps_json(stack_schema()), "")


def test_json_puts_the_schema_into_the_envelope(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["spec", "schema", "--json"]) == 0
    captured = capsys.readouterr()
    assert Envelope.model_validate_json(captured.out).findings == []
    assert json.loads(captured.out)["data"] == {"schema": stack_schema()}
    assert captured.err == ""


@pytest.mark.parametrize("args", [["extra"], ["--for-model"], ["--project", "shop"]])
def test_the_command_takes_no_arguments(
    args: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["spec", "schema", *args]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "[CLI-USAGE-001]" in captured.err


def test_no_page_runs_infra_through_cmd() -> None:
    """cmd runs an infra.cmd of the current directory, so of a client repository, first."""
    text = "\n".join(p.read_text(encoding="utf-8") for p in sorted(DOCS.rglob("*.md")))
    blocks = re.findall(r"^ *```.*?^ *```$", text, re.MULTILINE | re.DOTALL)
    assert any("infra spec schema" in block for block in blocks)
    assert [block for block in blocks if re.search(r"\bcmd(\.exe)? +/", block, re.I)] == []
