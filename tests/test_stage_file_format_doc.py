"""docs/formats/stage.md against the model and the reader (plan Z1.11.1b, T9, WI-5, WI-11)."""

import re
from pathlib import Path

import pytest
from pydantic import BaseModel

from infra.domain.stage_file import DEPENDS_MAX, HISTORY_MAX, LINES_MAX, HistoryItem, StageFile
from infra.domain.stage_file.model import StageMetadata
from infra.domain.yaml_input import MAX_BYTES

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "docs" / "formats" / "stage.md").read_text(encoding="utf-8")
ROW = re.compile(r"^\| `([A-Za-z_]+)` \| [^|]+ \|$", re.M)


def _section(heading: str) -> str:
    return PAGE.split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]


def test_the_tables_of_fields_are_the_models_in_their_order() -> None:
    models: tuple[type[BaseModel], ...] = (StageFile, StageMetadata, HistoryItem)
    fields = [field.alias or name for m in models for name, field in m.model_fields.items()]
    assert ROW.findall(_section("Fields")) == fields


def test_the_example_is_the_golden_file() -> None:
    golden = ROOT / "tests" / "golden" / "stage_file" / "bootstrap.stage.yaml"
    assert f"```yaml\n{golden.read_text(encoding='utf-8')}```\n" in _section("Example")


def test_the_page_states_the_limits_of_the_code() -> None:
    assert f"at most {DEPENDS_MAX}, without repetitions" in _section("Fields")
    window = _section("The window of the history")
    assert f"the last {HISTORY_MAX} changes" in window
    assert "The full record is the decision log" in window and "were committed" in window
    assert MAX_BYTES == 1 << 20 and f"at most {LINES_MAX} lines" in _section("Reading")


def test_the_steps_of_the_reading_are_in_the_order_of_the_code() -> None:
    steps = re.findall(r"^\d\. (.+)$", _section("Reading"), re.M)
    words = ["1 MiB", "UTF-8", "lines", "form of every line", "strict YAML", "model", "canonical"]
    assert len(steps) == len(words) + 1 and "the stage" in steps[-1]
    assert [word in step for word, step in zip(words, steps, strict=False)] == [True] * len(words)
    codes = [code for step in steps for code in re.findall(r"`([A-Z]+-[A-Z]+-\d{3})`", step)]
    read, form = ["INPUT-READ-001"] * 3, "STAGE-FILE-001"
    assert codes == [*read, form, "INPUT-YAML-001", "INPUT-SCHEMA-001", form, "STAGE-FILE-002"]
    assert "a merge `<<` and a directive are `STAGE-FILE-001` in this file" in PAGE
    assert "INPUT-YAML-002" not in PAGE


@pytest.mark.parametrize("page", ["formats/stage.md", "codes.md"])
def test_both_codes_have_a_row(page: str) -> None:
    text = (ROOT / "docs" / page).read_text(encoding="utf-8")
    for code in ("STAGE-FILE-001", "STAGE-FILE-002"):
        assert len(re.findall(rf"^\| `{code}` \|", text, re.M)) == 1, code


def test_the_page_says_what_the_file_does_not_prove() -> None:
    text = _section("What the file does not prove")
    for sentence in (
        "It is untrusted data",
        "No field is a proof or a source.",
        "`author` is a declaration: `infra` does not check it",
        "only when the whole file, apart from every `author`, equals what `infra` builds",
        "`status` and `tool_version` at the top too, and every field of every item.",
        "`dependsOn` is not in the log; it is compared with `spec.yaml`.",
    ):
        assert sentence in text, sentence
