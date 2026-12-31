"""``stage.yaml`` from the decision log and its bytes (plan Z1.11.1b, T1-T4, D1, D5-D7).

The golden files are compared as bytes and never written by a test.
"""

from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from infra.domain.stage_file import (
    DEPENDS_MAX,
    HEADER,
    HISTORY_MAX,
    StageFile,
    history_item,
    stage_file,
    stage_file_bytes,
)
from stage_file.stage_data import (
    BOOT,
    DATA,
    GOLDEN,
    bootstrap_stage,
    data_stage,
    entry,
    item,
)


@pytest.mark.parametrize(("name", "built"), [("data", data_stage), ("bootstrap", bootstrap_stage)])
def test_the_entries_of_the_log_give_the_golden_bytes(
    name: str, built: Callable[[], StageFile]
) -> None:
    written = stage_file_bytes(built())
    assert written == (GOLDEN / f"{name}.stage.yaml").read_bytes()
    assert written == stage_file_bytes(built())
    assert written.startswith("".join(f"{line}\n" for line in HEADER).encode("ascii"))
    assert b"\r" not in written and written.endswith(b"\n") and not written.endswith(b"\n\n")


def test_an_item_is_the_entry_without_the_account_and_the_path_of_the_role() -> None:
    source = entry(7, "applied", plan_hash="5" * 64, run_id="00000000000000bb")
    found = history_item(source, "e" * 64, "anna@example.com")
    assert found.model_dump() == {
        "seq": 7,
        "entry_hash": "e" * 64,
        "status": "applied",
        "time": source.time,
        "role": "infra-log-writer",
        "op_id": source.op_id,
        "author": "anna@example.com",
        "tool_version": source.tool_version,
        "run_id": "00000000000000bb",
        "spec_hash": source.spec_hash,
        "render_hash": source.render_hash,
        "plan_hash": "5" * 64,
    }


def test_one_more_item_after_the_window_drops_the_oldest() -> None:
    items = [item(seq) for seq in range(1, HISTORY_MAX + 2)]
    full = stage_file(DATA, ("net",), items[:-1])
    assert [found.seq for found in full.history] == list(range(1, HISTORY_MAX + 1))
    appended = stage_file(DATA, full.depends_on, (*full.history, items[-1]))
    assert HISTORY_MAX == 50 == len(appended.history)
    assert [found.seq for found in appended.history] == list(range(2, HISTORY_MAX + 2))
    # The same file as from every entry of the log, so a synchronisation changes nothing.
    rebuilt = stage_file(DATA, ("net",), items)
    assert stage_file_bytes(appended) == stage_file_bytes(rebuilt) == stage_file_bytes(rebuilt)


def test_the_status_and_the_version_are_those_of_the_last_item() -> None:
    last = history_item(entry(2, "held", tool_version="0.2.0"), "a" * 64, None)
    found = stage_file(DATA, (), [item(1, "expanded"), last])
    assert (found.status, found.tool_version) == ("held", "0.2.0")


@pytest.mark.parametrize(
    ("depends_on", "items", "match"),
    [
        ((), [], "without a change of its status"),
        ((), [item(2), item(1)], "seq of history must grow"),
        ((), [item(1), item(1)], "seq of history must grow"),
        # Also outside the window: the caller lost the order of the log.
        ((), [item(9), *(item(seq) for seq in range(1, HISTORY_MAX + 1))], "seq of history"),
        ([f"s{n}" for n in range(DEPENDS_MAX + 1)], [item(1)], "more than 1000 stages"),
        (("net", "net"), [item(1)], "outside the format"),
        (("Qqmarker",), [item(1)], "outside the format"),
    ],
)
def test_a_wrong_call_is_an_error_with_fixed_text(depends_on: Any, items: Any, match: str) -> None:
    with pytest.raises(ValueError, match=match) as raised:
        stage_file(DATA, depends_on, items)
    assert not isinstance(raised.value, ValidationError)
    assert "qqmarker" not in str(raised.value).lower() and raised.value.__cause__ is None


def test_a_bootstrap_stage_depends_on_no_stage() -> None:
    only = history_item(entry(1, "expanded", BOOT), "a" * 64, None)
    assert stage_file(BOOT, (), [only]).metadata.environment is None
    with pytest.raises(ValueError, match="outside the format"):
        stage_file(BOOT, ("net",), [only])


@pytest.mark.parametrize("author", ["Anna@example.com", "anna", "anna@example.com\n", ""])
def test_an_author_outside_the_format_is_an_error_without_the_value(author: str) -> None:
    with pytest.raises(ValueError, match="outside the format") as raised:
        history_item(entry(1), "a" * 64, author)
    assert not isinstance(raised.value, ValidationError)
    assert "anna" not in str(raised.value).lower()
    # The error of the model repeats the address: it must not reach a traceback.
    assert raised.value.__cause__ is None and raised.value.__suppress_context__


def test_lists_of_yaml_are_accepted_and_their_items_stay_strict() -> None:
    data = data_stage().model_dump(mode="json", by_alias=True)
    assert isinstance(data["history"], list) and isinstance(data["dependsOn"], list)
    assert StageFile.model_validate(data) == data_stage()
    data["history"][0]["seq"] = "1"
    data["dependsOn"][1] = 5
    data["history"][2] = None
    with pytest.raises(ValidationError) as raised:
        StageFile.model_validate(data)
    assert {(error["loc"], error["type"]) for error in raised.value.errors()} == {
        (("history", 0, "seq"), "int_type"),
        (("history", 2), "model_type"),
        (("dependsOn", 1), "string_type"),
    }


def test_no_field_has_a_default() -> None:
    for model in (StageFile, type(data_stage().metadata), type(item(1))):
        assert all(field.is_required() for field in model.model_fields.values())
