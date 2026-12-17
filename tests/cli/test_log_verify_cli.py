"""``infra log verify`` through ``main``: help, exit codes, ``--json`` and the scenarios of the
eval (row Z1.12.3, scenarios (a), (b), (d); (c) is in ``tests/adapters/test_decision_queue.py``).
"""

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from fs_links import tree
from infra.adapters.fs.decision_queue import LocalDecisionQueue
from infra.adapters.fs.paths import RepoRoot
from infra.app.decision_log import Independent, append_entry
from infra.cli.main import main
from infra.cli.output import Envelope
from infra.domain.log.codec import GUARD_LOG, entry_hash
from infra.domain.results import Blocked
from log_fakes import BOOT, approval, chain_bytes, entry_bytes

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid" / "s3"
PROJECT = "projects/shop"
QUEUE = ".infra/pending-log/shop/_bootstrap"


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    copy = tmp_path / "repo"
    shutil.copytree(FIXTURE, copy)
    monkeypatch.chdir(copy / PROJECT)
    monkeypatch.setenv("PWD", str(copy / PROJECT))
    return copy


def seed(root: Path, count: int) -> list[bytes]:
    data = chain_bytes([approval(BOOT, op=n) for n in range(count)], queued=True)
    (root / QUEUE).mkdir(parents=True)
    for seq, entry in enumerate(data, start=1):
        (root / QUEUE / f"{seq:08d}.json").write_bytes(entry)
    return data


def call(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict[str, Any]]:
    code = main(["--json", "log", "verify", *args])
    out = capsys.readouterr().out
    Envelope.model_validate_json(out)
    return code, json.loads(out)


def test_the_command_is_in_the_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["log", "--help"]) == 0
    assert "verify" in capsys.readouterr().out
    assert main(["log", "verify", "--help"]) == 0
    out = capsys.readouterr().out
    assert "--anchor" in out and "STAGE" in out and "--project" in out


def test_text_and_json_of_an_intact_queue(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data = seed(root, 2)
    assert main(["log", "verify"]) == 0
    assert capsys.readouterr().out == f"queue {QUEUE}: 2 entries\n"
    code, envelope = call(capsys, "bootstrap", "--anchor", f"2:{entry_hash(data[1])}")
    assert (code, envelope["status"], envelope["findings"]) == (0, "ok", [])
    assert envelope["data"]["copies"][0]["anchor"] is True


@pytest.mark.parametrize(
    "value", ["0:" + "1" * 64, "01:" + "1" * 64, "1:" + "A" * 64, "1:" + "1" * 63, "secret\x1b"]
)
def test_an_anchor_of_another_form_is_a_usage_error(
    root: Path, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    code, envelope = call(capsys, "bootstrap", "--anchor", value)
    (finding,) = envelope["findings"]
    assert (code, finding["code"]) == (1, "CLI-USAGE-001")
    assert value not in finding["message"] and "secret" not in finding["message"]


def test_eval_scenario_a_a_changed_byte_of_entry_2_blocks(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = seed(root, 3)
    # One byte, and entry 2 stays valid: the chain sees it at the link of entry 3. The byte
    # is in ``time``, a field the approval document does not repeat (plan Z1.8.3a, D2).
    changed = data[1].replace(b'"time":"2026-12-01T10:00:00Z"', b'"time":"2026-12-01T10:00:01Z"')
    assert len(changed) == len(data[1]) and changed != data[1]
    (root / QUEUE / "00000002.json").write_bytes(changed)
    code, envelope = call(capsys)
    assert (code, envelope["status"]) == (2, "blocked")
    assert [(f["code"], f["location"]["path"]) for f in envelope["findings"]] == [
        (GUARD_LOG, f"{QUEUE}/00000003.json")
    ]


def test_eval_scenario_b_the_last_entry_replaced_is_seen_with_the_anchor(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data = seed(root, 3)
    anchor = f"3:{entry_hash(data[2])}"
    other = entry_bytes(approval(BOOT, op=77), 3, data[1], queued=True)
    (root / QUEUE / "00000003.json").write_bytes(other)
    assert call(capsys)[0] == 0
    code, envelope = call(capsys, "bootstrap", "--anchor", anchor)
    assert code == 2
    assert [(f["code"], f["location"]["path"]) for f in envelope["findings"]] == [
        (GUARD_LOG, f"{QUEUE}/00000003.json")
    ]
    assert envelope["data"]["copies"][0]["entries"] == 3


def test_eval_scenario_d_a_system_file_in_the_queue_blocks_without_a_write(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    seed(root, 1)
    (root / QUEUE / ".DS_Store").write_bytes(b"x")
    before = tree(root)
    log = LocalDecisionQueue(RepoRoot.resolve(root), "acme", "shop")
    with pytest.raises(Blocked):
        append_entry(log, approval(BOOT, op=9), Independent())
    code, envelope = call(capsys)
    assert code == 2
    assert [f["location"] for f in envelope["findings"]] == [
        {"path": QUEUE, "line": None, "column": None, "field": None, "address": ".DS_Store"}
    ]
    assert main(["log", "verify"]) == 2
    assert ".DS_Store" in capsys.readouterr().err
    assert tree(root) == before
