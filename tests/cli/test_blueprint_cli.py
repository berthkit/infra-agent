"""``infra blueprint expand`` through ``main`` (plan Z1.3.10c, D1, D10; conditions R7 and
note 2 of plan review r1). The paths of the criteria and the evals are proved on the
service (tests/app/test_blueprint_expand.py); here the envelope, the exit code and that no
value of ``--set`` reaches the output.
"""

import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from infra.cli.main import main
from infra.cli.output import Envelope

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid" / "s3"
ENV = "projects/shop/envs/dev"
STAGES = f"{ENV}/stages"
OWNER = "zz-owner"
SETS = ("--set", "cloud=aws", "--set", "region=eu-west-1", "--set", f"owner={OWNER}")
CLASS = ("--set", "dataClass=internal")
SECOND = ("--set", "netStage=net2", "--set", "dataStage=data2", "--set", "cidr=10.0.16.0/20")
# R7: values taken but never shown, and the identifiers of stages shown only as places.
NEVER = (OWNER, "eu-west-1", "10.0.16.0")
STAGE_IDS = ("net2", "data2")

Run = Callable[..., tuple[int, str, str]]


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    root = tmp_path / "repo"
    shutil.copytree(FIXTURE, root)
    shutil.rmtree(root / STAGES)
    return root


@pytest.fixture
def run(repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    def call(*args: str) -> tuple[int, str, str]:
        monkeypatch.chdir(repo / ENV)
        monkeypatch.setenv("PWD", str(repo / ENV))
        code = main(list(args))
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return call


def _envelope(out: str) -> dict[str, Any]:
    Envelope.model_validate_json(out)
    envelope: dict[str, Any] = json.loads(out)
    return envelope


def _nothing_shown(out: str, err: str) -> None:
    assert not [marker for marker in NEVER if marker in out + err]
    for finding in json.loads(out)["findings"] if out.startswith("{") else []:
        assert not [stage for stage in STAGE_IDS if stage in finding["message"]]


def test_the_first_expansion_in_json(run: Run, repo: Path) -> None:
    code, out, err = run("--json", "blueprint", "expand", "data", *SETS, *CLASS, *SECOND)
    envelope = _envelope(out)
    assert (code, envelope["status"], envelope["findings"], err) == (0, "ok", [], "")
    data = envelope["data"]
    assert [s["stage"] for s in data["stages"]] == ["net2", "data2"]
    assert data["created"][0] == STAGES
    assert all((repo / path).exists() for path in data["created"])
    assert (data["blueprint"], sorted(data["stages"][0])) == (
        "data",
        ["path", "spec_hash", "stage"],
    )
    _nothing_shown(out, err)


def test_set_before_and_after_the_name_in_text(run: Run) -> None:
    code, out, err = run("blueprint", "expand", *SETS, "data", *CLASS)
    assert (code, err) == (0, "")
    assert out.splitlines()[0] == f"created {STAGES}"
    assert all(line.startswith("created ") for line in out.splitlines())


def test_criterion_1_a_collision_in_json(run: Run, repo: Path) -> None:
    assert run("blueprint", "expand", "data", *SETS, *CLASS)[0] == 0
    code, out, err = run("--json", "blueprint", "expand", "data", *SETS, *CLASS)
    envelope = _envelope(out)
    assert (code, envelope["status"], envelope["data"]) == (1, "error", None)
    assert [f["code"] for f in envelope["findings"]] == ["BLUEPRINT-STAGE-002"] * 2
    _nothing_shown(out, err)


def test_criterion_2_a_failed_write_in_json(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_args: Any, **_kwargs: Any) -> None:
        raise OSError(5, "x")

    monkeypatch.setattr("os.link", broken)
    code, out, err = run("blueprint", "expand", "data", "--json", *SETS, *CLASS)
    envelope = _envelope(out)
    assert (code, [f["code"] for f in envelope["findings"]]) == (1, ["BLUEPRINT-WRITE-001"])
    _nothing_shown(out, err)


def test_criterion_3_a_second_data_in_json(run: Run) -> None:
    assert run("blueprint", "expand", "data", *SETS, *CLASS)[0] == 0
    code, out, err = run("blueprint", "expand", "data", *SETS, *CLASS, *SECOND, "--json")
    envelope = _envelope(out)
    assert (code, {f["code"] for f in envelope["findings"]}) == (1, {"SPEC-NAME-001"})
    assert len(envelope["findings"]) == 6
    _nothing_shown(out, err)


def test_an_error_in_another_environment_keeps_exit_code_zero(run: Run, repo: Path) -> None:
    """Plan Z1.3.9b, T9: the files are written; the finding is in the envelope or on stderr."""
    broken = repo / "projects/shop/envs/prod/stages/app/spec.yaml"
    broken.parent.mkdir(parents=True)
    broken.write_bytes(b"kind: [\n")
    code, out, err = run("blueprint", "expand", "data", *SETS, *CLASS)
    assert (code, out.splitlines()[0]) == (0, f"created {STAGES}")
    assert err.startswith("Info: ") and "[BLUEPRINT-EXISTING-002]" in err
    shutil.rmtree(repo / STAGES)
    code, out, err = run("blueprint", "expand", "data", *SETS, *CLASS, "--json")
    envelope = _envelope(out)
    (finding,) = envelope["findings"]
    assert (code, envelope["status"], len(envelope["data"]["stages"]), err) == (0, "ok", 2, "")
    assert (finding["code"], finding["severity"]) == ("BLUEPRINT-EXISTING-002", "info")
    assert finding["location"]["path"] == "projects/shop/envs/prod"


def test_a_rejected_value_is_shown_nowhere(run: Run) -> None:
    """R7: a value the domain rejects is in neither stdout nor stderr."""
    bad = "Zz_Rejected"
    for json_mode in (["--json"], []):
        code, out, err = run(
            *json_mode, "blueprint", "expand", "data", *SETS, "--set", f"dataClass={bad}"
        )
        assert code == 1
        assert bad not in out + err
        assert "BLUEPRINT-PARAM-003" in out + err


def test_json_after_set_is_the_flag_and_a_value_with_it_is_not(run: Run) -> None:
    """Plan review r1, note 2: a separate --json is always the flag."""
    code, out, _ = run("blueprint", "expand", "data", *SETS, *CLASS, "--set", "--json")
    assert code == 1
    assert [f["code"] for f in _envelope(out)["findings"]] == ["CLI-USAGE-001"]
    code, out, _ = run(
        "--json", "blueprint", "expand", "data", *SETS, *CLASS, "--set", "note=--json"
    )
    assert code == 1
    assert [f["code"] for f in _envelope(out)["findings"]] == ["BLUEPRINT-PARAM-001"]


INDEX = Path(__file__).resolve().parents[2] / "docs" / "commands" / "README.md"


def test_the_example_of_the_index_is_this_command(run: Run, repo: Path) -> None:
    """O9: the example in docs/commands/README.md is the output of the call written above it,
    an error in a stage already there with its path, line, column and field at once."""
    text = INDEX.read_text(encoding="utf-8")
    _, _, after = text.partition("Example of an error with a place in a file")
    command = after.split("```text\n", 1)[1].split("\n```", 1)[0].split()
    example = after.split("```json\n", 1)[1].split("```", 1)[0]
    shutil.copytree(FIXTURE / STAGES, repo / STAGES)
    spec = repo / STAGES / "data" / "spec.yaml"
    text = spec.read_text(encoding="utf-8").replace("storageGb: 20", "storageGb: 15")
    spec.write_text(text, encoding="utf-8", newline="\n")
    assert command[0] == "infra"
    code, out, _ = run(*command[1:])
    assert (code, out) == (1, example)
    location = _envelope(out)["findings"][0]["location"]
    assert location["path"] == f"{STAGES}/data/spec.yaml"
    assert all(location[key] is not None for key in ("line", "column", "field"))


def test_the_usage_line_names_the_argument_as_the_docs_do(run: Run) -> None:
    """impl-rv r1, minor 3: NAME, as in docs/commands/blueprint-expand.md, not {NAME}."""
    code, out, _ = run("blueprint", "expand", "--help")
    assert code == 0
    assert out.splitlines()[0] == "Usage: infra blueprint expand [OPTIONS] NAME"
    assert "infra blueprint expand NAME" in (
        Path(__file__).resolve().parents[2] / "docs" / "commands" / "blueprint-expand.md"
    ).read_text(encoding="utf-8")
