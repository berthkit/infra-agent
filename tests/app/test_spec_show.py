"""``infra spec show`` on copies of the fixture repository (plan Z1.3.10b, D8; review r1,
conditions 8-10): the service for the choice of stages, ``main`` for the envelope."""

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from fs_links import tree
from infra.adapters.fs.discovery import discover
from infra.app.spec_show import run_spec_show
from infra.cli.main import main
from infra.cli.output import Envelope
from infra.domain.bootstrap.spec import BootstrapStack
from infra.domain.context import ContextRequest
from infra.domain.results import Failed
from infra.domain.spec.canonical import canonical_json

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid" / "s3"
PROJECT = "projects/shop"
ALL = ["bootstrap", "bootstrap-dev", "bootstrap-prod"]


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    copy = tmp_path / "repo"
    shutil.copytree(FIXTURE, copy)
    for stage in (f"{PROJECT}/bootstrap", f"{PROJECT}/envs/dev/stages/bootstrap-dev"):
        (copy / stage).mkdir(parents=True)
    return copy


def shown(root: Path, where: str = PROJECT, stage: str | None = None, **flags: Any) -> list[str]:
    result, _ = run_spec_show(ContextRequest(**flags), stage, discover(root / where, None))
    return [name for name, _, _ in result.stages]


def failure(
    root: Path, where: str = PROJECT, stage: str | None = None, **flags: Any
) -> tuple[str, str]:
    with pytest.raises(Failed) as caught:
        shown(root, where, stage, **flags)
    (found,) = caught.value.findings
    assert found.location is not None and found.location.field is not None
    return found.code, found.location.field


@pytest.mark.parametrize(
    ("where", "stage", "flags", "expected"),
    [
        (PROJECT, None, {}, ALL),
        (f"{PROJECT}/bootstrap", None, {}, ["bootstrap"]),
        (f"{PROJECT}/envs/dev/stages/bootstrap-dev", None, {}, ["bootstrap-dev"]),
        (f"{PROJECT}/envs/dev", None, {}, ["bootstrap-dev"]),
        (PROJECT, None, {"environment": "dev"}, ["bootstrap-dev"]),
        ("", "bootstrap-prod", {"project": "shop"}, ["bootstrap-prod"]),
        (f"{PROJECT}/envs/dev", "bootstrap-dev", {}, ["bootstrap-dev"]),
    ],
    ids=["project", "bootstrap-dir", "env-stage-dir", "env-dir", "--env", "argument", "both"],
)
def test_the_choice_of_stages(
    root: Path, where: str, stage: str | None, flags: dict[str, str], expected: list[str]
) -> None:
    assert shown(root, where, stage, **flags) == expected


@pytest.mark.parametrize(
    ("where", "stage", "flags", "expected"),
    [
        ("", None, {}, ("CONTEXT-PROJECT-001", "--project")),
        (f"{PROJECT}/envs/dev/stages/net", None, {}, ("SPEC-SHOW-001", "STAGE")),
        (PROJECT, "net", {}, ("SPEC-SHOW-001", "STAGE")),
        (PROJECT, "bootstrap-qa", {}, ("SPEC-SHOW-002", "STAGE")),
        (PROJECT, "bootstrap", {"environment": "dev"}, ("CONTEXT-MISMATCH-001", "--env")),
        (PROJECT, "bootstrap-prod", {"environment": "dev"}, ("CONTEXT-MISMATCH-001", "--env")),
        (f"{PROJECT}/bootstrap", "bootstrap-dev", {}, ("CONTEXT-MISMATCH-001", "STAGE")),
    ],
    ids=["no-project", "human-dir", "human-arg", "no-env", "bootstrap+env", "other-env", "dir"],
)
def test_stages_that_cannot_be_shown(
    root: Path, where: str, stage: str | None, flags: dict[str, str], expected: tuple[str, str]
) -> None:
    assert failure(root, where, stage, **flags) == expected


@pytest.mark.parametrize("stage", ["Bootstrap-Dev", "bootstrap-\x1bqq", "bootstrap-" + "q" * 30])
def test_an_argument_that_is_no_identifier_is_not_repeated(root: Path, stage: str) -> None:
    with pytest.raises(Failed) as caught:
        shown(root, PROJECT, stage)
    (found,) = caught.value.findings
    assert found.code == "SPEC-SHOW-001"
    assert stage not in found.message and "qq" not in found.message.lower()


def test_an_environment_in_the_backend_account_has_no_stage(root: Path) -> None:
    project = root / PROJECT / "project.yaml"
    text = project.read_text(encoding="utf-8").replace("123456789012", "012345678901")
    project.write_text(text, encoding="utf-8", newline="\n")
    assert shown(root) == ["bootstrap", "bootstrap-prod"]
    for where in (PROJECT, f"{PROJECT}/envs/dev"):
        with pytest.raises(Failed) as caught:
            shown(root, where, "bootstrap-dev" if where == PROJECT else None)
        (found,) = caught.value.findings
        assert found.code == "SPEC-SHOW-002"
        assert found.message.endswith("Its bootstrap stages: bootstrap, bootstrap-prod.")


def _call(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *args: str
) -> tuple[int, str]:
    monkeypatch.chdir(root / PROJECT)
    monkeypatch.setenv("PWD", str(root / PROJECT))
    code = main(list(args))
    return code, capsys.readouterr().out


def test_json_is_the_canonical_form_with_its_hash_and_writes_nothing(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    before = tree(root)
    code, out = _call(root, monkeypatch, capsys, "--json", "spec", "show")
    assert (code, _call(root, monkeypatch, capsys, "--json", "spec", "show")) == (0, (0, out))
    assert tree(root) == before
    Envelope.model_validate_json(out)
    data: dict[str, Any] = json.loads(out)["data"]
    assert data["project"] == "shop"
    assert [entry["stage"] for entry in data["stages"]] == ALL
    for entry in data["stages"]:
        canonical = canonical_json(BootstrapStack.model_validate(entry["spec"]))
        assert json.loads(canonical) == entry["spec"]
        assert hashlib.sha256(canonical.encode()).hexdigest() == entry["spec_hash"]


def test_text_and_a_broken_project_yaml(
    root: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _call(root, monkeypatch, capsys, "spec", "show", "bootstrap")
    assert code == 0
    assert out.startswith("stage bootstrap\nspec_hash ")
    project = root / PROJECT / "project.yaml"
    text = project.read_text(encoding="utf-8").replace('  owner: "platform-team"\n', "")
    project.write_text(text, encoding="utf-8", newline="\n")
    code, out = _call(root, monkeypatch, capsys, "--json", "spec", "show")
    assert code == 1
    assert [f["code"] for f in json.loads(out)["findings"]] == ["INPUT-SCHEMA-001"]


# --- the EU provider (plan Z1.2.8b, D19, W13, W21) -----------------------------------------


@pytest.fixture
def mixed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The scaleway fixture: bootstrap holds the part of the EU provider, bootstrap-dev not."""
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    copy = tmp_path / "repo"
    shutil.copytree(FIXTURE.parent / "scaleway", copy)
    (copy / PROJECT / "bootstrap").mkdir(parents=True)
    return copy


def test_a_project_with_the_eu_provider_blocks_without_a_specification(
    mixed: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """W21: no stage given, code 2, and neither --json nor the text holds a specification."""
    for flags in (["--json"], []):
        code, out = _call(mixed, monkeypatch, capsys, *flags, "spec", "show")
        assert code == 2
        assert "spec_hash" not in out and '"Bootstrap"' not in out
    code, out = _call(mixed, monkeypatch, capsys, "--json", "spec", "show")
    envelope = json.loads(out)
    assert envelope["data"] is None or "stages" not in envelope["data"]
    assert [f["code"] for f in envelope["findings"]] == ["BOOTSTRAP-PLATFORM-001"]


def test_the_stage_of_an_aws_account_of_that_project_is_shown(
    mixed: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """W21: bootstrap-dev holds no part of the EU provider; bootstrap stays blocked."""
    assert shown(mixed, PROJECT, "bootstrap-dev") == ["bootstrap-dev"]
    assert shown(mixed, PROJECT, environment="dev") == ["bootstrap-dev"]
    code, out = _call(mixed, monkeypatch, capsys, "--json", "spec", "show", "bootstrap-dev")
    assert code == 0 and "scaleway" not in out
    code, _ = _call(mixed, monkeypatch, capsys, "--json", "spec", "show", "bootstrap")
    assert code == 2


def test_a_stage_against_the_environment_of_the_directory(root: Path) -> None:
    """Review of Z1.3.10b, note 4: the advice of a directory's environment is not --env."""
    with pytest.raises(Failed) as caught:
        shown(root, f"{PROJECT}/envs/dev", "bootstrap")
    (found,) = caught.value.findings
    assert found.location is not None
    assert (found.code, found.location.field) == ("CONTEXT-MISMATCH-001", "STAGE")
    assert "--env" not in found.message
