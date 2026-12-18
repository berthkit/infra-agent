"""Names between the environments of one project (plan Z1.3.9b): ``infra validate`` and
``infra blueprint expand`` on copies of a client repository whose project has the environments
eu-west and eu in the account of the backend, the only account that may hold two (ADR-036)."""

import datetime as dt
import json
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from fs_links import symlink, tree
from infra.adapters.blueprints import load_blueprints
from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.discovery import discover
from infra.app.blueprint import ExpandRequest, ExpandResult, run_expand
from infra.app.validate import ValidateRequest, run_validate
from infra.cli.main import main
from infra.domain.blueprints.command import OTHERS_MESSAGE
from infra.domain.context import ContextRequest
from infra.domain.results import Failed, Finding
from infra.domain.spec.check import check_stack_text
from infra.domain.spec.environment import ProjectNames, StageFile, project_names
from spec.test_environment import bucket, line_of
from spec.test_names import stage_text

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid" / "s3"
TODAY = dt.date(2026, 12, 17)
PROJECT = "projects/shop/project.yaml"
ENVS = "projects/shop/envs"
BACKEND = "012345678901"
EU, WEST = f"{ENVS}/eu/stages/app/spec.yaml", f"{ENVS}/eu-west/stages/app/spec.yaml"
BAD = f"{ENVS}/eu/stages/bad/spec.yaml"
NAME = "spec.components[0].name"
NEW = ("SPEC-NAME-001", None, f"stages.files.{NAME}")  # the component of the expansion
NO_YAML = "kind: [\n"
Where = list[tuple[str, str | None, str | None]]


def copy_with_environments(root: Path) -> Path:
    """The fixture without stages, with eu-west and eu in the account of the backend."""
    shutil.copytree(FIXTURE, root, ignore=shutil.ignore_patterns("envs"))
    added = "".join(
        f'  {name}:\n    production: false\n    aws: {{account: "{BACKEND}", '
        'region: "eu-central-1"}\n    budget: {amount: 10, currency: "USD"}\n'
        for name in ("eu-west", "eu")
    )
    text = (root / PROJECT).read_text(encoding="utf-8")
    put(root, PROJECT, text.replace("identities:\n", f"{added}identities:\n", 1))
    return root


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for variable in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(variable, raising=False)
    return copy_with_environments(tmp_path / "repo")


def put(root: Path, rel: str, text: str) -> None:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text, encoding="utf-8", newline="\n")


def put_bucket(root: Path, rel: str, name: str) -> None:
    put(root, rel, stage_text(rel.split("/")[5], bucket(name), env=rel.split("/")[3]))


def where(found: Sequence[Finding]) -> Where:
    return [
        (f.code, f.location.path if f.location else None, f.location.field if f.location else None)
        for f in found
    ]


def validate(root: Path) -> Where:
    found = discover(root, None)
    request = ValidateRequest(ContextRequest(project="shop"))
    reader, catalogs = found.environment_reader, load_catalogs()
    try:
        result = run_validate(request, found, found.environments, reader, catalogs, today=TODAY)
    except Failed as exc:
        return where(exc.findings)
    return where(result.findings)


def expand(root: Path, environment: str = "eu-west") -> ExpandResult:
    """The blueprint bucket: the stage ``files`` with the component ``data``."""
    found = discover(root, None)
    place = ("cloud=aws", "region=eu-central-1", "component=data")
    sets = (*place, "owner=platform-team", "dataClass=internal", "noncurrentExpireAfterDays=30")
    return run_expand(
        ExpandRequest(ContextRequest(project="shop", environment=environment), "bucket", sets),
        found,
        found.environments,
        found.environment_files,
        load_blueprints(),
        load_catalogs(),
        today=TODAY,
        tool_version="0.1.0",
    )


def expand_fails(root: Path) -> tuple[Finding, ...]:
    before = tree(root)
    with pytest.raises(Failed) as caught:
        expand(root)
    assert tree(root) == before
    return caught.value.findings


# --- infra validate -------------------------------------------------------------------------


@pytest.mark.parametrize("broken", [False, True], ids=["alone", "next-to-an-error"])
def test_eval_scenario_one_name_in_two_environments(repo: Path, broken: bool) -> None:
    put_bucket(repo, WEST, "data")
    put_bucket(repo, EU, "west-data")
    if broken:
        put(repo, BAD, NO_YAML)
    names = [("SPEC-NAME-001", WEST, NAME), ("SPEC-NAME-001", EU, NAME)]
    found = validate(repo)
    assert [item for item in found if item[1] != BAD] == names
    assert (len(found) > 2) == broken


def test_environments_without_a_collision_pass(repo: Path) -> None:
    for env in ("eu-west", "eu", "prod"):
        put_bucket(repo, f"{ENVS}/{env}/stages/app/spec.yaml", "data")
    assert validate(repo) == []


def test_the_pair_in_two_accounts_is_no_collision(repo: Path) -> None:
    put_bucket(repo, WEST, "data")
    put_bucket(repo, EU, "west-data")
    start, eu, rest = (repo / PROJECT).read_text(encoding="utf-8").partition("  eu:\n")
    put(repo, PROJECT, start + eu + rest.replace(BACKEND, "222233334444", 1))
    client = (repo / "client.yaml").read_text(encoding="utf-8")
    put(repo, "client.yaml", client.replace(f'"{BACKEND}"', f'"{BACKEND}", "222233334444"', 1))
    assert validate(repo) == []


def test_the_command_gives_exit_code_one(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Through ``main``: one finding in each file, whatever the environment of the call."""
    put_bucket(repo, WEST, "data")
    put_bucket(repo, EU, "west-data")
    place = ("--repo", str(repo), "--project", "shop", "--env", "eu")
    assert main(["validate", *place, "--json"]) == 1
    envelope = json.loads(capsys.readouterr().out)
    assert (envelope["status"], envelope["data"]) == ("error", None)
    assert [
        (f["code"], f["location"]["path"], f["location"]["field"]) for f in envelope["findings"]
    ] == [("SPEC-NAME-001", WEST, NAME), ("SPEC-NAME-001", EU, NAME)]


# --- infra blueprint expand -----------------------------------------------------------------


def test_eval_scenario_an_expansion_that_collides_with_another_environment(repo: Path) -> None:
    put_bucket(repo, EU, "west-data")
    found = expand_fails(repo)
    assert where(found) == [NEW, ("SPEC-NAME-001", EU, NAME)]
    assert found[1].location is not None
    line = line_of(stage_text("app", bucket("west-data"), env="eu"), '"west-data"')
    assert (found[1].location.line, found[1].location.column) == (line, 7)
    put_bucket(repo, WEST, "data")  # the same component collides in its environment as well
    west, eu = (("SPEC-NAME-001", path, NAME) for path in (WEST, EU))
    assert where(expand_fails(repo)) == [west, NEW, eu]


@pytest.mark.parametrize("broken", [BAD, f"{ENVS}/eu/stages/odd/Spec.yaml"])
def test_a_collision_is_found_next_to_a_broken_stage(repo: Path, broken: str) -> None:
    """A file that cannot be read, and a finding of the list of the stages."""
    put_bucket(repo, EU, "west-data")
    put(repo, broken, NO_YAML)
    info = ("BLUEPRINT-EXISTING-002", f"{ENVS}/eu", None)
    assert sorted(where(expand_fails(repo)), key=str) == sorted(
        [NEW, ("SPEC-NAME-001", EU, NAME), info], key=str
    )


def test_the_findings_of_other_files_are_not_kept(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One file of 1 MiB may give hundreds of thousands of findings, and nothing limits the
    number of files: kept until the end, they would take the memory of every expansion."""
    kept: dict[str, StageFile] = {}

    def spy(files: Sequence[StageFile], *args: Any, **kwargs: Any) -> ProjectNames:
        kept.update((file.shown, file) for file in files)
        return project_names(files, *args, **kwargs)

    monkeypatch.setattr("infra.app.blueprint.project_names", spy)
    text = stage_text("app", bucket("west-data"), env="eu")
    text = text.replace("spec:\n", 'spec:\n  dependsOn: ["app"]\n', 1)
    assert [f.code for f in check_stack_text(text, EU)[1]] == ["SPEC-DEPENDS-001"]
    put(repo, EU, text)  # an error that leaves the model: its names are still compared
    put(repo, BAD, NO_YAML)
    assert ("SPEC-NAME-001", EU, NAME) in where(expand_fails(repo))
    assert kept[BAD].check == (None, [], None)  # the parsed file holds its findings as well
    assert kept[EU].check[0] is not None
    assert kept[EU].check[1] == []


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ((EU, "logs"), (f"{ENVS}/eu/stages/web/spec.yaml", "logs")),
        ((WEST, "docs"), (EU, "west-docs")),
    ],
    ids=["inside-another-environment", "of-an-existing-stage"],
)
def test_a_collision_without_the_expansion_does_not_stop_it(
    repo: Path, first: tuple[str, str], second: tuple[str, str]
) -> None:
    put_bucket(repo, *first)
    put_bucket(repo, *second)
    assert expand(repo).findings == ()
    assert {item[:2] for item in validate(repo)} == {
        ("SPEC-NAME-001", path) for path, _ in (first, second)
    }


@pytest.mark.parametrize("alone", [False, True])
def test_environments_without_files_give_no_finding(repo: Path, alone: bool) -> None:
    if alone:  # dev is the only environment of the project
        start, _, rest = (repo / PROJECT).read_text(encoding="utf-8").partition("  prod:\n")
        put(repo, PROJECT, f"{start}identities:\n{rest.partition('identities:\n')[2]}")
    assert expand(repo, "dev").findings == ()


def _broken(root: Path, kind: str) -> str:
    """An error in another environment, and the place of its ``info``."""
    if kind == "syntax":
        put(root, EU, NO_YAML)
    elif kind == "nesting":
        put(root, EU, "[" * 40)
    elif kind == "directory":
        (root / EU).mkdir(parents=True)
    elif kind == "place":
        put(root, EU, stage_text("other", bucket("west-data"), env="eu"))
    elif kind == "spelling":
        put(root, EU.replace("spec.yaml", "Spec.yaml"), NO_YAML)
    elif kind == "link":
        (root / "target").mkdir()
        (root / ENVS / "eu").mkdir(parents=True)
        symlink(root / ENVS / "eu" / "stages", root / "target", directory=True)
    elif kind == "stray":
        put(root, "projects/shop/x/y/z/spec.yaml", "")
        return ENVS
    else:  # not in project.yaml: the name of the directory is not in the result (K13)
        put_bucket(root, f"{ENVS}/undeclared/stages/app/spec.yaml", "west-data")
        return ENVS
    return f"{ENVS}/eu"


@pytest.mark.parametrize(
    "kind",
    ["syntax", "nesting", "directory", "place", "spelling", "link", "stray", "undeclared"],
)
def test_eval_scenario_an_error_in_another_environment_gives_an_info(repo: Path, kind: str) -> None:
    place = _broken(repo, kind)
    result = expand(repo)
    assert where(result.findings) == [("BLUEPRINT-EXISTING-002", place, None)]
    assert (result.findings[0].severity, result.findings[0].message) == ("info", OTHERS_MESSAGE)
    assert (repo / f"{ENVS}/eu-west/stages/files/spec.yaml").is_file()
    assert validate(repo) != []


def test_each_broken_environment_has_its_info(repo: Path) -> None:
    for env in ("eu", "prod"):
        for stage in ("one", "two"):
            put(repo, f"{ENVS}/{env}/stages/{stage}/spec.yaml", NO_YAML)
    found = expand(repo).findings
    assert where(found) == [
        ("BLUEPRINT-EXISTING-002", f"{ENVS}/{env}", None) for env in ("eu", "prod")
    ]
    assert {finding.message for finding in found} == {OTHERS_MESSAGE}
