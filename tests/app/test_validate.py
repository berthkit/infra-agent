"""``run_validate``: every spec.yaml of one project (plan Z1.3.9, D1-D4, D11; conditions 4,
5, 7, 17; R2-2). The repositories are the fixtures ``valid/*`` copied to ``tmp_path``."""

import datetime as dt
import os
import shutil
from pathlib import Path

import pytest

from fs_links import symlink
from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.discovery import discover
from infra.app import validate
from infra.app.validate import ValidateRequest, ValidateResult, run_validate
from infra.domain.context import ContextRequest
from infra.domain.results import Failed, Finding
from spec.test_environment import bucket
from spec.test_names import stage_text

VALID = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid"
TODAY = dt.date(2026, 12, 4)
DEV = "projects/shop/envs/dev/stages"
NET = (VALID / "s3" / DEV / "net" / "spec.yaml").read_text(encoding="utf-8")
DATA = (VALID / "s3" / DEV / "data" / "spec.yaml").read_text(encoding="utf-8")
Coded = list[tuple[str, str | None]]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    shutil.copytree(VALID / "s3", tmp_path / "repo")
    return tmp_path / "repo"


def put(repo: Path, rel: str, text: str) -> str:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return rel


def edit(text: str, *changes: tuple[str, str]) -> str:
    for old, new in changes:
        assert old in text
        text = text.replace(old, new)
    return text


def prod_net(stage: str = "net", env: str = "prod") -> str:
    return edit(
        NET,
        ('environment: "dev"', f'environment: "{env}"'),
        ('stage: "net"', f'stage: "{stage}"'),
        ('region: "eu-west-1"', 'region: "eu-central-1"'),
    )


def run(repo: Path, start: Path | None = None) -> ValidateResult:
    found = discover(start or repo, None)
    return run_validate(
        ValidateRequest(ContextRequest(project="shop")),
        found,
        found.environments,
        found.environment_reader,
        found,
        load_catalogs(),
        today=TODAY,
    )


def fails(repo: Path) -> list[Finding]:
    with pytest.raises(Failed) as caught:
        run(repo)
    found = list(caught.value.findings)
    assert found == sorted(found, key=Finding.sort_key)
    return found


def coded(found: list[Finding]) -> Coded:
    return [(f.code, f.location.path if f.location else None) for f in found]


def test_every_stage_of_every_environment_whatever_the_directory(repo: Path) -> None:
    put(repo, "projects/shop/envs/prod/stages/net/spec.yaml", prod_net())
    result = run(repo, start=repo / DEV / "net")
    assert [(s.environment, s.stage) for s in result.stages] == [
        ("dev", "data"),
        ("dev", "net"),
        ("prod", "net"),
    ]
    assert result.findings == ()
    data = result.data()
    assert data["project"] == "shop"
    assert isinstance(data["stages"], list)
    assert data["stages"][0] == {
        "environment": "dev",
        "stage": "data",
        "path": f"{DEV}/data/spec.yaml",
        "spec_hash": result.stages[0].spec_hash,
    }
    assert len(result.stages[0].spec_hash) == 64


def test_a_project_without_stages_passes_with_an_empty_list(repo: Path) -> None:
    shutil.rmtree(repo / "projects" / "shop" / "envs")
    assert run(repo).data() == {"project": "shop", "stages": []}


def test_mixed_platforms_pass(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    shutil.copytree(VALID / "scaleway", repo)
    put(repo, f"{DEV}/net/spec.yaml", NET)
    eu = stage_text("store", bucket("uploads"), env="eu", cloud="scaleway", region="fr-par")
    put(repo, "projects/shop/envs/eu/stages/store/spec.yaml", eu)
    result = run(repo)
    assert [(s.environment, s.stage) for s in result.stages] == [("dev", "net"), ("eu", "store")]
    assert result.findings == ()


@pytest.mark.parametrize(
    ("metadata", "code"), [("staging", "SPEC-CONTEXT-002"), ("dev", "SPEC-CONTEXT-001")]
)
def test_a_directory_outside_project_yaml_is_checked(repo: Path, metadata: str, code: str) -> None:
    rel = put(repo, "projects/shop/envs/staging/stages/net/spec.yaml", prod_net(env=metadata))
    assert (code, rel) in coded(fails(repo))


def test_an_environment_spelled_otherwise_loses_no_file(repo: Path) -> None:
    envs = repo / "projects" / "shop" / "envs"
    (envs / "dev").rename(envs / "Dev")
    found = coded(fails(repo))
    assert ("CONTEXT-PATH-001", "projects/shop/envs/dev") in found
    assert ("SPEC-CONTEXT-001", "projects/shop/envs/Dev/stages/net/spec.yaml") in found
    (spelled,) = [f for f in fails(repo) if f.code == "CONTEXT-PATH-001"]
    assert "--env" not in spelled.message  # R2-3


def test_a_stage_directory_spelled_otherwise_is_context_001(repo: Path) -> None:
    (repo / DEV / "net").rename(repo / DEV / "Net")
    assert ("SPEC-CONTEXT-001", f"{DEV}/Net/spec.yaml") in coded(fails(repo))


@pytest.mark.parametrize(
    ("text", "code"),
    [
        (edit(NET, ('stage: "net"', 'stage: "bootstrap-db"')), "SPEC-STAGE-001"),
        (NET, "SPEC-CONTEXT-001"),
        ("kind: Stack\n", "INPUT-SCHEMA-001"),
    ],
    ids=["reserved", "other-stage", "no-model"],
)
def test_a_bootstrap_directory_with_spec_yaml_always_fails(
    repo: Path, text: str, code: str
) -> None:
    """D11, R2-2: an error of an existing code, the file in no stage and in no data."""
    rel = put(repo, f"{DEV}/bootstrap-db/spec.yaml", text)
    (repo / DEV / "bootstrap-x").mkdir()  # without spec.yaml: no finding
    put(
        repo,
        f"{DEV}/data/spec.yaml",
        edit(DATA, ('dependsOn: ["net"]', 'dependsOn: ["net", "bootstrap-db"]')),
    )
    found = fails(repo)
    assert code in [f.code for f in found if f.location and f.location.path == rel]
    assert ("SPEC-DEPENDS-001", f"{DEV}/data/spec.yaml") in coded(found)
    assert not any(f.location and "bootstrap-x" in (f.location.path or "") for f in found)


def test_an_unreadable_file_takes_part_without_a_model(repo: Path) -> None:
    spec = repo / DEV / "net" / "spec.yaml"
    spec.unlink()
    spec.mkdir()
    found = coded(fails(repo))
    assert ("INPUT-READ-001", f"{DEV}/net/spec.yaml") in found
    assert ("SPEC-REF-005", f"{DEV}/data/spec.yaml") in found
    assert "SPEC-DEPENDS-002" not in [code for code, _ in found]


def test_the_rules_between_stages_run(repo: Path) -> None:
    """:417: dependsOn to no stage, a cycle, and one name of resources in two stages."""
    put(
        repo,
        f"{DEV}/net/spec.yaml",
        edit(NET, ("  components:", '  dependsOn: ["data", "ghost"]\n  components:')),
    )
    twin = edit(NET, ('stage: "net"', 'stage: "twin"'), ("10.0.0.0/20", "10.1.0.0/20"))
    put(repo, f"{DEV}/twin/spec.yaml", twin)
    codes = [code for code, _ in coded(fails(repo))]
    assert {"SPEC-DEPENDS-002", "SPEC-DEPENDS-003", "SPEC-NAME-001"} <= set(codes)
    assert codes.count("SPEC-NAME-001") == 2  # one at each component, never twice


def test_errors_of_two_environments_and_warnings_come_at_once(repo: Path) -> None:
    """Condition 5: the warning of dev travels with the errors of prod and staging."""
    put(repo, f"{DEV}/data/spec.yaml", edit(DATA, ("versioning: true", "versioning: false")))
    put(repo, "projects/shop/envs/prod/stages/net/spec.yaml", prod_net(stage="other"))
    put(repo, "projects/shop/envs/staging/stages/net/spec.yaml", prod_net(env="staging"))
    found = coded(fails(repo))
    assert ("SPEC-LIFECYCLE-001", f"{DEV}/data/spec.yaml") in found
    assert ("SPEC-CONTEXT-001", "projects/shop/envs/prod/stages/net/spec.yaml") in found
    assert ("SPEC-CONTEXT-002", "projects/shop/envs/staging/stages/net/spec.yaml") in found


def test_warnings_alone_pass(repo: Path) -> None:
    put(repo, f"{DEV}/data/spec.yaml", edit(DATA, ("versioning: true", "versioning: false")))
    result = run(repo)
    assert [f.code for f in result.findings] == ["SPEC-LIFECYCLE-001"]
    assert len(result.stages) == 2


def test_a_broken_project_yaml_of_another_project_fails(repo: Path) -> None:
    put(repo, "projects/other/project.yaml", "kind: Project\n")
    assert any(f.location and f.location.path == "projects/other/project.yaml" for f in fails(repo))


def test_a_listing_error_names_its_environment(repo: Path) -> None:
    """Condition 4: of two environments, the finding points at the right one."""
    put(repo, "projects/shop/envs/prod/stages/net/spec.yaml", prod_net())
    (repo / "projects/shop/envs/prod/stages").rename(repo / "projects/shop/envs/prod/Stages")
    assert coded(fails(repo)) == [
        ("CONTEXT-PATH-001", "projects/shop/envs/prod/stages"),
        ("SPEC-CONTEXT-001", "projects/shop/envs/prod/Stages/net/spec.yaml"),  # note 1
    ]


def test_a_link_of_stages_keeps_the_other_environments(repo: Path) -> None:
    """Implementation review r1, note 3: the path guard of one listing stops no other."""
    put(repo, "projects/shop/envs/prod/stages/net/spec.yaml", prod_net(stage="other"))
    (repo / "target").mkdir()
    (repo / "projects/shop/envs/staging").mkdir()
    symlink(repo / "projects/shop/envs/staging/stages", repo / "target", directory=True)
    found = coded(fails(repo))
    assert ("INPUT-PATH-001", "projects/shop/envs/staging/stages") in found
    assert ("SPEC-CONTEXT-001", "projects/shop/envs/prod/stages/net/spec.yaml") in found


def test_bugs_of_the_domain_are_not_caught(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_args: object, **_kwargs: object) -> None:
        raise ValueError("a bug")

    monkeypatch.setattr(validate, "stacks_in", broken)
    with pytest.raises(ValueError, match="a bug"):
        run(repo)
    with pytest.raises(TypeError):
        run_validate(ValidateRequest(ContextRequest()), discover(repo, None), today=TODAY)  # type: ignore[call-arg]


def test_no_spec_yaml_is_lost(repo: Path) -> None:
    """Conditions 7 and 17: every spec.yaml of the tree, in any letter case, is in the data
    or has a finding at its path or at its directory."""
    put(repo, "projects/shop/envs/staging/stages/net/spec.yaml", prod_net(env="staging"))
    put(repo, "projects/shop/envs/prod/stages/net/spec.yaml", prod_net(env="dev"))
    put(repo, f"{DEV}/bootstrap-db/spec.yaml", edit(NET, ('stage: "net"', 'stage: "bootstrap-db"')))
    put(repo, f"{DEV}/other/Spec.yaml", NET)
    (repo / DEV / "empty").mkdir()
    (repo / "projects/shop/envs/dev").rename(repo / "projects/shop/envs/Dev")
    strays = [
        "spec.yaml",
        "envs/SPEC.yaml",
        "envs/Dev/net/spec.yaml",
        "envs/Dev/stages/x/y/spec.yaml",
    ]
    for stray in strays:  # implementation review r1, note 1: outside a stage, never read
        put(repo, f"projects/shop/{stray}", "{")
    found = fails(repo)
    places = {f.location.path for f in found if f.location and f.location.path}
    for top, _, names in os.walk(repo / "projects"):
        for name in names:
            if name.casefold() == "spec.yaml":
                rel = (Path(top) / name).relative_to(repo).as_posix()
                assert rel in places or rel.rpartition("/")[0] in places, rel
    assert {("SPEC-CONTEXT-001", f"projects/shop/{s}") for s in strays} <= set(coded(found))
    other = "projects/shop/envs/Dev/stages/other/Spec.yaml"
    (spelled,) = [f for f in found if f.location and f.location.path == other]
    assert "Rename the file to spec.yaml" in spelled.message  # condition 14, review r1 note 2
    assert spelled.code == "CONTEXT-PATH-001" and "--env" not in spelled.message
