"""``run_expand`` on copies of a client repository (plan Z1.3.10c: criteria 1-3, D4, D5, D9;
conditions R1, R6, R10, R11 and the eval scenarios of row Z1.12.3, prefix
``test_eval_scenario_``). Each failure compares the tree before and after: paths and bytes.
"""

import datetime as dt
import errno
import os
import shutil
from pathlib import Path
from typing import Any

import pytest

import infra.app
from blueprints.blueprint_data import commands
from fs_links import tree
from infra.adapters.blueprints import load_blueprints
from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.discovery import discover
from infra.app.blueprint import ExpandRequest, ExpandResult, run_expand
from infra.domain.blueprints.params import NEVER
from infra.domain.context import ContextRequest
from infra.domain.results import Failed, Finding
from infra.ports.environment_files import EnvironmentFiles

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid" / "s3"
# The package, not src/: the image's test stage has the installed wheel and no source tree.
APP = Path(infra.app.__file__).resolve().parent
ENV = "projects/shop/envs/dev"
STAGES = f"{ENV}/stages"
TODAY = dt.date(2026, 12, 1)
VERSION = "0.1.0"
OWNER = "zz-owner"  # a marker: no message carries a value of --set (condition 2)
BASE = (f"owner={OWNER}", "dataClass=internal")
SECOND = ("netStage=net2", "dataStage=data2", "cidr=10.0.16.0/20")
MARKERS = (OWNER, "net2", "data2", "10.0.16.0", "eu-west-3")


def _run(
    root: Path,
    *sets: str,
    cloud: str = "aws",
    region: str = "eu-west-1",
    where: str = ENV,
    name: str = "data",
    base: tuple[str, ...] = BASE,
    today: dt.date = TODAY,
    calls: list[str] | None = None,
    **context: Any,
) -> ExpandResult:
    found = discover(root / where, None)

    def files(project: str, environment: str) -> EnvironmentFiles:
        if calls is not None:
            calls.append(environment)
        return found.environment_files(project, environment)

    request = ExpandRequest(
        ContextRequest(**context), name, (f"cloud={cloud}", f"region={region}", *base, *sets)
    )
    return run_expand(
        request,
        found,
        found.environments,
        files,
        load_blueprints(),
        load_catalogs(),
        today=today,
        tool_version=VERSION,
    )


def _fails(root: Path, *sets: str, **kwargs: Any) -> list[Finding]:
    """The findings of a failed call that left the tree as it was and showed no marker."""
    before = tree(root)
    with pytest.raises(Failed) as caught:
        _run(root, *sets, **kwargs)
    assert tree(root) == before
    found = list(caught.value.findings)
    assert not [m for f in found for m in MARKERS if m in f.message]
    return found


def _where(found: list[Finding]) -> list[tuple[str, str | None, str | None]]:
    return [
        (f.code, f.location.path if f.location else None, f.location.field if f.location else None)
        for f in found
    ]


@pytest.fixture
def empty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The fixture without stages/."""
    for variable in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(variable, raising=False)
    root = tmp_path / "repo"
    shutil.copytree(FIXTURE, root)
    shutil.rmtree(root / STAGES)
    return root


@pytest.fixture
def expanded(empty: Path) -> Path:
    """The stages of a first expansion, written by the command (assumption 4)."""
    _run(empty)
    return empty


@pytest.fixture
def legacy(empty: Path) -> Path:
    """Hand-written stages net0 and old with other identifiers of components: PostgreSQL 15
    in old (a warning near its end of support) and its network 10.1.0.0/20."""
    net = (FIXTURE / STAGES / "net" / "spec.yaml").read_text(encoding="utf-8")
    data = (FIXTURE / STAGES / "data" / "spec.yaml").read_text(encoding="utf-8")
    for stage, text in (
        ("net0", net.replace('"net"', '"net0"').replace('"main"', '"core"')),
        (
            "old",
            data.replace('stage: "data"', 'stage: "old"')
            .replace('["net"]', '["net0"]')
            .replace("stage.net.main", "stage.net0.core")
            .replace('"db"', '"legacy"')
            .replace('"assets"', '"archive"')
            .replace('"16"', '"15"'),
        ),
    ):
        (empty / STAGES / stage).mkdir(parents=True)
        text = text.replace("10.0.0.0/20", "10.1.0.0/20")
        (empty / STAGES / stage / "spec.yaml").write_text(text, encoding="utf-8", newline="\n")
    return empty


# --- success ---------------------------------------------------------------------------------


def test_the_first_expansion_writes_the_bytes_of_the_expansion(empty: Path) -> None:
    result = _run(empty)
    paths = [stage.path for stage in result.expansion.stages]
    assert paths == [f"{STAGES}/net/spec.yaml", f"{STAGES}/data/spec.yaml"]
    for stage in result.expansion.stages:
        assert (empty / stage.path).read_bytes() == stage.content
    created = [STAGES, f"{STAGES}/data", f"{STAGES}/data/spec.yaml", f"{STAGES}/net", paths[0]]
    data = result.data()
    assert data["created"] == created
    assert (data["blueprint"], data["version"]) == ("data", VERSION)
    assert data["stages"] == [
        {"stage": s.stage, "path": s.path, "spec_hash": s.spec_hash}
        for s in result.expansion.stages
    ]
    assert result.text() == "".join(f"created {path}\n" for path in created)
    assert result.findings == ()


def test_the_levels_above_are_created_from_the_project(empty: Path) -> None:
    shutil.rmtree(empty / "projects" / "shop" / "envs")
    result = _run(empty, where="projects/shop", environment="dev")
    assert [rel.as_posix() for rel in result.created][:3] == ["projects/shop/envs", ENV, STAGES]


def test_a_warning_of_an_existing_stage_is_kept_once(legacy: Path) -> None:
    """D4: the second pass gives the warnings; the first pass, which passed, adds none.
    The stage of the directory does not matter (assumption 3)."""
    result = _run(legacy, "postgresVersion=15", where=f"{STAGES}/old", today=dt.date(2027, 12, 1))
    assert _where(list(result.findings)) == [
        ("SPEC-VERSION-002", None, "stages.data.spec.components[0].version"),
        ("SPEC-VERSION-002", f"{STAGES}/old/spec.yaml", "spec.components[0].version"),
    ]
    assert all(f.severity == "warning" for f in result.findings)


# --- criterion 1: collisions -----------------------------------------------------------------


def test_eval_scenario_a_second_expansion_with_the_default_stages_collides(
    expanded: Path,
) -> None:
    assert _where(_fails(expanded)) == [
        ("BLUEPRINT-STAGE-002", f"{STAGES}/net", "parameters.netStage"),
        ("BLUEPRINT-STAGE-002", f"{STAGES}/data", "parameters.dataStage"),
    ]


@pytest.mark.parametrize(("entry", "kind"), [("Data", "dir"), ("DATA", "dir"), ("data", "file")])
def test_eval_scenario_an_entry_in_other_letter_case_collides_on_every_system(
    empty: Path, entry: str, kind: str
) -> None:
    (empty / STAGES).mkdir()
    if kind == "dir":
        (empty / STAGES / entry).mkdir()
    else:
        (empty / STAGES / entry).write_bytes(b"x\n")
    (found,) = _fails(empty)
    assert _where([found]) == [("BLUEPRINT-STAGE-002", f"{STAGES}/{entry}", "parameters.dataStage")]
    assert "without spec.yaml" in found.message


def test_a_stage_directory_that_appears_meanwhile_is_at_its_parameter(
    empty: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R1: the port has no names of parameters; app/ puts the field."""
    real = Path.mkdir

    def racing(self: Path, *args: Any, **kwargs: Any) -> None:
        real(self, *args, **kwargs)
        if self.name == "data":
            raise FileExistsError(errno.EEXIST, "x")

    (empty / STAGES).mkdir()
    before = tree(empty)
    monkeypatch.setattr(Path, "mkdir", racing)
    with pytest.raises(Failed) as caught:
        _run(empty)
    assert _where(list(caught.value.findings)) == [
        ("BLUEPRINT-STAGE-002", f"{STAGES}/data", "parameters.dataStage")
    ]
    assert set(tree(empty)) - set(before) == {f"{STAGES}/data"}  # not this call's: kept


# --- criterion 2: the write ------------------------------------------------------------------


def _fsync(monkeypatch: pytest.MonkeyPatch, exc: BaseException) -> None:
    """The second fsync (the spec.yaml of the second stage) raises."""
    calls = iter(range(1, 100))
    real = os.fsync

    def fsync(fd: int) -> None:
        if next(calls) == 2:
            raise exc
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)


@pytest.mark.parametrize("exc", [OSError(errno.EIO, "x"), KeyboardInterrupt()], ids=["io", "stop"])
def test_eval_scenario_a_failed_write_leaves_the_repository_as_it_was(
    empty: Path, monkeypatch: pytest.MonkeyPatch, exc: BaseException
) -> None:
    _fsync(monkeypatch, exc)
    assert _where(_fails(empty)) == [("BLUEPRINT-WRITE-001", f"{STAGES}/data/spec.yaml", None)]


def test_eval_scenario_a_failed_cleanup_lists_what_is_left(
    empty: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = tree(empty)
    _fsync(monkeypatch, OSError(errno.EIO, "x"))
    real = Path.rmdir

    def rmdir(self: Path) -> None:
        if self.name == "net":
            raise PermissionError(errno.EACCES, "x")
        real(self)

    monkeypatch.setattr(Path, "rmdir", rmdir)
    with pytest.raises(Failed) as caught:
        _run(empty)
    found = list(caught.value.findings)
    left = [f.location.path for f in found if f.code == "BLUEPRINT-CLEANUP-001" and f.location]
    assert found[0].code == "BLUEPRINT-WRITE-001"
    assert sorted(path or "" for path in left) == sorted(set(tree(empty)) - set(before))
    assert set(left) == {STAGES, f"{STAGES}/net"}  # net/spec.yaml was removed


# --- criterion 3 and D4: the validation together with the stages already there -------------


def test_eval_scenario_a_second_data_on_the_same_account_gives_six_name_findings(
    expanded: Path,
) -> None:
    found = _fails(expanded, *SECOND)
    assert {f.code for f in found} == {"SPEC-NAME-001"}  # R10: no BLUEPRINT-EXISTING-001
    with_path = sorted((f.location.path or "") for f in found if f.location and f.location.path)
    assert with_path == [f"{STAGES}/data/spec.yaml"] * 2 + [f"{STAGES}/net/spec.yaml"]
    moved = sorted(f.location.field or "" for f in found if f.location and not f.location.path)
    assert moved == [
        "stages.data2.spec.components[0].name",
        "stages.data2.spec.components[1].name",
        "stages.net2.spec.components[0].name",
    ]
    assert all(f.location.line is None for f in found if f.location and not f.location.path)


def test_eval_scenario_a_broken_existing_stage_blocks_with_its_own_findings(
    legacy: Path,
) -> None:
    spec = legacy / STAGES / "old" / "spec.yaml"
    text = spec.read_text(encoding="utf-8").replace('"15"', '"9"')
    spec.write_text(text, encoding="utf-8", newline="\n")
    found = _fails(legacy)
    assert found[-1].code == "BLUEPRINT-EXISTING-001"
    assert (found[-1].severity, found[-1].location) == ("info", None)
    assert all(
        f.location and f.location.path == spec.relative_to(legacy).as_posix() for f in found[:-1]
    )
    assert found[:-1]


def test_a_stage_that_depends_on_a_new_stage_is_an_existing_error(legacy: Path) -> None:
    """R11: dependsOn on a stage the expansion would create fails the first pass."""
    spec = legacy / STAGES / "old" / "spec.yaml"
    text = spec.read_text(encoding="utf-8").replace('["net0"]', '["net0", "data"]')
    spec.write_text(text, encoding="utf-8", newline="\n")
    assert _where(_fails(legacy)) == [
        ("SPEC-DEPENDS-002", f"{STAGES}/old/spec.yaml", "spec.dependsOn[1]"),
        ("BLUEPRINT-EXISTING-001", None, None),
    ]


def test_an_overlapping_network_without_a_name_collision_gets_the_hint(legacy: Path) -> None:
    """D12 and R10: an error of the second pass, so no BLUEPRINT-EXISTING-001."""
    found = _fails(legacy, "cidr=10.1.8.0/24")
    assert _where(found) == [
        ("SPEC-NETWORK-001", None, "stages.net.spec.components[0].cidr"),
        ("SPEC-NETWORK-001", f"{STAGES}/net0/spec.yaml", "spec.components[0].cidr"),
        ("BLUEPRINT-NETWORK-001", None, "parameters.cidr"),
    ]


def test_a_rule_of_the_client_in_a_new_file_is_at_its_stage(empty: Path) -> None:
    """R6: a region outside client.yaml (SPEC-REGION-001) is at stages.<stage>, no path."""
    found = _fails(empty, region="eu-west-3")
    assert {(f.code, f.location.path if f.location else "?") for f in found} == {
        ("SPEC-REGION-001", None)
    }
    assert {f.location.field for f in found if f.location} == {
        "stages.net.spec.region",
        "stages.data.spec.region",
    }


# --- bucket and bucket-scratch (plan Z1.3.10h) -----------------------------------------------

KEEP, SCRATCH = "noncurrentExpireAfterDays=30", "expireAfterDays=7"


@pytest.fixture
def files(empty: Path) -> Path:
    """The bucket files in the stage files."""
    _run(empty, KEEP, name="bucket")
    return empty


@pytest.mark.parametrize("sets", [KEEP, SCRATCH])
def test_eval_scenario_a_bucket_without_the_number_of_days(empty: Path, sets: str) -> None:
    name = "bucket" if sets == KEEP else "bucket-scratch"
    found = _fails(empty, name=name)
    field = f"parameters.{sets.partition('=')[0]}"
    assert _where(found) == [("BLUEPRINT-PARAM-002", None, field)]
    assert found[0].message.endswith(NEVER)


def test_eval_scenario_a_bucket_without_the_class_of_data(empty: Path) -> None:
    for name, days in (("bucket", KEEP), ("bucket-scratch", SCRATCH)):
        found = _fails(empty, days, name=name, base=BASE[:1])
        assert _where(found) == [("BLUEPRINT-PARAM-002", None, "parameters.dataClass")]


def _taken(found: list[Finding], stage: str) -> None:
    field = "spec.components[0].name"
    assert _where(found) == [
        ("SPEC-NAME-001", f"{STAGES}/files/spec.yaml", field),
        ("SPEC-NAME-001", None, f"stages.{stage}.{field}"),
    ]


def test_eval_scenario_a_second_bucket_with_the_same_identifier(files: Path) -> None:
    _taken(_fails(files, KEEP, "stage=reports", name="bucket"), "reports")


@pytest.mark.parametrize("data_class", ["internal", "personal"])
@pytest.mark.parametrize("days", ["30", "null"])
@pytest.mark.parametrize("name", ["bucket", "bucket-scratch"])
def test_eval_scenario_the_commands_of_the_readme(
    empty: Path, name: str, days: str, data_class: str
) -> None:
    """The first and the next bucket, as written; only the class and the days are filled in."""
    first, following = commands(name)
    assert "--set stage=" in following and "--set component=" in following
    for command in (first, following):
        start, *sets = command.split(" --set ")
        assert start == f"infra blueprint expand {name}"
        given = dict(pair.split("=", 1) for pair in sets)
        call: dict[str, Any] = {"name": name, "base": ()}
        call |= {key: given.pop(key) for key in ("cloud", "region")}
        pairs = [f"{key}={value}" for key, value in given.items()]
        found = _fails(empty, *pairs, **call)  # a place to fill in is no value
        assert [x.code for x in found] == ["BLUEPRINT-PARAM-003"] * 2
        filled = [pair.replace("<days-or-null>", days) for pair in pairs]
        filled = [pair.replace("<internal-or-personal>", data_class) for pair in filled]
        assert _run(empty, *filled, **call).created


def test_eval_scenario_a_second_bucket_with_its_own_identifier(files: Path) -> None:
    before = tree(files)
    result = _run(files, KEEP, "stage=reports", "component=reports", name="bucket")
    after = tree(files)
    assert {path: after[path] for path in before} == before
    assert [rel.as_posix() for rel in result.created] == sorted(set(after) - set(before))


def test_eval_scenario_a_scratch_bucket_with_the_identifier_of_a_bucket(files: Path) -> None:
    _taken(_fails(files, SCRATCH, "component=files", name="bucket-scratch"), "scratch")


@pytest.mark.parametrize("name", ["bucket", "bucket-scratch"])
def test_a_bucket_at_the_eu_provider_through_the_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    for variable in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(variable, raising=False)
    root = tmp_path / "repo"
    shutil.copytree(FIXTURE.parent / "scaleway", root)
    days = (KEEP if name == "bucket" else SCRATCH).partition("=")[0] + "=null"
    place = "projects/shop"
    result = _run(
        root, days, cloud="scaleway", region="fr-par", name=name, where=place, environment="eu"
    )
    (stage,) = result.expansion.stages
    assert (root / stage.path).read_bytes() == stage.content
    assert result.findings == ()


# --- before the listing: context, name, --set, availability ---------------------------------


def test_eval_scenario_a_repeated_set_fails_before_any_read(empty: Path) -> None:
    calls: list[str] = []
    found = _fails(empty, "owner=other", calls=calls)
    assert _where(found) == [("BLUEPRINT-SET-001", None, "--set")]
    assert calls == []


def test_an_unknown_blueprint_names_the_package_only(empty: Path) -> None:
    """R6: the name given is not in the output; stages/ is not read."""
    calls: list[str] = []
    (found,) = _fails(empty, name="zz-unknown", calls=calls)
    assert _where([found]) == [("BLUEPRINT-NAME-001", None, "NAME")]
    assert "zz-unknown" not in found.message
    assert "data" in found.message
    assert calls == []


def test_scaleway_gives_the_gaps_without_listing(empty: Path) -> None:
    calls: list[str] = []
    found = _fails(empty, cloud="scaleway", region="fr-par", calls=calls)
    assert {f.code for f in found} == {"BLUEPRINT-PLATFORM-001"}
    assert calls == []


def test_an_environment_without_the_section_of_the_platform(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Plan Z1.2.8b, W6: an AWS stage in an environment of the EU provider alone is
    SPEC-CONTEXT-003 at every new stage, code 1, nothing written, no RuntimeError."""
    for variable in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(variable, raising=False)
    root = tmp_path / "repo"
    shutil.copytree(FIXTURE.parent / "scaleway", root)
    found = _fails(root, where="projects/shop", environment="eu")
    # The findings of the new files are at their stages in the blueprint's output (D4).
    assert _where(found) == [
        ("SPEC-CONTEXT-003", None, "stages.data.spec.cloud"),
        ("SPEC-CONTEXT-003", None, "stages.net.spec.cloud"),
    ]


@pytest.mark.parametrize(
    ("where", "context"),
    [("projects/shop", {}), ("projects/shop/bootstrap", {}), ("", {"project": "shop"})],
)
def test_without_an_environment_it_is_context_env_002(
    empty: Path, where: str, context: dict[str, str]
) -> None:
    (empty / "projects" / "shop" / "bootstrap").mkdir(exist_ok=True)
    found = _fails(empty, where=where, **context)
    assert _where(found) == [("CONTEXT-ENV-002", None, "environment")]


def test_the_warnings_of_the_context_travel_with_an_error(empty: Path) -> None:
    found = _fails(empty, name="zz-unknown", aws_profile_flag="a", aws_default_profile_env="b")
    assert [f.code for f in found] == ["CONTEXT-PROFILE-001", "BLUEPRINT-NAME-001"]


def test_app_reads_no_clock() -> None:
    """Condition 7: the day and the release come from cli/ (ruff bans it in domain/)."""
    banned = ("datetime.now", "date.today", "time.time", ".utcnow", "__version__")
    paths = sorted(APP.rglob("*.py"))
    assert paths, APP
    for path in paths:
        text = path.read_text(encoding="utf-8")
        assert not [word for word in banned if word in text], path.relative_to(APP).as_posix()
