"""``render_stage``: from a stage of the fixture repository to its files (plan Z1.5.9a, T1-T7;
W4, W5, W7; conditions Security 6), and ``write_rendered`` with a stand-in port (plan Z1.5.9e,
T16). The repository is the one of ``render.render_repo``."""

import dataclasses
import datetime as dt
import os
import sys
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any

import pytest

from fs_links import symlink
from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.discovery import discover
from infra.adapters.templates import load_templates
from infra.app import render
from infra.app.render import NO_MODULES
from infra.app.validate import ValidateRequest, run_validate
from infra.domain.context import ContextRequest
from infra.domain.naming import merged_lock, names_lock_bytes
from infra.domain.render import GENERATED_FILES, stage_mapping
from infra.domain.results import Blocked, Failed, Finding, LeftBehind
from render.render_data import bucket, stage, stage_text
from render.render_repo import BOOTSTRAP, FILES, TODAY, copied, put, run
from render.stack_data import MANIFEST, TWO, example_files
from render.state_data import lock

NAMES = f"{FILES}/generated/names.lock.yaml"
MODULES = f"{FILES}/generated/modules.yaml"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    return copied(tmp_path)


@pytest.fixture
def mapped(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """The calls of the mapping of a stage (Security 6)."""
    calls: list[object] = []

    def counted(*args: Any, **kw: Any) -> Any:
        calls.append(args)
        return real(*args, **kw)

    real = stage_mapping
    monkeypatch.setattr(render, "stage_mapping", counted)
    return calls


def raised(kind: type[Failed | Blocked], repo: Path, *args: Any, **kw: Any) -> list[Finding]:
    with pytest.raises((Failed, Blocked)) as caught:
        run(repo, *args, **kw)
    assert isinstance(caught.value, kind)
    return list(caught.value.findings)


def codes(found: list[Finding]) -> list[tuple[str, str | None]]:
    return [(f.code, f.location.field if f.location else None) for f in found]


def test_a_stage_with_buckets_gives_every_file_of_generated(repo: Path) -> None:
    # T1: the files are the ones of stack_files and state_files for the same stage.
    rendered = run(repo)
    assert (rendered.project, rendered.environment, rendered.stage) == ("shop", "dev", "files")
    assert rendered.directory == PurePosixPath(f"{FILES}/generated")
    assert list(rendered.files) == sorted(GENERATED_FILES)
    names = names_lock_bytes(merged_lock(None, "acme", "shop", stage(*TWO).mapping().names))
    expected = {k: v.encode() for k, v in example_files().items()} | {
        "modules.yaml": MANIFEST,
        "names.lock.yaml": names,
    }
    assert dict(rendered.files) == expected
    assert not any(b"\r" in data for data in rendered.files.values())
    assert rendered.lock_before is None and rendered.findings == ()


def test_a_second_render_gives_the_same_bytes_and_keeps_the_lock(repo: Path) -> None:
    # T2, W7, Security 6: also on another day; the day reaches no file.
    first = run(repo)
    put(repo, NAMES, first.files["names.lock.yaml"])
    put(repo, MODULES, first.files["modules.yaml"])
    second = run(repo, today=TODAY + dt.timedelta(days=40))
    assert second.findings == ()
    assert second.files == first.files
    assert second.lock_before == first.files["names.lock.yaml"]


def test_a_frozen_name_wins_and_a_new_component_gets_its_entry(repo: Path) -> None:
    # T6
    old = [
        (env, comp, dataclasses.replace(name, name="acme-shop-dev-assets-old"))
        if name.kind == "base"
        else (env, comp, name)
        for env, comp, name in stage(bucket("assets")).mapping().names
    ]
    put(repo, NAMES, names_lock_bytes(merged_lock(None, "acme", "shop", old)))
    rendered = run(repo)
    assert b'"base_name": "acme-shop-dev-assets-old"' in rendered.files["inputs.auto.tfvars.json"]
    written = rendered.files["names.lock.yaml"]
    assert b"acme-shop-dev-assets-old" in written and b"logs-archive" in written
    assert rendered.lock_before is not None and rendered.lock_before != written


def broken(repo: Path, rel: str) -> None:
    text = (repo / rel).read_text(encoding="utf-8")
    put(repo, rel, text.replace('owner: "platform-team"', 'owner: "Platform Team"').encode())


@pytest.mark.parametrize(
    "rel",
    [
        f"{FILES}/spec.yaml",
        "projects/shop/envs/dev/stages/net/spec.yaml",
        "projects/shop/envs/prod/stages/net/spec.yaml",
    ],
    ids=["the-stage", "another-stage", "another-environment"],
)
def test_an_error_anywhere_in_the_project_renders_nothing(
    repo: Path, mapped: list[object], rel: str
) -> None:
    # T3: the findings of infra validate, nothing else.
    if not (repo / rel).exists():
        net = (repo / "projects/shop/envs/dev/stages/net/spec.yaml").read_text("utf-8")
        prod = net.replace('environment: "dev"', 'environment: "prod"')
        put(repo, rel, prod.replace('region: "eu-west-1"', 'region: "eu-central-1"').encode())
    run(repo)  # passes before the change
    broken(repo, rel)
    found = raised(Failed, repo)
    with pytest.raises(Failed) as validated:
        run_validate(
            ValidateRequest(ContextRequest(project="shop")),
            discover(repo, None),
            discover(repo, None).environments,
            discover(repo, None).environment_reader,
            discover(repo, None),
            load_catalogs(),
            today=TODAY,
        )
    assert found == list(validated.value.findings) and found
    assert len(mapped) == 1  # only the render before the change


def test_a_stage_that_is_not_there_is_no_stage_even_with_errors(repo: Path) -> None:
    # W4, D8
    broken(repo, "projects/shop/envs/dev/stages/net/spec.yaml")
    assert codes(raised(Failed, repo, "nothing")) == [("CONTEXT-STAGE-001", "STAGE")]
    assert codes(raised(Failed, repo, "../files")) == [("CONTEXT-STAGE-001", "STAGE")]


@pytest.mark.parametrize(
    ("args", "kw"),
    [
        ((None,), {}),
        (("files",), {"env": None}),
        (("bootstrap",), {}),
        (("bootstrap-dev",), {}),
    ],
    ids=["no-stage", "no-environment", "bootstrap", "bootstrap-dev"],
)
def test_without_one_stage_of_an_environment_nothing_is_rendered(
    repo: Path, args: tuple[Any, ...], kw: dict[str, Any]
) -> None:
    assert codes(raised(Failed, repo, *args, **kw)) == [("CONTEXT-STAGE-001", "STAGE")]


def test_the_stage_of_the_directory_and_another_one_given(repo: Path) -> None:
    start = repo / FILES
    assert run(repo, None, env=None, start=start).stage == "files"
    assert codes(raised(Failed, repo, "net", env=None, start=start)) == [
        ("CONTEXT-MISMATCH-001", "STAGE")
    ]


def test_without_modules_every_block_comes_at_once(repo: Path, mapped: list[object]) -> None:
    # T4, D5: no package of a module and no lock of the bootstrap, in one Blocked.
    found = raised(Blocked, repo, modules=NO_MODULES)
    assert [(f.code, f.location.field if f.location else None) for f in found] == [
        ("RENDER-SUPPORT-001", "spec.components[0].type"),
        ("RENDER-SUPPORT-001", "spec.components[1].type"),
    ]
    (repo / BOOTSTRAP).unlink()
    assert sorted(f.code for f in raised(Blocked, repo, modules=NO_MODULES)) == [
        "NAMES-LOCK-004",
        "RENDER-SUPPORT-001",
        "RENDER-SUPPORT-001",
    ]


def test_a_broken_manifest_of_modules_comes_with_the_other_blocks(repo: Path) -> None:
    put(repo, MODULES, MANIFEST + b"# by hand\n")
    assert codes(raised(Blocked, repo)) == [("RENDER-MODULES-002", None)]
    (repo / BOOTSTRAP).unlink()
    assert [f.code for f in raised(Blocked, repo, modules=NO_MODULES)] == [
        "RENDER-MODULES-002",
        "RENDER-SUPPORT-001",
        "RENDER-SUPPORT-001",
        "NAMES-LOCK-004",
    ]


def foreign_lock() -> bytes:
    return names_lock_bytes(merged_lock(None, "acme", "crm", stage(*TWO).mapping().names))


def swapped_lock() -> bytes:
    swap = {"assets": "logs-archive", "logs-archive": "assets"}
    names = [(env, swap[comp], name) for env, comp, name in stage(*TWO).mapping().names]
    return names_lock_bytes(merged_lock(None, "acme", "shop", names))


@pytest.mark.parametrize("cause", ["depends-on", "frozen-name"])
def test_a_broken_manifest_comes_with_a_block_of_the_mapping(repo: Path, cause: str) -> None:
    if cause == "depends-on":
        text = stage_text(*TWO).replace("  components:", '  dependsOn: ["net"]\n  components:')
        put(repo, f"{FILES}/spec.yaml", text.encode())
    else:
        put(repo, NAMES, swapped_lock())
    alone = codes(raised(Blocked, repo))
    assert alone and "RENDER-MODULES-002" not in dict(alone)
    put(repo, MODULES, MANIFEST + b"# by hand\n")
    assert codes(raised(Blocked, repo)) == [("RENDER-MODULES-002", None), *alone]


@pytest.mark.parametrize(
    ("content", "kind"),
    [
        (b"x" * (1024 * 1024 + 1), Failed),
        (b"names: [\n", Failed),
        (b'apiVersion: "infra/v0"\nkind: "NamesLock"\n', Failed),
        (names_lock_bytes(lock()) + b"# a comment\n", Blocked),
        (foreign_lock(), Blocked),
    ],
    ids=["too-large", "no-yaml", "another-schema", "not-of-infra", "another-project"],
)
def test_a_lock_of_the_stage_that_does_not_read_stops_before_the_mapping(
    repo: Path, mapped: list[object], content: bytes, kind: type[Failed | Blocked]
) -> None:
    # T5, D4, Security 6: never names computed in place of the frozen ones.
    put(repo, NAMES, content)
    assert raised(kind, repo) and mapped == []


def test_a_link_or_a_directory_in_place_of_the_lock(repo: Path, mapped: list[object]) -> None:
    (repo / NAMES).mkdir(parents=True)
    assert raised(Failed, repo) and mapped == []
    (repo / NAMES).rmdir()
    put(repo, "elsewhere.yaml", names_lock_bytes(lock()))
    symlink(repo / NAMES, repo / "elsewhere.yaml")
    assert raised(Failed, repo) and mapped == []


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="POSIX permissions, which root ignores"
)
def test_a_lock_without_read_permission(repo: Path, mapped: list[object]) -> None:
    put(repo, NAMES, names_lock_bytes(lock()))
    (repo / NAMES).chmod(0)
    try:
        assert raised(Failed, repo) and mapped == []
    finally:
        (repo / NAMES).chmod(0o600)


def test_a_template_outside_the_checks_ends_the_render(repo: Path) -> None:
    # T7 through the use case; the cases are in tests/render/test_generated.py.
    templates = dict(load_templates())
    templates["outputs.tf"] += 'data "external" "x" {\n  program = ["calc"]\n}\n'
    found = raised(Failed, repo, templates=templates)
    assert {f.code for f in found} == {"RENDER-CODE-001"}
    assert all(f.message.startswith("outputs.tf:") and "calc" not in f.message for f in found)


def test_a_swapped_lock_is_blocked_by_the_render_alone(repo: Path) -> None:
    # T16, D8, condition 2: NAMES-LOCK-001 as before; infra validate gives no SPEC-NAME-001.
    put(repo, NAMES, swapped_lock())
    assert {f.code for f in raised(Blocked, repo)} == {"NAMES-LOCK-001"}
    found = discover(repo, None)
    request = ValidateRequest(ContextRequest(project="shop"))
    reader, catalogs = found.environment_reader, load_catalogs()
    run_validate(request, found, found.environments, reader, found, catalogs, today=TODAY)


def test_the_render_compares_the_locks_of_the_other_stages(repo: Path) -> None:
    # ADR-021 in the render without step 3 (impl-rv r1: DevOps 1, Security Fable 2).
    held = names_lock_bytes(merged_lock(None, "acme", "shop", stage(*TWO).mapping().names))
    other = "projects/shop/envs/dev/stages/old/generated/names.lock.yaml"
    put(repo, other, held)
    found = {(f.code, f.location.path if f.location else None) for f in raised(Failed, repo)}
    assert ("SPEC-NAME-001", other) in found
    (repo / other).unlink()
    put(repo, other.replace("/dev/", "/prod/"), held.replace(b"\n", b"\r\n"))
    assert {f.code for f in raised(Blocked, repo)} == {"NAMES-LOCK-002"}


# --- write_rendered (plan Z1.5.9e, T16; W3, W5) -------------------------------------------


class Port:
    """A stand-in of GeneratedFiles that keeps its calls, or raises ``error``."""

    def __init__(self, error: Failed | LeftBehind | None = None) -> None:
        self.calls: list[tuple[PurePosixPath, Any, bytes | None]] = []
        self.error = error

    def replace_generated(
        self, directory: PurePosixPath, files: Any, lock_before: bytes | None
    ) -> None:
        self.calls.append((directory, files, lock_before))
        if self.error is not None:
            raise self.error


def rendered(lock: bytes, before: bytes | None) -> render.RenderedStage:
    files = MappingProxyType({"main.tf": b"m\n", "names.lock.yaml": lock, "backend.tf": b"b\n"})
    directory = PurePosixPath(FILES, "generated")
    return render.RenderedStage("shop", "dev", "files", directory, files, before, ())


@pytest.mark.parametrize(
    ("before", "state"),
    [(None, "created"), (b"lock\n", "unchanged"), (b"other\n", "changed")],
)
def test_write_rendered_gives_the_port_the_stage_as_it_is(before: bytes | None, state: str) -> None:
    # The mapping goes unsorted and uncopied: the adapter alone fixes the order (W3).
    stage = rendered(b"lock\n", before)
    port = Port()
    result = render.write_rendered(stage, port)
    ((directory, files, lock_before),) = port.calls
    assert directory == stage.directory and files is stage.files and lock_before is before
    assert list(files) == ["main.tf", "names.lock.yaml", "backend.tf"]
    assert result.rendered is stage and result.names_lock == state
    assert render.names_lock_change(before, b"lock\n") == state


def test_the_result_names_files_and_the_state_of_the_lock_only() -> None:
    result = render.write_rendered(rendered(b"secret-name\n", None), Port())
    assert result.data() == {
        "project": "shop",
        "environment": "dev",
        "stage": "files",
        "directory": f"{FILES}/generated",
        "files": ["backend.tf", "main.tf", "names.lock.yaml"],
        "names_lock": "created",
    }
    assert result.text() == f"rendered {FILES}/generated (3 files, names.lock.yaml created)\n"


def test_a_failure_of_the_port_carries_the_warnings_of_the_render() -> None:
    write = Finding(source="render", severity="error", code="RENDER-WRITE-001", message="x")
    warning = Finding(source="render", severity="warning", code="RENDER-MODULES-001", message="y")
    stage = dataclasses.replace(rendered(b"lock\n", None), findings=(warning,))
    with pytest.raises(Failed) as failed:
        render.write_rendered(stage, Port(Failed(write)))
    assert failed.value.findings == (warning, write)
    cause = KeyboardInterrupt()
    with pytest.raises(LeftBehind) as left:
        render.write_rendered(stage, Port(LeftBehind(cause, write)))
    assert left.value.cause is cause and left.value.findings == (warning, write)
