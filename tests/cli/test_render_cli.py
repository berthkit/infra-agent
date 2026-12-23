"""``infra render`` through ``main`` (plan Z1.5.9c, D1, D6, D7, D9; plan Z1.5.9e, T14; conditions
W1, W5-W8, S8-S10, A1, A3, A5, Security 5-8). The tree is compared from the directory above
the repository; the lock of modules of the tests comes only from ``with_test_modules``, and
two tests take the one shipped with infra (Security W10 of plan Z1.5.1a)."""

import dataclasses
import inspect
import json
import os
import re
import shutil
import sys
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import typer

import infra
from fs_links import hardlink, symlink, tree
from infra.adapters import modules_lock
from infra.adapters.catalog import load_catalogs
from infra.adapters.fs import generated_files, repo_files
from infra.adapters.fs.discovery import discover, logical_cwd
from infra.cli import main as cli_main
from infra.cli import render as render_cli
from infra.cli.context_options import CONTEXT_COMMANDS
from infra.cli.main import build_app, main
from infra.cli.output import Envelope
from infra.domain.render import (
    GENERATED_FILES,
    ModulePackage,
    stage_modules,
    stage_modules_bytes,
)
from render.render_data import bucket, stage_text
from render.render_repo import FILES, copied, put, with_test_modules
from render.render_repo import run as rendered
from render.stack_data import COMMIT, DIGEST, LOCK, MANIFEST, TWO

VALID = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid"
GENERATED = f"{FILES}/generated"
NAMES = f"{GENERATED}/names.lock.yaml"
MODULES = f"{GENERATED}/modules.yaml"
DATA = "projects/shop/envs/dev/stages/data/spec.yaml"
PROD = "projects/shop/envs/prod/stages/net/spec.yaml"
LISTED = [  # the files of the contract, in the order of sorted() (S8)
    ".terraform.lock.hcl",
    "backend.tf",
    "encryption.tf",
    "inputs.auto.tfvars.json",
    "main.tf",
    "modules.yaml",
    "names.lock.yaml",
    "outputs.tf",
    "providers.tf",
    "variables.tf",
    "versions.tf",
]
CANARY = "../zz-canary-7f3"
WINDOWS = sys.platform == "win32"

Run = Callable[..., tuple[int, str, str]]


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "SCW_PROFILE", "INFRA_DEBUG"):
        monkeypatch.delenv(name, raising=False)
    return copied(tmp_path)


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    def call(start: Path, *args: str, command: str = "render") -> tuple[int, str, str]:
        monkeypatch.chdir(start)
        monkeypatch.setenv("PWD", str(start))
        code = main([command, *args])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return call


@pytest.fixture
def modules(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with_test_modules(monkeypatch)
    yield


def envelope(out: str) -> dict[str, Any]:
    Envelope.model_validate_json(out)
    document: dict[str, Any] = json.loads(out)
    return document


def codes(out: str) -> list[str]:
    return [f["code"] for f in envelope(out)["findings"]]


def changed(before: dict[str, Any], after: dict[str, Any]) -> set[str]:
    return {k for k in before.keys() | after.keys() if before.get(k) != after.get(k)}


def clean(tmp_path: Path, *outputs: str) -> None:
    """No absolute path, no bytes of a written file and no name from the lock (S7, S8)."""
    both = "".join(outputs)
    assert str(tmp_path) not in both and tmp_path.as_posix() not in both
    assert "# Written by infra." not in both and "acme-shop-dev-" not in both
    assert not re.search(r"infra-tmp-[0-9a-f]{16}", both)  # Security 9


def broken(repo: Path, rel: str) -> None:
    text = (repo / rel).read_text(encoding="utf-8")
    put(repo, rel, text.replace('owner: "platform-team"', 'owner: "Platform Team"').encode())


# --- exit code 0 ---------------------------------------------------------------------------


def test_a_render_writes_only_generated_of_the_stage(
    repo: Path, run: Run, modules: None, tmp_path: Path
) -> None:
    expected = rendered(repo).files
    assert b"# Written by infra." in expected["main.tf"]
    assert b"acme-shop-dev-" in expected["names.lock.yaml"]
    before = tree(tmp_path)
    code, out, err = run(repo / FILES, "--json")
    after = tree(tmp_path)
    assert (code, err) == (0, "")
    assert {k.rsplit("/", 1)[0] for k in changed(before, after)} <= {
        f"repo/{FILES}",
        f"repo/{GENERATED}",
    }
    assert {k: v for k, v in after.items() if k.startswith(f"repo/{GENERATED}/")} == {
        f"repo/{GENERATED}/{name}": data for name, data in expected.items()
    }
    document = envelope(out)
    data = document["data"]
    assert (document["exit_code"], document["findings"]) == (0, [])
    assert data == {
        "project": "shop",
        "environment": "dev",
        "stage": "files",
        "directory": GENERATED,
        "files": LISTED,
        "names_lock": "created",
    }
    assert sorted(GENERATED_FILES) == LISTED
    clean(tmp_path, out, err)


def test_the_state_of_the_lock_of_names_and_the_text(
    repo: Path, run: Run, modules: None, tmp_path: Path
) -> None:
    assert run(repo / FILES)[0] == 0
    code, out, err = run(repo / FILES)
    assert (code, out, err) == (
        0,
        f"rendered {GENERATED} (11 files, names.lock.yaml unchanged)\n",
        "",
    )
    assert "complete" not in out and "clean" not in out  # S9
    put(repo, f"{FILES}/spec.yaml", stage_text(*TWO, bucket("media")).encode())
    code, out, _ = run(repo, "files", "--project", "shop", "--env", "dev", "--json")
    assert (code, envelope(out)["data"]["names_lock"]) == (0, "changed")
    assert b"acme-shop-dev-media" in (repo / NAMES).read_bytes()
    clean(tmp_path, out)


def test_a_warning_of_the_day_of_the_cli_keeps_exit_code_zero(
    repo: Path, run: Run, modules: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # W6, DevOps 3 of Z1.5.9a: the warning comes from a stage with postgres that is not rendered.
    data = (VALID / "s3" / DATA).read_text(encoding="utf-8")
    put(repo, DATA, data[: data.index('    - type: "bucket"')].encode())

    class Clock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> Clock:
            return cls(2028, 12, 1, tzinfo=UTC)  # 89 days before the end of postgres 16

    monkeypatch.setattr(render_cli, "datetime", Clock)
    code, out, err = run(repo / FILES)
    assert code == 0 and "[SPEC-VERSION-002]" in err and out.startswith("rendered ")
    code, out, _ = run(repo / FILES, "--json")
    assert (code, codes(out)) == (0, ["SPEC-VERSION-002"])
    assert envelope(out)["data"]["names_lock"] == "unchanged"


# --- exit codes 1 and 2: the tree as it was --------------------------------------------------


@pytest.mark.parametrize("rel", [f"{FILES}/spec.yaml", PROD], ids=["the-stage", "another-env"])
def test_an_error_in_the_project_writes_nothing(
    repo: Path, run: Run, modules: None, tmp_path: Path, rel: str
) -> None:
    if not (repo / rel).exists():
        net = (repo / "projects/shop/envs/dev/stages/net/spec.yaml").read_text(encoding="utf-8")
        prod = net.replace('environment: "dev"', 'environment: "prod"')
        put(repo, rel, prod.replace('region: "eu-west-1"', 'region: "eu-central-1"').encode())
    broken(repo, rel)
    before = tree(tmp_path)
    code, out, err = run(repo / FILES, "--json")
    document = envelope(out)
    assert (code, document["data"], err) == (1, None, "")
    assert document["findings"] and "RENDER-WRITE-001" not in codes(out)
    assert tree(tmp_path) == before and not (repo / GENERATED).exists()
    clean(tmp_path, out)


@pytest.mark.parametrize("earlier", [False, True], ids=["no-generated", "after-a-render"])
def test_a_module_without_an_entry_in_the_lock_writes_nothing(
    repo: Path, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, earlier: bool
) -> None:
    # D6, S8, Security 5: a release of infra without a package of the module.
    if earlier:
        with_test_modules(monkeypatch)
        assert run(repo / FILES)[0] == 0
    with_test_modules(monkeypatch, {})
    before = tree(tmp_path)
    code, out, err = run(repo / FILES, "--json")
    assert (code, envelope(out)["data"], err) == (2, None, "")
    assert set(codes(out)) == {"RENDER-SUPPORT-001"}
    assert tree(tmp_path) == before and (repo / GENERATED).exists() == earlier
    clean(tmp_path, out)


def test_the_command_takes_the_lock_shipped_with_infra(repo: Path, run: Run) -> None:
    # Security W10: no replaced lock. The first entry of the bucket changes the branch.
    shipped = Path(infra.__file__).with_name(modules_lock.LOCK_FILE).read_bytes()
    package = modules_lock.parse_modules_lock(shipped).get("aws/s3-bucket")
    code, out, _ = run(repo / FILES, "--json")
    if package is None:
        assert (code, set(codes(out))) == (2, {"RENDER-SUPPORT-001"})
        assert not (repo / GENERATED).exists()
    else:
        source = f"oci://{package.repository}//aws/s3-bucket?digest={package.digest}"
        assert code == 0
        assert (repo / GENERATED / "main.tf").read_text(encoding="utf-8").count(source) == 2


@pytest.mark.parametrize("earlier", [False, True], ids=["no-generated", "after-a-render"])
def test_a_broken_lock_of_modules_is_an_error_and_writes_nothing(
    repo: Path, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, earlier: bool
) -> None:
    # Security W10: a bug of infra, never an empty lock (exit code 1, not RENDER-SUPPORT-001).
    if earlier:
        with pytest.MonkeyPatch.context() as patch:
            with_test_modules(patch)
            assert run(repo / FILES)[0] == 0
    parse = modules_lock.parse_modules_lock
    monkeypatch.setattr(modules_lock, "parse_modules_lock", lambda _: parse(b"zz-planted: {}\n"))
    modules_lock.load_modules_lock.cache_clear()
    before = tree(tmp_path)
    code, out, err = run(repo / FILES, "--json")
    assert (code, codes(out), envelope(out)["data"]) == (1, ["CLI-INTERNAL-001"], None)
    assert tree(tmp_path) == before and (repo / GENERATED).exists() == earlier
    assert "zz-planted" not in out + err
    clean(tmp_path, out, err)


def test_a_catalogue_without_tags_is_blocked_at_the_cloud(
    repo: Path, run: Run, modules: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    catalogs = load_catalogs()
    untagged = {**catalogs, "aws": catalogs["aws"].model_copy(update={"tags": None})}
    monkeypatch.setattr(render_cli, "load_catalogs", lambda: untagged)
    before = tree(tmp_path)
    code, out, _ = run(repo / FILES, "--json")
    found = envelope(out)["findings"]
    assert (code, envelope(out)["data"]) == (2, None)
    assert {(f["code"], f["location"]["field"]) for f in found} == {
        ("RENDER-SUPPORT-001", "spec.cloud")
    }
    assert tree(tmp_path) == before


def test_a_stage_of_the_eu_provider_is_blocked(run: Run, modules: None, tmp_path: Path) -> None:
    # Invariant 6: before any write, as every platform without a render.
    root = tmp_path / "eu"
    shutil.copytree(VALID / "scaleway", root)
    text = stage_text(bucket("assets"), region="fr-par")
    text = text.replace('cloud: "aws"', 'cloud: "scaleway"').replace('"dev"', '"eu"')
    put(root, "projects/shop/envs/eu/stages/files/spec.yaml", text.encode())
    before = tree(tmp_path)
    code, out, _ = run(root / "projects/shop/envs/eu/stages/files", "--json")
    found = [(f["code"], f["location"]["field"]) for f in envelope(out)["findings"]]
    assert (code, found, envelope(out)["data"]) == (2, [("RENDER-SUPPORT-001", "spec.cloud")], None)
    assert tree(tmp_path) == before


@pytest.mark.parametrize("earlier", [False, True], ids=["no-generated", "after-a-render"])
def test_another_client_is_blocked(
    repo: Path, run: Run, modules: None, tmp_path: Path, earlier: bool
) -> None:
    # Security 7: one client per call.
    if earlier:
        assert run(repo / FILES)[0] == 0
    before = tree(tmp_path)
    code, out, _ = run(repo / FILES, "--client", "other", "--json")
    assert (code, codes(out), envelope(out)["data"]) == (2, ["CONTEXT-CLIENT-001"], None)
    assert tree(tmp_path) == before


def test_repo_b_from_a_stage_of_repo_a_writes_only_in_b(
    run: Run, modules: None, tmp_path: Path
) -> None:
    # Security 7: one repository per call.
    first, second = copied(tmp_path / "a"), copied(tmp_path / "b")
    before = tree(tmp_path)
    code, out, _ = run(
        first / FILES, "files", "--repo", str(second), "--project", "shop", "--env", "dev", "--json"
    )
    after = tree(tmp_path)
    assert code == 0, out
    assert {k.rsplit("/", 1)[0] for k in changed(before, after)} <= {
        f"b/repo/{FILES}",
        f"b/repo/{GENERATED}",
    }
    assert (second / NAMES).is_file() and not (first / GENERATED).exists()


# --- interrupted after the write started (E4, A4, A7; Security 1, 2, 9) ----------------------


def after_replacement(
    monkeypatch: pytest.MonkeyPatch, error: BaseException, number: int = 1
) -> None:
    """The ``os.replace`` number ``number`` replaces its file, then ``error`` comes."""
    original, done = os.replace, list[Any]()

    def replace(src: Any, dst: Any) -> None:
        original(src, dst)
        done.append(dst)
        if len(done) == number:
            monkeypatch.setattr(os, "replace", original)
            raise error

    monkeypatch.setattr(os, "replace", replace)


def files_of(repo: Path) -> dict[str, bytes]:
    return {name: (repo / GENERATED / name).read_bytes() for name in GENERATED_FILES}


@pytest.mark.parametrize("earlier", [False, True], ids=["made-now", "existing"])
def test_an_interruption_after_the_first_replacement_carries_render_write(
    repo: Path,
    run: Run,
    modules: None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    earlier: bool,
) -> None:
    if earlier:
        assert run(repo / FILES)[0] == 0
    expected = dict(rendered(repo).files)
    after_replacement(monkeypatch, KeyboardInterrupt())
    code, out, err = run(repo / FILES, "--json")
    assert (code, codes(out), envelope(out)["data"]) == (
        1,
        ["CLI-INTERRUPTED-001", "RENDER-WRITE-001"],
        None,
    )
    assert "Nothing was replaced." not in out  # also next to a generated/ made by this run
    clean(tmp_path, out, err)
    assert run(repo / FILES)[0] == 0 and files_of(repo) == expected


@pytest.mark.parametrize("earlier", [False, True], ids=["made-now", "existing"])
def test_an_interruption_before_the_first_replacement_changes_nothing(
    repo: Path,
    run: Run,
    modules: None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    earlier: bool,
) -> None:
    # Phase 3, not os.replace: the code means that the tree may have changed (Security R2-2).
    if earlier:
        assert run(repo / FILES)[0] == 0
    real, calls = os.fsync, []

    def fsync(fd: int) -> None:
        calls.append(fd)
        if len(calls) == 3:
            raise KeyboardInterrupt
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    before = tree(tmp_path)
    code, out, _ = run(repo / FILES, "--json")
    assert (code, codes(out)) == (1, ["CLI-INTERRUPTED-001"])
    assert tree(tmp_path) == before and (repo / GENERATED).exists() == earlier


def test_an_interruption_of_the_last_clean_up_carries_render_write(
    repo: Path, run: Run, modules: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A7, Security R2-3: the clean-up after the last replacement, not the one after an error.
    expected, real, seen = dict(rendered(repo).files), generated_files._Write.clean, []

    def interrupted(self: Any, made: Any) -> Any:
        seen.append((self.replaced, len(self.temps)))
        if len(seen) == 1:
            raise KeyboardInterrupt
        return real(self, made)

    monkeypatch.setattr(generated_files._Write, "clean", interrupted)
    code, out, err = run(repo / FILES, "--json")
    clean(tmp_path, out, err)
    found = envelope(out)["findings"]
    assert seen[0] == (len(GENERATED_FILES), 0) and files_of(repo) == expected
    assert (code, codes(out)) == (1, ["CLI-INTERRUPTED-001", "RENDER-WRITE-001"])
    assert found[1]["location"]["path"] == GENERATED
    assert "at this file" not in found[1]["message"] and "Nothing was replaced." not in out
    code, out, _ = run(repo / FILES, "--json")
    assert (code, envelope(out)["data"]["names_lock"]) == (0, "unchanged")


def test_an_unexpected_error_after_the_first_replacement_carries_render_write(
    repo: Path, run: Run, modules: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    after_replacement(monkeypatch, RuntimeError(f"{tmp_path} zz-secret"))
    code, out, err = run(repo / FILES, "--json")
    found = envelope(out)["findings"]
    assert (code, codes(out)) == (1, ["CLI-INTERNAL-001", "RENDER-WRITE-001"])
    assert found[0]["message"].startswith("Unexpected error: RuntimeError.")
    assert "zz-secret" not in out + err
    clean(tmp_path, out, err)


# --- the manifest of modules (plan Z1.5.1b, T5-T7) --------------------------------------------

BUCKET = "aws/s3-bucket"
OTHER = {
    BUCKET: ModulePackage(
        "ghcr.io/example/infra-modules", "sha256:" + "cd" * 32, f"{BUCKET}/v0.2.0", "2e" * 20
    )
}
CHANGED, NOT_OURS, MISSING = (f"RENDER-MODULES-00{n}" for n in (1, 2, 3))


def test_a_changed_module_is_reported_once(
    repo: Path, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with_test_modules(monkeypatch)
    code, out, _ = run(repo / FILES, "--json")
    assert (code, codes(out)) == (0, []) and (repo / MODULES).read_bytes() == MANIFEST
    with_test_modules(monkeypatch, OTHER)
    code, out, err = run(repo / FILES, "--json")
    (found,) = envelope(out)["findings"]
    assert (code, found["code"], found["severity"]) == (0, CHANGED, "warning")
    assert found["location"]["path"] == MODULES
    assert found["location"]["field"] == f"modules.{BUCKET}"
    assert all(v in found["message"] for v in (COMMIT, DIGEST, "v0.1.0", "2e" * 20, "v0.2.0"))
    assert (repo / MODULES).read_bytes() == stage_modules_bytes(stage_modules(OTHER))
    clean(tmp_path, out, err)
    code, out, err = run(repo / FILES)
    assert (code, err) == (0, "") and out.startswith("rendered ")


@pytest.mark.parametrize(
    ("field", "value"),
    [("tag", f"{BUCKET}/v0.2.0"), ("commit", "2e" * 20), ("digest", "sha256:" + "cd" * 32)],
)
def test_a_change_of_one_field_of_a_module_is_reported(
    repo: Path, run: Run, monkeypatch: pytest.MonkeyPatch, field: str, value: str
) -> None:
    with_test_modules(monkeypatch)
    assert run(repo / FILES)[0] == 0
    change: dict[str, Any] = {field: value}
    with_test_modules(monkeypatch, {BUCKET: dataclasses.replace(LOCK[BUCKET], **change)})
    code, out, _ = run(repo / FILES, "--json")
    assert (code, codes(out)) == (0, [CHANGED])
    assert value in envelope(out)["findings"][0]["message"]


def test_a_broken_manifest_blocks_and_a_removed_one_is_reported_once(
    repo: Path, run: Run, modules: None, tmp_path: Path
) -> None:
    # W3: the way out of the block that the message names, to its end.
    assert run(repo / FILES)[0] == 0
    put(repo, MODULES, MANIFEST.replace(b"/v0.1.0", b"/v0.1.0-zz-planted"))
    before = tree(tmp_path)
    for mode in ((), ("--json",)):
        code, out, err = run(repo / FILES, *mode)
        assert code == 2 and NOT_OURS in out + err and "zz-planted" not in out + err
        assert tree(tmp_path) == before
        clean(tmp_path, out, err)
    assert codes(out) == [NOT_OURS] and envelope(out)["data"] is None
    (repo / MODULES).unlink()
    expected: list[str]
    for expected in ([MISSING], []):
        code, out, _ = run(repo / FILES, "--json")
        assert (code, codes(out)) == (0, expected)
    assert (repo / MODULES).read_bytes() == MANIFEST


def test_an_empty_manifest_is_not_a_missing_one(repo: Path, run: Run, modules: None) -> None:
    # Security W5: also without a lock of names, where a missing manifest is a first render.
    put(repo, MODULES, b"")
    code, out, _ = run(repo / FILES, "--json")
    assert (code, codes(out)) == (2, [NOT_OURS])


@pytest.mark.parametrize(
    ("how", "expected"),
    [
        ("link", "INPUT-PATH-001"),
        ("hard-link", "INPUT-PATH-001"),
        ("size", "INPUT-READ-001"),
        ("case", "CONTEXT-PATH-001"),
    ],
)
def test_a_manifest_the_adapter_refuses_is_an_error(
    repo: Path, run: Run, modules: None, tmp_path: Path, how: str, expected: str
) -> None:
    # Architect W2, Security W7: exit code 1, before any write, nothing of the content.
    assert run(repo / FILES)[0] == 0
    (repo / MODULES).unlink()
    planted = MANIFEST.replace(b"/v0.1.0", b"/v0.1.77")
    if how in ("link", "hard-link"):
        put(tmp_path, "outside.yaml", planted)
        link = symlink if how == "link" else hardlink
        link(repo / MODULES, tmp_path / "outside.yaml")
    elif how == "size":
        put(repo, MODULES, planted + b"#" * (1 << 20))
    else:
        put(repo, f"{GENERATED}/Modules.yaml", planted)
    before = tree(tmp_path)
    code, out, err = run(repo / FILES, "--json")
    assert (code, codes(out)) == (1, [expected])
    assert "v0.1.77" not in out + err and tree(tmp_path) == before
    clean(tmp_path, out, err)


def test_no_file_depends_on_the_manifest_of_the_client(repo: Path, run: Run, modules: None) -> None:
    # Security W2: a well-formed manifest with other packages changes the warning alone.
    assert run(repo / FILES)[0] == 0
    expected = files_of(repo)
    unused = ModulePackage("ghcr.io/x/y", DIGEST, "scaleway/bucket/v9.9.9", COMMIT)
    put(repo, MODULES, stage_modules_bytes(stage_modules(OTHER | {"scaleway/bucket": unused})))
    code, out, _ = run(repo / FILES, "--json")
    assert (code, codes(out)) == (0, [CHANGED])
    assert files_of(repo) == expected and expected["modules.yaml"] == MANIFEST


def test_an_interrupted_write_leaves_the_warning_for_the_next_render(
    repo: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    # D4: after any replacement but the last one the old manifest is still there.
    with_test_modules(monkeypatch)
    assert run(repo / FILES)[0] == 0
    with_test_modules(monkeypatch, OTHER)
    for number in range(1, len(GENERATED_FILES)):
        after_replacement(monkeypatch, KeyboardInterrupt(), number)
        assert run(repo / FILES)[0] == 1
        assert (repo / MODULES).read_bytes() == MANIFEST, number
    code, out, _ = run(repo / FILES, "--json")
    assert (code, codes(out)) == (0, [CHANGED])


@pytest.mark.parametrize("how", ["interrupted", "failed"])
@pytest.mark.parametrize("warning", [CHANGED, MISSING])
def test_a_failure_after_the_last_replacement_keeps_the_warning(
    repo: Path, run: Run, monkeypatch: pytest.MonkeyPatch, how: str, warning: str
) -> None:
    # W1: the new manifest is on disk, so this output is the last one with the warning.
    after = stage_modules_bytes(stage_modules(OTHER))
    real = repo_files.identity

    def identity(info: Any) -> Any:  # another file at the manifest right after its replacement
        written = (repo / MODULES).exists() and (repo / MODULES).read_bytes() == after
        return (0, 0) if written else real(info)

    for mode in ((), ("--json",)):
        with_test_modules(monkeypatch)
        assert run(repo / FILES)[0] == 0
        with_test_modules(monkeypatch, OTHER)
        if warning == MISSING:
            (repo / MODULES).unlink()
        with pytest.MonkeyPatch.context() as patch:
            if how == "interrupted":
                after_replacement(patch, KeyboardInterrupt(), len(GENERATED_FILES))
            else:
                patch.setattr(generated_files, "identity", identity)
            code, out, err = run(repo / FILES, *mode)
        assert code == 1 and (repo / MODULES).read_bytes() == after
        for expected in ("RENDER-WRITE-001", warning):
            assert (expected in codes(out)) if mode else (f"[{expected}]" in err)


def test_a_first_render_that_stopped_after_the_lock_of_names(
    repo: Path, run: Run, modules: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # W4: the next render cannot know that it is the first complete one.
    after_replacement(monkeypatch, KeyboardInterrupt())
    assert run(repo / FILES)[0] == 1
    assert (repo / NAMES).exists() and not (repo / MODULES).exists()
    expected: list[str]
    for expected in ([MISSING], []):
        code, out, _ = run(repo / FILES, "--json")
        assert (code, codes(out)) == (0, expected)


PLANTED = {
    "root": "modules.lock.yaml",
    "stage": f"{FILES}/modules.lock.yaml",
    "generated": f"{GENERATED}/modules.lock.yaml",
    "another-stage": "projects/shop/envs/dev/stages/net/generated/modules.lock.yaml",
}


@pytest.mark.parametrize("rel", PLANTED.values(), ids=PLANTED.keys())
def test_a_lock_of_modules_in_the_client_repository_changes_nothing(
    repo: Path, run: Run, monkeypatch: pytest.MonkeyPatch, rel: str
) -> None:
    # K2: a well-formed lock with another digest, without and with an entry of infra.
    package = OTHER[BUCKET]
    planted = (
        f'apiVersion: "infra/v0"\nkind: "ModulesLock"\nrepository: "{modules_lock.REPOSITORY}"\n'
        f'modules:\n  "{BUCKET}":\n    tag: "{package.tag}"\n    commit: "{package.commit}"\n'
        f'    digest: "{package.digest}"\n'
    ).encode()
    assert modules_lock.parse_modules_lock(planted)[BUCKET].digest == package.digest
    with_test_modules(monkeypatch)
    expected = rendered(repo).files
    put(repo, rel, planted)
    with_test_modules(monkeypatch, {})
    code, out, _ = run(repo / FILES, "--json")
    assert (code, set(codes(out))) == (2, {"RENDER-SUPPORT-001"})
    assert not (repo / GENERATED / "main.tf").exists()
    with_test_modules(monkeypatch)
    code, out, _ = run(repo / FILES, "--json")
    assert (code, codes(out), files_of(repo)) == (0, [], expected)
    assert (repo / rel).read_bytes() == planted


# --- STAGE is data (S10, Security 6) --------------------------------------------------------

STAGES = [
    "../x",
    "files/../files",
    "Files",
    "..\\files",
    "bootstrap",
    "",
    "files\x1b[31m",
    "files/",
    "files.",
    "files ",
    ".",
    "net",
    CANARY,
]


# "net" from the root is a stage of the environment, so only from the directory of "files".
CASES = [(s, w) for s in STAGES for w in ("stage", "root") if (s, w) != ("net", "root")]


@pytest.mark.parametrize(("stage", "where"), CASES, ids=[f"{s!r}-{w}" for s, w in CASES])
def test_a_stage_that_is_not_the_one_of_the_directory_writes_nothing(
    repo: Path, run: Run, modules: None, tmp_path: Path, stage: str, where: str
) -> None:
    start, more = (
        (repo / FILES, ()) if where == "stage" else (repo, ("--project", "shop", "--env", "dev"))
    )
    before = tree(tmp_path)
    expected = "CONTEXT-MISMATCH-001" if where == "stage" else "CONTEXT-STAGE-001"
    for mode in ((), ("--json",)):
        code, out, err = run(start, stage, *more, *mode)
        assert code == 1
        if mode:
            assert (codes(out), envelope(out)["data"]) == ([expected], None)
        else:
            assert out == "" and f"[{expected}]" in err
        assert tree(tmp_path) == before
        assert CANARY not in out + err and "zz-canary" not in out + err
        clean(tmp_path, out, err)


# --- the contract of the command ------------------------------------------------------------


def test_render_and_validate_start_from_the_same_directory(
    repo: Path, run: Run, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A1: the directory the user reached, also through a link (POSIX), not Path.cwd().
    start = repo / FILES
    if not WINDOWS:
        symlink(tmp_path / "alias", repo, directory=True)
        start = tmp_path / "alias" / FILES
    starts: list[tuple[Path, Path | None]] = []

    def spied(real: Any) -> Any:
        def call(begin: Path, explicit: Path | None) -> Any:
            starts.append((begin, explicit))
            return real(begin, explicit)

        return call

    monkeypatch.setattr(cli_main, "discover", spied(discover))
    monkeypatch.setattr(render_cli, "discover", spied(discover))
    with_test_modules(monkeypatch, {})
    assert run(start, command="validate")[0] == 0
    assert run(start)[0] == 2
    assert starts == [(start, None), (start, None)]
    assert logical_cwd(os.environ) == start


def test_the_parameters_are_those_of_the_contract() -> None:
    # D1, D6, S8, Security 5: no hidden way to a lock of modules.
    command = typer.main.get_command(build_app()).commands["render"]  # type: ignore[attr-defined]
    params = [(p.name, p.opts) for p in command.params]
    assert params == [
        ("stage", ["stage"]),
        ("repo", ["--repo"]),
        ("client", ["--client"]),
        ("project", ["--project"]),
        ("env", ["--env"]),
        ("aws_profile", ["--aws-profile"]),
        ("scw_profile", ["--scw-profile"]),
    ]
    assert not any(
        getattr(p, "hidden", False) or getattr(p, "envvar", None) for p in command.params
    )
    assert list(inspect.signature(render_cli.register_render).parameters) == ["app"]
    assert vars(render_cli)["load_modules_lock"] is modules_lock.load_modules_lock
    source = Path(inspect.getfile(render_cli)).read_text(encoding="utf-8")
    assert "os.environ" not in source and "getenv" not in source and "import os" not in source
    assert "NO_MODULES" not in source
    assert ("render",) in CONTEXT_COMMANDS
