"""``LocalEnvironmentFiles``: the listing of ``stages/`` and the write all or nothing (plan
Z1.3.10c, D2, D7, D8; conditions 3-5, R1-R4, R9).

Each failing write compares the tree before and after: the paths, the kinds and the bytes.
Errors are injected with ``monkeypatch``, so the tests do not depend on the system; the one
real ``mkdir`` of ``data`` beside ``Data`` runs only where the file system ignores letter case.
"""

import errno
import os
import shutil
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from fs_links import symlink, tree
from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.stages import LocalEnvironmentFiles
from infra.domain.results import Failed, Finding

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid" / "s3"
ENV = "projects/shop/envs/dev"
STAGES = f"{ENV}/stages"
FILES = [("one", b"first\n"), ("two", b"second\n")]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    shutil.copytree(FIXTURE, root)
    return root


def _files(repo: Path, environment: str = "dev") -> LocalEnvironmentFiles:
    return LocalEnvironmentFiles(RepoRoot.resolve(repo), "shop", environment)


def _fails(call: Callable[[], object]) -> list[Finding]:
    with pytest.raises(Failed) as caught:
        call()
    found = list(caught.value.findings)
    # R4: nothing of infra init in the findings of the expansion.
    assert not any(f.source == "init" or f.code.startswith("INIT-") for f in found)
    assert not any("infra init" in f.message for f in found)
    return found


def _codes(found: list[Finding]) -> list[tuple[str, str | None]]:
    return [(f.code, f.location.path if f.location else None) for f in found]


# --- the listing ---------------------------------------------------------------------------


def test_the_listing_keeps_the_spelling_and_the_kind(repo: Path) -> None:
    stages = repo / STAGES
    (stages / "notes").write_bytes(b"x\n")
    (stages / "Empty").mkdir()
    listing = _files(repo).entries()
    assert [(e.name, e.directory, e.has_spec) for e in listing.entries] == [
        ("Empty", True, False),
        ("data", True, True),
        ("net", True, True),
        ("notes", False, False),
    ]
    assert listing.findings == ()
    assert listing.stages() == ("data", "net")
    assert _files(repo).read("net").startswith("# The network stage")


def test_no_stages_or_no_environment_is_an_empty_listing(repo: Path) -> None:
    shutil.rmtree(repo / STAGES)
    assert _files(repo).entries().entries == ()
    assert _files(repo, "prod").entries().entries == ()


def test_a_link_in_stages_is_reported(repo: Path, tmp_path: Path) -> None:
    (tmp_path / "outside").mkdir()
    symlink(repo / STAGES / "linked", tmp_path / "outside", directory=True)
    listing = _files(repo).entries()
    assert _codes(list(listing.findings)) == [("INPUT-PATH-001", f"{STAGES}/linked")]
    assert ("linked", False, False) in [(e.name, e.directory, e.has_spec) for e in listing.entries]


LEVELS = {"projects": "projects", "shop": "projects/shop", "envs": "projects/shop/envs"}


@pytest.mark.parametrize("level", [*LEVELS, "dev", "stages"])
def test_a_level_spelled_otherwise_is_context_path(repo: Path, level: str) -> None:
    """D8, R9 and deviation 3: from the listing, so the same on every system; nothing is
    created."""
    path = {**LEVELS, "dev": ENV, "stages": STAGES}[level]
    (repo / path).rename(repo / f"{path.rpartition('/')[0]}/{level.upper()}".lstrip("/"))
    before = tree(repo)
    files = _files(repo)
    (found,) = files.entries().findings
    # The expected directory, from identifiers (plan Z1.3.9, condition 4).
    assert _codes([found]) == [("CONTEXT-PATH-001", path)]
    assert "--project and --env" in found.message
    assert _codes(_fails(lambda: files.create(FILES))) == [("CONTEXT-PATH-001", path)]
    assert tree(repo) == before


def test_an_unreadable_level_is_a_read_error_not_a_missing_one(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.scandir
    envs = repo / "projects" / "shop" / "envs"

    def scandir(path: Any) -> Any:
        if Path(path) == envs:
            raise PermissionError(errno.EACCES, "denied")
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    before = tree(repo)
    files = _files(repo)
    assert _codes(list(files.entries().findings)) == [("INPUT-READ-001", "projects/shop/envs")]
    assert _codes(_fails(lambda: files.create(FILES))) == [("INPUT-READ-001", "projects/shop/envs")]
    assert tree(repo) == before


# --- spec.yaml decided by the listing of the stage (plan Z1.3.9, conditions 6, 14, 15) -----


def test_spec_yaml_in_other_letter_case_is_a_finding_on_every_system(repo: Path) -> None:
    net = repo / STAGES / "net"
    (net / "spec.yaml").rename(net / "Spec.yaml")
    listing = _files(repo).entries()
    (found,) = listing.findings
    assert _codes([found]) == [("CONTEXT-PATH-001", f"{STAGES}/net/Spec.yaml")]
    assert "Rename the file to spec.yaml" in found.message
    assert "--env" not in found.message
    assert "--project" not in found.message
    assert listing.stages() == ("data",)


@pytest.mark.parametrize("kind", ["directory", "link"])
def test_spec_yaml_that_is_no_file_is_a_finding_not_a_gap(
    repo: Path, tmp_path: Path, kind: str
) -> None:
    spec = repo / STAGES / "net" / "spec.yaml"
    spec.unlink()
    if kind == "directory":
        spec.mkdir()
    else:
        (tmp_path / "elsewhere.yaml").write_bytes(b"x\n")
        symlink(spec, tmp_path / "elsewhere.yaml")
    files = _files(repo)
    assert files.entries().stages() == ("data", "net")
    expected = "INPUT-READ-001" if kind == "directory" else "INPUT-PATH-001"
    assert [f.code for f in _fails(lambda: files.read("net"))] == [expected]


def test_an_unreadable_stage_is_a_read_error_at_the_stage(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.scandir
    net = repo / STAGES / "net"

    def scandir(path: Any) -> Any:
        if Path(path) == net:
            raise PermissionError(errno.EACCES, "denied")
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    listing = _files(repo).entries()
    assert _codes(list(listing.findings)) == [("INPUT-READ-001", f"{STAGES}/net")]
    assert listing.stages() == ("data",)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_a_stage_without_read_permission_is_a_read_error(repo: Path) -> None:
    if sys.platform != "win32" and os.geteuid() == 0:
        pytest.skip("root reads every directory")
    net = repo / STAGES / "net"
    net.chmod(0o300)
    try:
        assert _codes(list(_files(repo).entries().findings)) == [
            ("INPUT-READ-001", f"{STAGES}/net")
        ]
    finally:
        net.chmod(0o700)


@pytest.mark.skipif(sys.platform == "win32", reason="a backslash separates paths on Windows")
def test_a_stage_name_outside_the_rules_is_reported_at_stages(repo: Path) -> None:
    (repo / STAGES / "a\\b").mkdir()
    assert _codes(list(_files(repo).entries().findings)) == [("INPUT-PATH-001", STAGES)]


# --- the write -----------------------------------------------------------------------------


def test_the_first_expansion_creates_every_level(repo: Path) -> None:
    shutil.rmtree(repo / "projects" / "shop" / "envs")
    created = _files(repo).create(FILES)
    assert [rel.as_posix() for rel in created] == [
        "projects/shop/envs",
        ENV,
        STAGES,
        f"{STAGES}/one",
        f"{STAGES}/two",
        f"{STAGES}/one/spec.yaml",
        f"{STAGES}/two/spec.yaml",
    ]
    assert (repo / STAGES / "two" / "spec.yaml").read_bytes() == b"second\n"
    assert [p.name for p in (repo / STAGES / "one").iterdir()] == ["spec.yaml"]


@pytest.fixture
def fresh(repo: Path) -> Iterator[Path]:
    """No envs/ yet: every failure must remove the levels it created as well."""
    shutil.rmtree(repo / "projects" / "shop" / "envs")
    yield repo


def _patch(
    monkeypatch: pytest.MonkeyPatch, name: str, fail: Callable[[Path], bool], exc: BaseException
) -> None:
    real = getattr(Path, name)

    def patched(self: Path, *args: Any, **kwargs: Any) -> Any:
        if fail(self):
            raise exc
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, name, patched)


def _fsync(monkeypatch: pytest.MonkeyPatch, on_call: int, exc: BaseException) -> None:
    calls = iter(range(1, 100))
    real = os.fsync

    def fsync(fd: int) -> None:
        if next(calls) == on_call:
            raise exc
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)


def test_an_error_at_the_file_of_the_second_stage_leaves_the_tree(
    fresh: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = tree(fresh)
    _fsync(monkeypatch, 2, OSError(errno.EIO, "I/O error"))
    found = _fails(lambda: _files(fresh).create(FILES))
    assert _codes(found) == [("BLUEPRINT-WRITE-001", f"{STAGES}/two/spec.yaml")]
    assert "(OSError)" in found[0].message
    assert tree(fresh) == before


def test_an_error_at_the_directory_of_the_second_stage_leaves_the_tree(
    fresh: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = tree(fresh)
    _patch(monkeypatch, "mkdir", lambda p: p.name == "two", PermissionError(errno.EACCES, "x"))
    found = _fails(lambda: _files(fresh).create(FILES))
    assert _codes(found) == [("BLUEPRINT-WRITE-001", f"{STAGES}/two")]
    assert tree(fresh) == before


def test_an_interruption_is_a_write_error_with_its_own_message(
    fresh: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = tree(fresh)
    _fsync(monkeypatch, 2, KeyboardInterrupt())
    found = _fails(lambda: _files(fresh).create(FILES))
    assert _codes(found) == [("BLUEPRINT-WRITE-001", f"{STAGES}/two/spec.yaml")]
    assert "interrupted" in found[0].message
    assert "free space" not in found[0].message  # R8
    assert tree(fresh) == before


def test_a_stage_directory_that_appears_meanwhile_is_a_collision(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R1: FileExistsError of a stage's mkdir after the listing; the field comes from app/."""
    before = tree(repo)
    _patch(monkeypatch, "mkdir", lambda p: p.name == "two", FileExistsError(errno.EEXIST, "x"))
    found = _fails(lambda: _files(repo).create(FILES))
    assert _codes(found) == [("BLUEPRINT-STAGE-002", f"{STAGES}/two")]
    assert found[0].location is not None and found[0].location.field is None
    assert tree(repo) == before


def test_a_level_that_appears_meanwhile_is_a_write_error(
    fresh: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R1: never BLUEPRINT-STAGE-002 for envs, the environment or stages."""
    before = tree(fresh)
    _patch(monkeypatch, "mkdir", lambda p: p.name == "stages", FileExistsError(errno.EEXIST, "x"))
    found = _fails(lambda: _files(fresh).create(FILES))
    assert _codes(found) == [("BLUEPRINT-WRITE-001", STAGES)]
    assert tree(fresh) == before


def test_a_file_that_appears_meanwhile_is_kept_and_nothing_else_is(
    fresh: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.link

    def racing(src: Any, dst: Any, **kwargs: Any) -> None:
        if Path(dst).parent.name == "two":
            Path(dst).write_bytes(b"theirs\n")
        real(src, dst, **kwargs)

    monkeypatch.setattr(os, "link", racing)
    found = _fails(lambda: _files(fresh).create(FILES))
    assert _codes(found) == [
        ("BLUEPRINT-WRITE-001", f"{STAGES}/two/spec.yaml"),
        *[
            ("BLUEPRINT-CLEANUP-001", path)
            for path in (f"{STAGES}/two", STAGES, ENV, "projects/shop/envs")
        ],
    ]
    assert {k: v for k, v in tree(fresh).items() if k.startswith("projects/shop/envs")} == {
        "projects/shop/envs": "dir",
        ENV: "dir",
        STAGES: "dir",
        f"{STAGES}/two": "dir",
        f"{STAGES}/two/spec.yaml": b"theirs\n",
    }


def _diff(before: dict[str, bytes | str], after: dict[str, bytes | str]) -> set[str]:
    return {path for path in after if before.get(path) != after[path]}


def test_a_failed_cleanup_lists_every_entry_left(
    fresh: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = tree(fresh)
    _fsync(monkeypatch, 2, OSError(errno.EIO, "x"))
    _patch(monkeypatch, "rmdir", lambda p: p.name == "one", OSError(errno.EBUSY, "x"))
    found = _fails(lambda: _files(fresh).create(FILES))
    assert found[0].code == "BLUEPRINT-WRITE-001"
    left = {f.location.path for f in found[1:] if f.location and f.location.path}
    assert [f.code for f in found[1:]] == ["BLUEPRINT-CLEANUP-001"] * len(left)
    assert (
        left == _diff(before, tree(fresh)) == {"projects/shop/envs", ENV, STAGES, f"{STAGES}/one"}
    )


def test_a_temporary_file_that_cannot_be_removed_is_never_a_success(
    fresh: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R3: a spec.yaml with two links is not reported as written; the temporary file and
    the directories that hold it are listed."""
    before = tree(fresh)
    _patch(
        monkeypatch, "unlink", lambda p: ".infra-tmp-" in p.name, PermissionError(errno.EACCES, "x")
    )
    found = _fails(lambda: _files(fresh).create(FILES))
    assert _codes(found)[0] == ("BLUEPRINT-WRITE-001", f"{STAGES}/one/spec.yaml")
    assert "temporary file" in found[0].message
    left = {f.location.path for f in found[1:] if f.location and f.location.path}
    assert left == _diff(before, tree(fresh))
    assert any(".infra-tmp-" in path for path in left)
    assert not (fresh / STAGES / "one" / "spec.yaml").exists()


@pytest.mark.parametrize("swap", ["replaced", "rewritten"])
def test_an_entry_swapped_after_its_creation_is_not_removed(
    fresh: Path, monkeypatch: pytest.MonkeyPatch, swap: str
) -> None:
    """Condition 3 (impl-rv r1, 1): ext4 gives the replacing file the freed inode number,
    and a file rewritten in place keeps it on every system; the bytes tell them apart."""
    calls = iter(range(1, 100))
    real = os.fsync

    def fsync(fd: int) -> None:
        if next(calls) == 2:
            mine = fresh / STAGES / "one" / "spec.yaml"
            if swap == "replaced":
                mine.unlink()
            mine.write_bytes(b"theirs\n")
            raise OSError(errno.EIO, "x")
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    found = _fails(lambda: _files(fresh).create(FILES))
    (swapped,) = [f for f in found if f.location and f.location.path == f"{STAGES}/one/spec.yaml"]
    assert swapped.code == "BLUEPRINT-CLEANUP-001"
    assert "inspect it" in swapped.message  # minor 1: not "created by the command: remove it"
    assert (fresh / STAGES / "one" / "spec.yaml").read_bytes() == b"theirs\n"


def test_an_interruption_right_after_mkdir_lists_the_directory(
    fresh: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """impl-rv r1, 2: the directory is on the list before mkdir, so the entries left are the
    difference of the trees; without its identity it is kept, never removed."""
    before = tree(fresh)
    hits = iter(range(1, 100))
    _patch(
        monkeypatch,
        "lstat",
        lambda p: p.name == "two" and os.path.lexists(p) and next(hits) == 1,
        KeyboardInterrupt(),
    )
    found = _fails(lambda: _files(fresh).create(FILES))
    assert _codes(found)[0] == ("BLUEPRINT-WRITE-001", f"{STAGES}/two")
    assert "interrupted" in found[0].message
    left = {f.location.path for f in found[1:] if f.location and f.location.path}
    assert (
        left == _diff(before, tree(fresh)) == {"projects/shop/envs", ENV, STAGES, f"{STAGES}/two"}
    )


def test_an_interruption_right_after_the_link_removes_the_file(
    fresh: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """impl-rv r1, 2: the target is on the list before link, so its file is removed too."""
    before = tree(fresh)
    real = os.link

    def interrupted(src: Any, dst: Any, **kwargs: Any) -> None:
        real(src, dst, **kwargs)
        if Path(dst).parent.name == "two":
            raise KeyboardInterrupt

    monkeypatch.setattr(os, "link", interrupted)
    found = _fails(lambda: _files(fresh).create(FILES))
    assert _codes(found) == [("BLUEPRINT-WRITE-001", f"{STAGES}/two/spec.yaml")]
    assert tree(fresh) == before


def test_a_directory_swapped_for_a_link_gets_no_file(
    repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R2: lstat after each mkdir; the link is listed and kept, never removed or followed."""
    outside = tmp_path / "outside"
    outside.mkdir()
    real = Path.mkdir

    def swapping(self: Path, *args: Any, **kwargs: Any) -> None:
        real(self, *args, **kwargs)
        if self.name == "one":
            self.rmdir()
            symlink(self, outside, directory=True)

    monkeypatch.setattr(Path, "mkdir", swapping)
    found = _fails(lambda: _files(repo).create(FILES))
    assert _codes(found) == [
        ("INPUT-PATH-001", f"{STAGES}/one"),
        ("BLUEPRINT-CLEANUP-001", f"{STAGES}/one"),
    ]
    assert list(outside.iterdir()) == []
    assert not (repo / STAGES / "two").exists()


def _ignores_case(directory: Path) -> bool:
    (directory / "probe").mkdir()
    try:
        return (directory / "PROBE").exists()
    finally:
        (directory / "probe").rmdir()


def test_a_real_mkdir_beside_other_letter_case_is_a_collision(repo: Path) -> None:
    """Condition 5: the second line of the check, where the system ignores letter case
    (Windows, macOS); the listing is the first line on every system (domain tests)."""
    if not _ignores_case(repo / STAGES):
        pytest.skip("the file system tells letter case apart (the listing covers it)")
    (repo / STAGES / "ONE").mkdir()
    before = tree(repo)
    found = _fails(lambda: _files(repo).create(FILES))
    assert _codes(found) == [("BLUEPRINT-STAGE-002", f"{STAGES}/one")]
    assert tree(repo) == before
