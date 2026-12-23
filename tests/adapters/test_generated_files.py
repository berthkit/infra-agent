"""The write of ``generated/`` of a stage, phase by phase (plan Z1.5.9c, D2, T13; conditions
Security 1, 2, 4-7, W3, W4, W9; plan Z1.5.9e, E4-E6, Security 3d, 4, 10). Every failure without
``RENDER-WRITE-001`` leaves the tree from the directory above the repository as it was."""

import errno
import os
import re
import stat
import sys
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path, PurePosixPath
from typing import Any

import pytest

from fs_links import junction, symlink, tree
from infra.adapters.fs import generated_files, repo_files
from infra.adapters.fs.discovery import LocalRepoContext
from infra.adapters.fs.paths import RepoRoot, inside, path_failure
from infra.domain.render import GENERATED_FILES
from infra.domain.results import Failed, LeftBehind

STAGE = "projects/shop/envs/dev/stages/files"
DIRECTORY = PurePosixPath(STAGE, "generated")
LOCK, MODULES = "names.lock.yaml", "modules.yaml"
FILES = {name: f"# Written by infra.\n{name}\n".encode() for name in sorted(GENERATED_FILES)}
OLD = {name: b"old\n" for name in FILES}
WRITE, PATH = "RENDER-WRITE-001", "INPUT-PATH-001"
FIXED = "0123456789abcdef"
TEMP = r"\.infra-tmp-[0-9a-f]{16}"
WINDOWS = sys.platform == "win32"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "repo" / STAGE).mkdir(parents=True)
    (tmp_path / "victim").mkdir()
    return tmp_path / "repo"


def generated(repo: Path) -> Path:
    return repo / STAGE / "generated"


def write(repo: Path, files: Mapping[str, bytes] = FILES, before: bytes | None = None) -> None:
    LocalRepoContext(RepoRoot.resolve(repo), ()).replace_generated(DIRECTORY, files, before)


def failure(repo: Path, *args: Any) -> list[str]:
    """The codes of the failure; a message never has a temporary name or an absolute path."""
    with pytest.raises(Failed) as caught:
        write(repo, *args)
    for found in caught.value.findings:
        assert not re.search(TEMP, found.message) and str(repo.parent) not in found.message
        shown = "" if found.location is None else found.location.render()
        assert not re.search(TEMP, shown) and not shown.startswith(str(repo))
    return [found.code for found in caught.value.findings]


def unchanged(repo: Path, *args: Any) -> list[str]:
    """``failure`` that must not carry RENDER-WRITE-001, so the tree stays as it was."""
    before = tree(repo.parent)
    codes = failure(repo, *args)
    assert WRITE not in codes and tree(repo.parent) == before
    return codes


def old(repo: Path) -> None:
    generated(repo).mkdir()
    for name, data in OLD.items():
        (generated(repo) / name).write_bytes(data)


def temps(repo: Path) -> list[str]:
    return sorted(p.name for p in generated(repo).iterdir() if ".infra-tmp-" in p.name)


def fixed_temps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(generated_files, "temp_name", lambda name: f".{name}.infra-tmp-{FIXED}")


def refuse(*args: Any) -> None:
    raise OSError(errno.EACCES, "refused")


def link(kind: str, at: Path, to: Path) -> None:
    if kind == "symlink":
        symlink(at, to, directory=True)
    else:
        junction(at, to)


def spy(
    monkeypatch: pytest.MonkeyPatch, swap: Callable[[], None] = lambda: None, at: int = 0
) -> list[str]:
    """The targets of ``os.replace`` in order; ``swap`` runs before the call number ``at``."""
    real, done = os.replace, list[str]()

    def replace(src: Any, dst: Any) -> None:
        if len(done) == at:
            swap()
        done.append(Path(dst).name)
        real(src, dst)

    monkeypatch.setattr(os, "replace", replace)
    return done


def test_a_first_write_makes_generated_with_the_exact_bytes(repo: Path) -> None:
    before = tree(repo.parent)
    write(repo)
    after = tree(repo.parent)
    prefix = f"repo/{STAGE}/generated"
    assert {k: v for k, v in after.items() if not k.startswith(prefix)} == before
    assert {k: v for k, v in after.items() if k.startswith(prefix + "/")} == {
        f"{prefix}/{name}": data for name, data in FILES.items()
    }


def test_a_write_replaces_the_lock_first_the_manifest_last_and_keeps_other_entries(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old(repo)
    others = ("override.tf", "x.auto.tfvars.json", f".main.tf.infra-tmp-{FIXED}")
    for name in others:
        (generated(repo) / name).write_bytes(b"not infra's\n")
    done = spy(monkeypatch)
    write(repo, FILES, OLD[LOCK])
    # W3; a write that stops before the manifest of modules leaves the old one.
    assert done == [LOCK, *sorted(set(FILES) - {LOCK, MODULES}), MODULES]
    assert {name: (generated(repo) / name).read_bytes() for name in FILES} == FILES
    assert all((generated(repo) / name).read_bytes() == b"not infra's\n" for name in others)


class Twice(Mapping[str, bytes]):
    """A mapping that gives one name twice."""

    def __getitem__(self, key: str) -> bytes:
        return FILES[key]

    def __iter__(self) -> Iterator[str]:
        return iter([*FILES, LOCK])

    def __len__(self) -> int:
        return len(FILES) + 1


@pytest.mark.parametrize(
    "files",
    [
        FILES | {"x.tf": b""},
        FILES | {"generated/main.tf": b""},
        FILES | {"main.tf\\x": b""},
        FILES | {"..": b""},
        FILES | {"Main.tf": b""},
        {k: v for k, v in FILES.items() if k != LOCK},
        {k: v for k, v in FILES.items() if k != MODULES},
        FILES | {"main.tf": "text"},
        Twice(),
    ],
    ids=[
        "other",
        "slash",
        "backslash",
        "dots",
        "case",
        "no-lock",
        "no-manifest",
        "not-bytes",
        "twice",
    ],
)
def test_a_name_outside_the_files_of_infra_writes_nothing(
    repo: Path, files: Mapping[str, bytes]
) -> None:
    assert unchanged(repo, files) == [PATH]


@pytest.mark.parametrize(
    "directory",
    [
        "projects/shop/bootstrap/generated",
        f"{STAGE}/generated/x",
        f"P{STAGE[1:]}/generated",
        f"{STAGE}/../files/generated",
        f"{STAGE}/out",
    ],
)
def test_a_directory_of_another_shape_writes_nothing(repo: Path, directory: str) -> None:
    context = LocalRepoContext(RepoRoot.resolve(repo), ())
    with pytest.raises(Failed) as caught:
        context.replace_generated(PurePosixPath(directory), FILES, None)
    assert [f.code for f in caught.value.findings] == [PATH]
    assert not generated(repo).exists()


@pytest.mark.parametrize(("name", "code"), [("Files", "CONTEXT-PATH-001"), ("other", PATH)])
def test_a_level_spelled_otherwise_or_missing_writes_nothing(
    repo: Path, name: str, code: str
) -> None:
    (repo / STAGE).rename(repo / STAGE[:-5] / name)  # the same finding on every system
    assert unchanged(repo) == [code]


@pytest.mark.parametrize("where", [f"{STAGE}/generated", STAGE])
@pytest.mark.parametrize("kind", ["symlink", "junction"])
def test_a_link_on_the_way_writes_nothing_outside(repo: Path, where: str, kind: str) -> None:
    victim = repo.parent / "victim"
    if where == STAGE:
        (repo / STAGE).rename(victim / "files")
        victim = victim / "files"
    link(kind, repo / where, victim)
    assert unchanged(repo) == [PATH]


@pytest.mark.parametrize(("call", "left"), [("fsync", 0), ("fstat", 1)])
def test_a_failed_temporary_file_changes_no_target(
    repo: Path, monkeypatch: pytest.MonkeyPatch, call: str, left: int
) -> None:
    old(repo)
    real, calls = getattr(os, call), []

    def failing(fd: int) -> Any:
        calls.append(fd)
        if len(calls) == 3:
            raise OSError(errno.ENOSPC, "no space")
        return real(fd)

    monkeypatch.setattr(os, call, failing)
    before = tree(repo.parent)
    assert failure(repo, FILES, OLD[LOCK]) == [WRITE] * (1 + left)
    assert len(temps(repo)) == left  # of unknown identity: reported, never removed
    assert {k: v for k, v in tree(repo.parent).items() if "infra-tmp" not in k} == before


def test_a_failure_of_a_first_write_removes_its_generated(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fsync(fd: int) -> None:
        raise OSError(errno.EIO, "broken")

    monkeypatch.setattr(os, "fsync", fsync)
    before = tree(repo.parent)
    assert failure(repo) == [WRITE]
    assert tree(repo.parent) == before  # W4: no generated/ left


@pytest.mark.parametrize("removable", [True, False])
def test_a_failure_right_after_making_generated_removes_it(
    repo: Path, monkeypatch: pytest.MonkeyPatch, removable: bool
) -> None:
    # W4 (impl-rv r1, DevOps 1): make_dir fails after its mkdir, as when an entry changed.
    calls = []

    def changed(root: RepoRoot, rel: PurePosixPath) -> Path:
        calls.append(rel)
        if len(calls) == 2:
            raise path_failure("Changed.", rel)
        return inside(root, rel)

    monkeypatch.setattr(repo_files, "inside", changed)
    if removable:
        assert unchanged(repo) == [PATH]
    else:
        monkeypatch.setattr(Path, "rmdir", refuse)
        assert failure(repo) == [PATH, WRITE] and generated(repo).is_dir()


def test_a_link_at_a_temporary_name_gets_no_content(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    generated(repo).mkdir()
    outside = repo.parent / "victim" / "x"
    temp = generated(repo) / f".{LOCK}.infra-tmp-{FIXED}"
    symlink(temp, outside)
    names = {generated_files.temp_name(LOCK) for _ in range(2)}  # 64 random bits (S4)
    assert len(names) == 2 and all(re.fullmatch(rf"\.{re.escape(LOCK)}{TEMP}", n) for n in names)
    fixed_temps(monkeypatch)
    before = tree(repo.parent)
    codes = failure(repo)
    # Linux: the exclusive create refuses the link. Windows follows a dangling link, so at
    # most an empty file appears at its target, and the check of the handle stops the write,
    # which may have made that file: RENDER-WRITE-001 too (E6, Security 10).
    assert codes == ([PATH, WRITE] if WINDOWS else [WRITE])
    assert temp.is_symlink() and temps(repo) == [temp.name]
    made = {"victim/x": b""} if WINDOWS else {}
    assert tree(repo.parent) == before | made


def test_a_file_of_another_at_a_temporary_name_is_not_written(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Security 3d: the exclusive create ("xb") on every system.
    old(repo)
    temp = generated(repo) / f".{LOCK}.infra-tmp-{FIXED}"
    temp.write_bytes(b"not infra's\n")
    fixed_temps(monkeypatch)
    before = tree(repo.parent)
    assert failure(repo, FILES, OLD[LOCK]) == [WRITE]
    assert tree(repo.parent) == before


def test_a_link_at_generated_after_its_check_writes_nothing(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # E5, Security 4: the entry of generated is a directory and not a link or a junction, also
    # when the link comes right after the check of the path.
    link("junction" if WINDOWS else "symlink", generated(repo), repo.parent / "victim")
    real, calls = inside, []

    def late(root: RepoRoot, rel: PurePosixPath) -> Path:
        calls.append(rel)  # the first call checks generated before the link is there
        return real(root, rel.parent) / rel.name if len(calls) == 1 else real(root, rel)

    monkeypatch.setattr(generated_files, "inside", late)
    monkeypatch.setattr(generated_files._Write, "prepare", refuse)  # before any entry
    assert unchanged(repo) == [PATH]


@pytest.mark.parametrize("disk", [b"new\n", None], ids=["changed", "removed"])
def test_a_lock_changed_since_the_read_replaces_nothing(repo: Path, disk: bytes | None) -> None:
    old(repo)
    if disk is None:
        (generated(repo) / LOCK).unlink()
    else:
        (generated(repo) / LOCK).write_bytes(disk)
    before = tree(repo.parent)
    assert failure(repo, FILES, OLD[LOCK]) == [WRITE]
    assert tree(repo.parent) == before


def test_a_lock_that_appeared_since_the_read_replaces_nothing(repo: Path) -> None:
    old(repo)
    before = tree(repo.parent)
    assert failure(repo, FILES, None) == [WRITE]
    assert tree(repo.parent) == before


def test_a_directory_in_place_of_a_file_replaces_nothing(repo: Path) -> None:
    old(repo)
    (generated(repo) / "main.tf").unlink()
    (generated(repo) / "main.tf").mkdir()
    before = tree(repo.parent)
    assert failure(repo, FILES, OLD[LOCK]) == [WRITE]
    assert tree(repo.parent) == before


@pytest.mark.skipif(WINDOWS, reason="named pipes are POSIX")
def test_a_pipe_in_place_of_a_file_replaces_nothing(repo: Path) -> None:
    old(repo)
    (generated(repo) / "main.tf").unlink()
    if sys.platform != "win32":  # os.mkfifo does not exist on Windows (mypy)
        os.mkfifo(generated(repo) / "main.tf")
    assert failure(repo, FILES, OLD[LOCK]) == [WRITE]
    assert (generated(repo) / LOCK).read_bytes() == OLD[LOCK] and temps(repo) == []


@pytest.mark.skipif(not WINDOWS, reason="Linux replaces a read-only file")
def test_a_read_only_file_replaces_nothing(repo: Path) -> None:
    old(repo)
    (generated(repo) / "main.tf").chmod(stat.S_IREAD)
    before = tree(repo.parent)
    try:
        assert failure(repo, FILES, OLD[LOCK]) == [WRITE]
        assert tree(repo.parent) == before
    finally:
        (generated(repo) / "main.tf").chmod(stat.S_IWRITE | stat.S_IREAD)


@pytest.mark.skipif(not WINDOWS, reason="only Windows refuses to replace an open file")
def test_an_open_file_stops_the_write_and_a_second_write_completes_it(repo: Path) -> None:
    old(repo)
    with (generated(repo) / "main.tf").open("rb"):
        assert failure(repo, FILES, OLD[LOCK]) == [WRITE]
        assert (generated(repo) / LOCK).read_bytes() == FILES[LOCK]  # partly new
    assert temps(repo) == []
    write(repo, FILES, FILES[LOCK])
    assert {name: (generated(repo) / name).read_bytes() for name in FILES} == FILES


def test_a_link_put_at_a_target_after_the_checks_is_never_a_success(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old(repo)
    outside = repo.parent / "victim" / "main.tf"
    outside.write_bytes(b"victim\n")

    def swap() -> None:
        (generated(repo) / "main.tf").unlink()
        symlink(generated(repo) / "main.tf", outside)

    spy(monkeypatch, swap)
    assert failure(repo, FILES, OLD[LOCK]) == [PATH, WRITE]
    assert outside.read_bytes() == b"victim\n"


@pytest.mark.parametrize("at", [0, len(FILES) - 1], ids=["first", "last"])
@pytest.mark.parametrize("kind", ["symlink", "junction"])
def test_generated_swapped_during_the_write_is_never_a_success(
    repo: Path, monkeypatch: pytest.MonkeyPatch, kind: str, at: int
) -> None:
    # The last one is seen only by the check after the replacement (condition Security 2).
    if kind == "junction" and not WINDOWS:  # a skip inside the write would be left behind
        pytest.skip("junctions exist only on Windows")
    old(repo)
    moved = repo.parent / "victim" / "moved"

    def swap() -> None:
        generated(repo).rename(moved)
        link(kind, generated(repo), moved)

    spy(monkeypatch, swap, at)
    assert failure(repo, FILES, OLD[LOCK]) == [PATH, WRITE]


def test_a_file_put_at_the_target_right_after_its_replacement_is_reported(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old(repo)
    last = generated(repo) / MODULES
    real = os.replace

    def replace(src: Any, dst: Any) -> None:
        real(src, dst)
        if Path(dst) == last:
            last.unlink()
            last.write_bytes(b"not infra's\n")

    monkeypatch.setattr(os, "replace", replace)
    assert failure(repo, FILES, OLD[LOCK]) == [PATH, WRITE]


def test_a_directory_that_cannot_be_removed_is_reported(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "fsync", refuse)
    monkeypatch.setattr(Path, "rmdir", refuse)
    assert failure(repo) == [WRITE, WRITE]  # the write, then generated/ left behind
    assert generated(repo).is_dir() and temps(repo) == []


def test_a_temporary_file_that_cannot_be_removed_is_reported(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # W9: the failure alone (a link in place of the lock) would leave the tree as it was.
    old(repo)
    (generated(repo) / LOCK).unlink()
    symlink(generated(repo) / LOCK, repo.parent / "victim" / "x")

    monkeypatch.setattr(Path, "unlink", refuse)
    assert failure(repo, FILES, OLD[LOCK]) == [PATH, *[WRITE] * len(FILES)]


OUT_OF_SIGHT = [("moved", False), ("removed", False), ("link", False), ("swap_real", False)]
OUT_OF_SIGHT += [("link", True), ("file", True)]  # also where every entry has one identity


@pytest.mark.parametrize(("how", "same"), OUT_OF_SIGHT, ids=[f"{h}-{s}" for h, s in OUT_OF_SIGHT])
def test_temporary_files_out_of_sight_at_the_clean_up_are_reported(
    repo: Path, monkeypatch: pytest.MonkeyPatch, how: str, same: bool
) -> None:
    # impl-rv Z1.5.9c r1, Security 1: generated/ moved away hides the temporary files of the
    # call; E5, Security 4: so does any other entry in its place, a directory too.
    old(repo)
    if same:  # a file system without stable identities: the kind of the entry still counts
        monkeypatch.setattr(generated_files, "identity", lambda info: (7, 7))

    def lost(*args: Any) -> None:
        if how != "removed":
            generated(repo).rename(repo.parent / "victim" / "moved")
        if how == "link":
            (repo.parent / "victim" / "empty").mkdir()
            link(
                "junction" if WINDOWS else "symlink",
                generated(repo),
                repo.parent / "victim" / "empty",
            )
        elif how == "swap_real":
            generated(repo).mkdir()
        elif how == "file":
            generated(repo).write_bytes(b"")
        for name in temps(repo) if how == "removed" else []:
            (generated(repo) / name).unlink()
        raise path_failure("Gone.", None)

    monkeypatch.setattr(generated_files, "read_bytes", lost)
    left = [] if how == "removed" else [WRITE] * len(FILES)
    assert failure(repo, FILES, OLD[LOCK]) == [PATH, *left]


def interrupted(monkeypatch: pytest.MonkeyPatch, error: BaseException, *, real: bool) -> None:
    """``os.replace`` raises ``error`` at its first call, after a real replacement or before."""
    original = os.replace

    def replace(src: Any, dst: Any) -> None:
        monkeypatch.setattr(os, "replace", original)
        if real:
            original(src, dst)
        raise error

    monkeypatch.setattr(os, "replace", replace)


@pytest.mark.parametrize("real", [True, False], ids=["replaced", "not-replaced"])
def test_an_unexpected_error_after_the_first_attempt_to_replace_is_left_behind(
    repo: Path, monkeypatch: pytest.MonkeyPatch, real: bool
) -> None:
    # E4, Security 1, 9: the attempt counts, not the replacement; no text of the error.
    old(repo)
    interrupted(monkeypatch, RuntimeError(str(repo)), real=real)
    with pytest.raises(LeftBehind) as caught:
        write(repo, FILES, OLD[LOCK])
    assert isinstance(caught.value.cause, RuntimeError)
    assert [f.code for f in caught.value.findings] == [WRITE]
    assert all(str(repo.parent) not in f.message for f in caught.value.findings)
    assert temps(repo) == []


def test_an_unexpected_error_before_the_first_attempt_passes_unchanged(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    error = RuntimeError("phase 3")

    def fsync(fd: int) -> None:
        raise error

    monkeypatch.setattr(os, "fsync", fsync)
    before = tree(repo.parent)
    with pytest.raises(RuntimeError) as caught:
        write(repo)
    assert caught.value is error and tree(repo.parent) == before
