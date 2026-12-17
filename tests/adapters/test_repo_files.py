"""Writing without overwriting, the scan and the cleanup (plan Z1.2.2, D5, D6, N2-N5)."""

import errno
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any

import pytest

from fs_links import hardlink, junction, symlink
from infra.adapters.fs import files, paths, repo_files
from infra.adapters.fs.files import read_bytes
from infra.adapters.fs.paths import RepoRoot, path_failure
from infra.adapters.fs.repo_files import (
    Created,
    LocalRepoFiles,
    identity,
    make_dir,
    no_hard_links,
)
from infra.domain.results import Failed, Finding

GITIGNORE = PurePosixPath(".gitignore")
DATA = b"line one\nline two\n"
STALE = "..gitignore.infra-tmp-0123456789abcdef"


@pytest.fixture
def root(tmp_path: Path) -> RepoRoot:
    repo = tmp_path / "repo"
    repo.mkdir()
    return RepoRoot.resolve(repo)


def _code(caught: pytest.ExceptionInfo[Failed]) -> str:
    (only,) = caught.value.findings
    return only.code


def _leftovers(root: RepoRoot) -> list[str]:
    return sorted(p.name for p in root.path.iterdir() if ".infra-tmp-" in p.name)


def test_create_writes_the_exact_bytes(root: RepoRoot) -> None:
    assert LocalRepoFiles(root).create_new(GITIGNORE, DATA) is True
    assert (root.path / ".gitignore").read_bytes() == DATA
    assert _leftovers(root) == []


def test_an_existing_file_is_kept(root: RepoRoot) -> None:
    (root.path / ".gitignore").write_bytes(b"mine\r\n")
    assert LocalRepoFiles(root).create_new(GITIGNORE, DATA) is False
    assert (root.path / ".gitignore").read_bytes() == b"mine\r\n"
    assert _leftovers(root) == []


def test_a_dangling_link_at_the_target_is_rejected(root: RepoRoot, tmp_path: Path) -> None:
    symlink(root.path / ".gitignore", tmp_path / "outside")
    with pytest.raises(Failed) as caught:
        LocalRepoFiles(root).create_new(GITIGNORE, DATA)
    assert _code(caught) == "INPUT-PATH-001"
    assert not (tmp_path / "outside").exists()


def test_link_never_follows_a_dangling_link(tmp_path: Path) -> None:
    # D-F1: the step below the guard; link() must fail rather than create the target.
    source = tmp_path / "source"
    source.write_bytes(DATA)
    symlink(tmp_path / "name", tmp_path / "outside")
    with pytest.raises(FileExistsError):
        os.link(source, tmp_path / "name")
    assert not (tmp_path / "outside").exists()


def test_a_file_that_appears_meanwhile_is_not_overwritten(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_link = os.link

    def racing_link(src: Any, dst: Any, **kwargs: Any) -> None:
        Path(dst).write_bytes(b"theirs\n")
        real_link(src, dst, **kwargs)

    monkeypatch.setattr(os, "link", racing_link)
    assert LocalRepoFiles(root).create_new(GITIGNORE, DATA) is False
    assert (root.path / ".gitignore").read_bytes() == b"theirs\n"
    assert _leftovers(root) == []


def _fail_fsync(on_call: int) -> Callable[[int], None]:
    calls = iter(range(1, 100))
    real = os.fsync

    def fsync(fd: int) -> None:
        if next(calls) == on_call:
            raise OSError(errno.EIO, "I/O error")
        real(fd)

    return fsync


def test_a_write_error_leaves_nothing(root: RepoRoot, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fsync", _fail_fsync(1))
    with pytest.raises(Failed) as caught:
        LocalRepoFiles(root).create_new(GITIGNORE, DATA)
    assert _code(caught) == "INIT-WRITE-001"
    assert list(root.path.iterdir()) == []


def _no_link(exc: OSError) -> Callable[..., None]:
    def link(*_args: Any, **_kwargs: Any) -> None:
        raise exc

    return link


def _winerror(code: int) -> OSError:
    exc = OSError(errno.EINVAL, "Incorrect function")
    exc.winerror = code  # type: ignore[attr-defined, unused-ignore]  # Windows sets it; tests on any OS
    return exc


# ENOTSUP and EOPNOTSUPP are the same number on Linux, so the set drops the twin.
_NO_LINK_ERRNOS = sorted(
    {errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.EMLINK, errno.EACCES}
)
NO_LINK = [
    *(pytest.param(OSError(n, "x"), id=errno.errorcode[n]) for n in _NO_LINK_ERRNOS),
    *(pytest.param(_winerror(code), id=f"winerror-{code}") for code in (1, 5, 17, 50)),
]


@pytest.mark.parametrize("exc", NO_LINK)
def test_without_hard_links_the_fallback_writes(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch, exc: OSError
) -> None:
    assert no_hard_links(exc)
    monkeypatch.setattr(os, "link", _no_link(exc))
    assert LocalRepoFiles(root).create_new(GITIGNORE, DATA) is True
    assert (root.path / ".gitignore").read_bytes() == DATA
    assert _leftovers(root) == []


@pytest.mark.parametrize(
    "exc", [OSError(errno.EIO, "x"), OSError(errno.EINVAL, "x"), _winerror(87)]
)
def test_other_link_errors_fail(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch, exc: OSError
) -> None:
    assert not no_hard_links(exc)
    monkeypatch.setattr(os, "link", _no_link(exc))
    with pytest.raises(Failed) as caught:
        LocalRepoFiles(root).create_new(GITIGNORE, DATA)
    assert _code(caught) == "INIT-WRITE-001"
    assert list(root.path.iterdir()) == []


def test_a_fallback_write_error_removes_the_file(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "link", _no_link(OSError(errno.EPERM, "x")))
    monkeypatch.setattr(os, "fsync", _fail_fsync(2))  # 1: temporary file, 2: fallback
    with pytest.raises(Failed) as caught:
        LocalRepoFiles(root).create_new(GITIGNORE, DATA)
    assert _code(caught) == "INIT-WRITE-001"
    assert list(root.path.iterdir()) == []


def test_the_fallback_checks_the_handle_before_any_content(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(os, "link", _no_link(OSError(errno.EPERM, "x")))
    real = paths.check_opened
    sizes: list[int] = []

    def swapped(root_: RepoRoot, rel: PurePosixPath, path: Path, fileno: int, **kw: Any) -> None:
        if rel == GITIGNORE:  # the fallback's own handle (N5)
            sizes.append(os.fstat(fileno).st_size)
            raise path_failure("The file changed while it was being opened.", rel)
        real(root_, rel, path, fileno, **kw)

    monkeypatch.setattr(repo_files, "check_opened", swapped)
    with pytest.raises(Failed) as caught:
        LocalRepoFiles(root).create_new(GITIGNORE, DATA)
    assert _code(caught) == "INPUT-PATH-001"
    assert sizes == [0]
    assert list(root.path.iterdir()) == []


def _age(path: Path, seconds: float) -> None:
    then = time.time() - seconds
    os.utime(path, (then, then))


def test_cleanup_removes_only_old_leftovers_of_init(root: RepoRoot) -> None:
    old = root.path / STALE
    young = root.path / "..gitattributes.infra-tmp-fedcba9876543210"
    foreign = root.path / ".notes.infra-tmp-0123456789abcdef"
    short = root.path / "..gitignore.infra-tmp-0123"
    for path in (old, young, foreign, short):
        path.write_bytes(b"x")
    for path in (old, foreign, short):
        _age(path, 7200)
    assert LocalRepoFiles(root).remove_stale_temp_files() == [PurePosixPath(STALE)]
    assert sorted(p.name for p in root.path.iterdir()) == sorted(
        p.name for p in (young, foreign, short)
    )


def test_cleanup_keeps_a_leftover_with_another_link(root: RepoRoot, tmp_path: Path) -> None:
    old = root.path / STALE
    old.write_bytes(b"x")
    hardlink(tmp_path / "elsewhere", old)
    _age(old, 7200)
    assert LocalRepoFiles(root).remove_stale_temp_files() == []
    assert old.exists()


def test_cleanup_keeps_a_symlink(root: RepoRoot, tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.write_bytes(b"x")
    symlink(root.path / STALE, target)
    assert LocalRepoFiles(root).remove_stale_temp_files() == []
    assert target.exists()


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")


def test_scan_finds_nested_files_and_skips_git_and_terraform(root: RepoRoot) -> None:
    _write(root.path / ".gitignore", "x\n")  # the root file is not part of the scan
    _write(root.path / "projects/a/bootstrap/.gitignore", "!*.tfstate*\n")
    _write(root.path / "projects/b/.gitignore", "*.log\n")
    _write(root.path / "projects/a/bootstrap/.terraform/modules/m/.gitignore", "!x\n")
    _write(root.path / ".git/info/.gitignore", "!x\n")
    scan = LocalRepoFiles(root).scan_nested_gitignores()
    assert scan.complete
    assert [(f.path, f.text) for f in scan.files] == [
        (PurePosixPath("projects/a/bootstrap/.gitignore"), "!*.tfstate*\n"),
        (PurePosixPath("projects/b/.gitignore"), "*.log\n"),
    ]


def test_scan_does_not_follow_links(root: RepoRoot, tmp_path: Path) -> None:
    _write(tmp_path / "elsewhere/.gitignore", "!x\n")
    symlink(root.path / "linked", tmp_path / "elsewhere", directory=True)
    assert LocalRepoFiles(root).scan_nested_gitignores().files == ()


def test_scan_hides_names_outside_the_rules(root: RepoRoot) -> None:
    _write(root.path / "a‮b/.gitignore", "!x\n")
    (only,) = LocalRepoFiles(root).scan_nested_gitignores().files
    assert only.path is None
    assert only.text == "!x\n"


def test_scan_reports_an_unreadable_file(root: RepoRoot) -> None:
    (root.path / "p").mkdir()
    (root.path / "p/.gitignore").write_bytes(b"\xff\xfe!x\n")
    (only,) = LocalRepoFiles(root).scan_nested_gitignores().files
    assert only.path == PurePosixPath("p/.gitignore")
    assert only.text is None


def test_scan_stops_at_the_entry_limit(root: RepoRoot, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(repo_files, "MAX_SCAN_ENTRIES", 3)
    for name in "abcde":
        (root.path / name).mkdir()
    assert LocalRepoFiles(root).scan_nested_gitignores().complete is False


def test_scan_stops_at_the_depth_limit(root: RepoRoot, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(repo_files, "MAX_SCAN_DEPTH", 2)
    _write(root.path / "a/b/.gitignore", "!x\n")
    scan = LocalRepoFiles(root).scan_nested_gitignores()
    assert scan.complete
    _write(root.path / "a/b/c/.gitignore", "!x\n")
    scan = LocalRepoFiles(root).scan_nested_gitignores()
    assert not scan.complete
    assert [f.path for f in scan.files] == [PurePosixPath("a/b/.gitignore")]


def test_client_files(tmp_path: Path) -> None:
    outer = tmp_path / "outer"
    inner = outer / "inner"
    inner.mkdir(parents=True)
    files = LocalRepoFiles(RepoRoot.resolve(inner))
    assert not files.has_client_file()
    assert files.parent_client_level() is None
    (outer / "client.yaml").write_text("x\n", encoding="utf-8")
    (inner / "client.yaml").write_text("x\n", encoding="utf-8")
    assert files.has_client_file()
    assert files.parent_client_level() == 1


def test_read_existing(root: RepoRoot) -> None:
    files = LocalRepoFiles(root)
    assert files.read_existing(GITIGNORE) is None
    (root.path / ".gitignore").write_bytes(b"\xef\xbb\xbfa\r\n")
    assert files.read_existing(GITIGNORE) == "a\r\n"


def test_a_symlinked_client_file_is_rejected(root: RepoRoot, tmp_path: Path) -> None:
    (tmp_path / "elsewhere.yaml").write_text("x\n", encoding="utf-8")
    symlink(root.path / "client.yaml", tmp_path / "elsewhere.yaml")
    with pytest.raises(Failed) as caught:
        LocalRepoFiles(root).has_client_file()
    assert _code(caught) == "INPUT-PATH-001"


def test_exists_does_not_read(root: RepoRoot) -> None:
    (root.path / "README.md").write_bytes(b"\xff" * 10)
    files = LocalRepoFiles(root)
    assert files.exists(PurePosixPath("README.md"))
    assert not files.exists(PurePosixPath("missing.md"))


def test_a_failing_check_after_link_is_a_write_error(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Implementation review D2: the temporary file vanished before the check.
    real = Path.lstat

    def lstat(self: Path) -> os.stat_result:
        if ".infra-tmp-" in self.name and os.path.lexists(root.path / ".gitignore"):
            raise FileNotFoundError(self)
        return real(self)

    monkeypatch.setattr(Path, "lstat", lstat)
    with pytest.raises(Failed) as caught:
        LocalRepoFiles(root).create_new(GITIGNORE, DATA)
    assert _code(caught) == "INIT-WRITE-001"


def test_scan_reports_an_unlisted_directory(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Implementation review D3: fail-visible instead of a silent skip.
    (root.path / "locked").mkdir()
    real = os.scandir

    def scandir(path: Any) -> Any:
        if Path(path).name == "locked":
            raise PermissionError(path)
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    assert LocalRepoFiles(root).scan_nested_gitignores().complete is False


@pytest.mark.skipif(sys.platform == "win32", reason="named pipes are POSIX")
def test_a_fifo_never_hangs_the_scan_or_a_read(root: RepoRoot) -> None:
    # Implementation review D1.
    if sys.platform != "win32":  # os.mkfifo does not exist on Windows (mypy)
        (root.path / "p").mkdir()
        os.mkfifo(root.path / "p" / ".gitignore")
        (only,) = LocalRepoFiles(root).scan_nested_gitignores().files
        assert only.text is None
        os.mkfifo(root.path / ".gitignore")
        with pytest.raises(Failed) as caught:
            LocalRepoFiles(root).read_existing(GITIGNORE)
        assert _code(caught) == "INPUT-READ-001"


@pytest.mark.skipif(sys.platform == "win32", reason="a backslash separates paths on Windows")
def test_scan_hides_a_name_with_a_backslash(root: RepoRoot) -> None:
    _write(root.path / "a\\b" / ".gitignore", "!x\n")
    (only,) = LocalRepoFiles(root).scan_nested_gitignores().files
    assert only.path is None


def test_scan_does_not_enter_a_junction(root: RepoRoot, tmp_path: Path) -> None:
    _write(tmp_path / "elsewhere/.gitignore", "!x\n")
    junction(root.path / "linked", tmp_path / "elsewhere")
    assert LocalRepoFiles(root).scan_nested_gitignores().files == ()


# --- read_bytes and make_dir (plan Z1.11.7d, D5, D6) --------------------------------------

ENTRY = PurePosixPath("queue/00000001.json")
EVERY_BYTE = bytes(range(256)) + b"\xef\xbb\xbf\r\n"


def _read_failure(_rel: PurePosixPath, message: str) -> Failed:
    return Failed(Finding(source="test", severity="error", code="TEST-READ-001", message=message))


def _entry(root: RepoRoot, data: bytes) -> Path:
    (root.path / "queue").mkdir(exist_ok=True)
    path = root.path / "queue" / "00000001.json"
    path.write_bytes(data)
    return path


def test_read_bytes_returns_the_bytes_on_disk(root: RepoRoot) -> None:
    _entry(root, EVERY_BYTE)
    assert read_bytes(root, ENTRY, 1024, _read_failure) == EVERY_BYTE


def test_read_bytes_of_a_missing_file_is_none(root: RepoRoot) -> None:
    assert read_bytes(root, ENTRY, 1024, _read_failure) is None
    _entry(root, b"x")
    assert read_bytes(root, PurePosixPath("queue/00000002.json"), 1024, _read_failure) is None


def test_read_bytes_above_the_limit_fails(root: RepoRoot) -> None:
    _entry(root, b"x" * 11)
    assert read_bytes(root, ENTRY, 11, _read_failure) == b"x" * 11
    with pytest.raises(Failed) as caught:
        read_bytes(root, ENTRY, 10, _read_failure)
    assert _code(caught) == "TEST-READ-001"


def test_read_bytes_of_a_directory_fails(root: RepoRoot) -> None:
    (root.path / "queue" / "00000001.json").mkdir(parents=True)
    with pytest.raises(Failed) as caught:
        read_bytes(root, ENTRY, 10, _read_failure)
    assert _code(caught) == "TEST-READ-001"


def test_read_bytes_rejects_links(root: RepoRoot, tmp_path: Path) -> None:
    (tmp_path / "outside").write_bytes(b"x")
    (root.path / "queue").mkdir()
    symlink(root.path / "queue" / "00000001.json", tmp_path / "outside")
    with pytest.raises(Failed) as caught:
        read_bytes(root, ENTRY, 10, _read_failure)
    assert _code(caught) == paths.PATH_CODE


def test_read_bytes_rejects_a_hard_link_unless_accepted(root: RepoRoot) -> None:
    path = _entry(root, b"x")
    hardlink(root.path / "queue" / "second", path)
    with pytest.raises(Failed) as caught:
        read_bytes(root, ENTRY, 10, _read_failure)
    assert _code(caught) == paths.PATH_CODE
    with pytest.raises(Failed):
        read_bytes(root, ENTRY, 10, _read_failure, links_ok=lambda _info: False)
    assert read_bytes(root, ENTRY, 10, _read_failure, links_ok=lambda i: i.st_nlink == 2) == b"x"


def test_read_bytes_reports_other_errors_with_the_callers_code(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    _entry(root, b"x")

    def denied(*_args: Any, **_kwargs: Any) -> Any:
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(files, "open_regular", denied)
    with pytest.raises(Failed) as caught:
        read_bytes(root, ENTRY, 10, _read_failure)
    assert _code(caught) == "TEST-READ-001"
    assert "PermissionError" in caught.value.findings[0].message


def test_make_dir_tracks_the_new_directory(root: RepoRoot) -> None:
    created: Created = []
    make_dir(root, PurePosixPath("queue"), created)
    (made,) = created
    assert made.rel == PurePosixPath("queue") and made.data is None
    assert made.identity == identity((root.path / "queue").lstat())
    make_dir(root, PurePosixPath("queue/inner"), None)
    assert (root.path / "queue" / "inner").is_dir()


def test_make_dir_over_an_existing_name_raises_and_forgets(root: RepoRoot) -> None:
    (root.path / "queue").write_bytes(b"x")
    created: Created = []
    with pytest.raises(FileExistsError):
        make_dir(root, PurePosixPath("queue"), created)
    assert created == []
