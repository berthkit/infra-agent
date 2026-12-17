"""The path guard (plan Z1.2.2, D5; audit 2026-11-14, D3): hits and misses on every OS."""

import sys
from pathlib import Path, PurePosixPath

import pytest

from fs_links import hardlink, junction, symlink
from infra.adapters.fs import files, paths
from infra.adapters.fs.files import read_text
from infra.adapters.fs.paths import RepoRoot, check_opened, inside
from infra.domain.results import Failed, Finding

CLIENT = PurePosixPath("client.yaml")


def _only(caught: pytest.ExceptionInfo[Failed]) -> Finding:
    (only,) = caught.value.findings
    assert only.code == "INPUT-PATH-001"
    assert only.severity == "error"
    return only


@pytest.fixture
def root(tmp_path: Path) -> RepoRoot:
    repo = tmp_path / "repo"
    repo.mkdir()
    return RepoRoot.resolve(repo)


def test_root_is_made_only_by_resolve(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        RepoRoot(tmp_path, object())


def test_root_must_be_an_existing_directory(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        RepoRoot.resolve(tmp_path / "missing")
    (tmp_path / "file").write_text("x", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        RepoRoot.resolve(tmp_path / "file")


def test_regular_and_missing_paths_pass(root: RepoRoot) -> None:
    (root.path / "projects" / "shop").mkdir(parents=True)
    rel = PurePosixPath("projects/shop/project.yaml")
    assert inside(root, rel) == root.path / "projects" / "shop" / "project.yaml"
    assert inside(root, PurePosixPath("not/there/yet.txt")).name == "yet.txt"


@pytest.mark.parametrize(
    "rel",
    [
        PurePosixPath(),
        PurePosixPath("/etc/passwd"),
        PurePosixPath("../outside"),
        PurePosixPath("a/../../outside"),
        PurePosixPath("C:/Windows"),
        PurePosixPath("client.yaml:stream"),
        PurePosixPath("a\\b"),
        PurePosixPath("bad\x07name"),
        PurePosixPath("trailing."),
        PurePosixPath("trailing "),
        PurePosixPath("NUL"),
        PurePosixPath("dir/con.txt"),
        PurePosixPath("COM1"),
    ],
)
def test_names_outside_the_rules_fail_without_a_location(
    root: RepoRoot, rel: PurePosixPath
) -> None:
    with pytest.raises(Failed) as caught:
        inside(root, rel)
    assert _only(caught).location is None  # RepoPath could not hold it (U8)


def test_a_file_symlink_is_rejected(root: RepoRoot, tmp_path: Path) -> None:
    secret = tmp_path / "credentials"
    secret.write_text("x", encoding="utf-8")
    symlink(root.path / "client.yaml", secret)
    with pytest.raises(Failed) as caught:
        inside(root, CLIENT)
    location = _only(caught).location
    assert location is not None
    assert location.path == "client.yaml"


def test_a_dangling_symlink_is_rejected(root: RepoRoot, tmp_path: Path) -> None:
    symlink(root.path / ".gitignore", tmp_path / "nowhere")
    with pytest.raises(Failed):
        inside(root, PurePosixPath(".gitignore"))
    assert not (tmp_path / "nowhere").exists()


def test_a_directory_symlink_on_the_way_is_rejected(root: RepoRoot, tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir()
    symlink(root.path / "projects", tmp_path / "elsewhere", directory=True)
    with pytest.raises(Failed) as caught:
        inside(root, PurePosixPath("projects/shop/project.yaml"))
    location = _only(caught).location
    assert location is not None
    assert location.path == "projects"


def test_a_junction_is_rejected(root: RepoRoot, tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir()
    junction(root.path / "projects", tmp_path / "elsewhere")
    with pytest.raises(Failed):
        inside(root, PurePosixPath("projects/x.yaml"))


def test_a_link_above_the_root_is_allowed(tmp_path: Path) -> None:
    real = tmp_path / "real"
    (real / "repo").mkdir(parents=True)
    symlink(tmp_path / "alias", real, directory=True)
    root = RepoRoot.resolve(tmp_path / "alias" / "repo")
    (root.path / "client.yaml").write_text("a: 1\n", encoding="utf-8", newline="\n")
    assert read_text(root, CLIENT) == "a: 1\n"


def test_read_rejects_a_symlinked_client_file(root: RepoRoot, tmp_path: Path) -> None:
    secret = tmp_path / "credentials"
    secret.write_text("aws_secret_access_key = x\n", encoding="utf-8")
    symlink(root.path / "client.yaml", secret)
    with pytest.raises(Failed) as caught:
        read_text(root, CLIENT)
    assert "aws_secret" not in _only(caught).message


def test_read_rejects_a_hard_link(root: RepoRoot, tmp_path: Path) -> None:
    secret = tmp_path / "credentials"
    secret.write_text("x: 1\n", encoding="utf-8")
    hardlink(root.path / "client.yaml", secret)
    with pytest.raises(Failed) as caught:
        read_text(root, CLIENT)
    assert "hard link" in _only(caught).message


def test_a_handle_of_another_file_is_rejected(root: RepoRoot) -> None:
    # Stands for a component swapped between the check and the open (U2).
    (root.path / "client.yaml").write_text("a: 1\n", encoding="utf-8")
    (root.path / "other.yaml").write_text("b: 2\n", encoding="utf-8")
    with (root.path / "other.yaml").open("rb") as handle, pytest.raises(Failed) as caught:
        check_opened(root, CLIENT, root.path / "client.yaml", handle.fileno(), single_link=True)
    assert "changed" in _only(caught).message


def test_the_same_file_passes_after_open(root: RepoRoot) -> None:
    (root.path / "client.yaml").write_text("a: 1\n", encoding="utf-8")
    with (root.path / "client.yaml").open("rb") as handle:
        check_opened(root, CLIENT, root.path / "client.yaml", handle.fileno(), single_link=True)


def test_read_rejects_a_junction_on_the_way(root: RepoRoot, tmp_path: Path) -> None:
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "project.yaml").write_text("x: 1\n", encoding="utf-8")
    junction(root.path / "projects", tmp_path / "elsewhere")
    with pytest.raises(Failed) as caught:
        read_text(root, PurePosixPath("projects/project.yaml"))
    _only(caught)


def test_read_of_a_directory_is_a_read_error(root: RepoRoot) -> None:
    (root.path / "client.yaml").mkdir()
    with pytest.raises(Failed) as caught:
        read_text(root, CLIENT)
    (only,) = caught.value.findings
    assert only.code == "INPUT-READ-001"


def test_a_link_swapped_in_after_the_check_is_rejected(
    root: RepoRoot, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Review r2, P2: O_NOFOLLOW (POSIX) or check_opened (Windows) after a race.
    secret = tmp_path / "credentials"
    secret.write_text("x: 1\n", encoding="utf-8")
    symlink(root.path / "client.yaml", secret)
    monkeypatch.setattr(files, "inside", lambda root_, rel: root_.path.joinpath(*rel.parts))
    monkeypatch.setattr(paths, "inside", lambda root_, rel: root_.path.joinpath(*rel.parts))
    with pytest.raises(Failed) as caught:
        read_text(root, CLIENT)
    assert caught.value.findings[0].code == "INPUT-PATH-001"


def test_advice_matches_the_cause(root: RepoRoot) -> None:
    # Review r2, P3.
    with pytest.raises(Failed) as caught:
        inside(root, PurePosixPath("NUL"))
    message = _only(caught).message
    assert "Rename" in message
    assert "link" not in message


@pytest.mark.skipif(sys.platform != "win32", reason="8.3 short names exist only on Windows")
def test_a_short_name_root_resolves(tmp_path: Path) -> None:
    # Review r2, P4: RepoRoot.resolve with an 8.3 name, as a runner's TEMP can be.
    long = tmp_path / "a directory with a long name"
    long.mkdir()
    short = ""
    if sys.platform == "win32":
        import ctypes

        buffer = ctypes.create_unicode_buffer(32768)
        if ctypes.windll.kernel32.GetShortPathNameW(str(long), buffer, len(buffer)):
            short = buffer.value
    if "~" not in short:
        pytest.skip("this volume has no 8.3 names")
    root = RepoRoot.resolve(Path(short))
    assert root.path == long.resolve()
    (long / "client.yaml").write_text("a: 1\n", encoding="utf-8", newline="\n")
    assert read_text(root, CLIENT) == "a: 1\n"
