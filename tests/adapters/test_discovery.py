"""Finding the client repository (plan Z1.2.3, D1, D2, U1, U2, U14, U17)."""

import shutil
import sys
from pathlib import Path

import pytest

from fs_links import junction, symlink
from infra.adapters.fs import discovery
from infra.adapters.fs.discovery import discover, literal_parts, logical_cwd
from infra.domain.results import Failed

VALID = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid" / "s3"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    shutil.copytree(VALID, root)
    return root


def _code(caught: pytest.ExceptionInfo[Failed]) -> str:
    (only,) = caught.value.findings
    return only.code


def _dir_link(link: Path, target: Path) -> None:
    if sys.platform == "win32":
        junction(link, target)
    else:
        symlink(link, target, directory=True)


def test_windows_takes_getcwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert logical_cwd({"PWD": "/elsewhere"}, windows=True) == Path.cwd()


@pytest.mark.skipif(sys.platform == "win32", reason="$PWD is a POSIX shell variable")
def test_posix_takes_pwd_only_for_the_same_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = tmp_path / "real"
    real.mkdir()
    symlink(tmp_path / "alias", real, directory=True)
    monkeypatch.chdir(tmp_path / "alias")
    physical = Path.cwd()
    assert logical_cwd({"PWD": str(tmp_path / "alias")}, windows=False) == tmp_path / "alias"
    # Stale, relative or with '..': getcwd (research F17).
    for pwd in (str(tmp_path), "alias", str(tmp_path / "alias" / ".."), ""):
        assert logical_cwd({"PWD": pwd}, windows=False) == physical


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot remove the current directory")
def test_a_removed_current_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    gone = tmp_path / "gone"
    gone.mkdir()
    monkeypatch.chdir(gone)
    gone.rmdir()
    with pytest.raises(Failed) as caught:
        logical_cwd({}, windows=False)
    assert _code(caught) == "CONTEXT-CWD-001"


def test_walk_up_and_parts(repo: Path) -> None:
    start = repo / "projects" / "shop"
    start.joinpath("envs", "dev").mkdir(parents=True, exist_ok=True)
    found = discover(start / "envs" / "dev", None)
    assert found.rel_parts() == ("projects", "shop", "envs", "dev")
    assert found.client().metadata.id == "acme"


@pytest.mark.parametrize("value", [".", "repo"])
def test_repo_relative_to_the_logical_start(repo: Path, value: str) -> None:
    start = repo if value == "." else repo.parent
    found = discover(start, Path(value))
    assert found.rel_parts() == ()
    assert found.client().metadata.id == "acme"


def test_repo_with_dot_dot_is_refused(repo: Path) -> None:
    with pytest.raises(Failed) as caught:
        discover(repo / "projects", Path("..") / "projects" / "..")
    assert _code(caught) == "CONTEXT-REPO-001"


def test_repo_without_client_yaml(repo: Path) -> None:
    with pytest.raises(Failed) as caught:
        discover(repo, repo / "projects")
    assert _code(caught) == "CONTEXT-REPO-001"


def test_repo_through_a_link_to_another_root_is_nested(tmp_path: Path, repo: Path) -> None:
    other = tmp_path / "other"
    shutil.copytree(VALID, other)
    _dir_link(repo / "projects" / "blog", other)
    with pytest.raises(Failed) as caught:
        discover(repo, Path("projects") / "blog")
    assert _code(caught) == "CONTEXT-NESTED-001"


def test_client_yaml_above_the_resolved_root(tmp_path: Path) -> None:
    # The logical path has no client.yaml above the root, the resolved one has.
    outer = tmp_path / "outer"
    shutil.copytree(VALID, outer / "inner")
    (outer / "client.yaml").write_text("x\n", encoding="utf-8")
    _dir_link(tmp_path / "alias", outer / "inner")
    with pytest.raises(Failed) as caught:
        discover(tmp_path / "alias", None)
    assert _code(caught) == "CONTEXT-NESTED-001"


def test_literal_parts_against_a_listing(tmp_path: Path) -> None:
    # U17: the rule without a file system.
    listing = {
        tmp_path: ["projects"],
        tmp_path / "projects": ["shop"],
    }
    literal_parts(tmp_path, ("projects", "shop"), lambda path: listing.get(path, []))
    for parts in (("Projects", "shop"), ("projects", "SHOP"), ("PROJEC~1",)):
        with pytest.raises(Failed) as caught:
            literal_parts(tmp_path, parts, lambda path: listing.get(path, []))
        assert _code(caught) == "CONTEXT-PATH-001"


def test_an_unlistable_directory_fails_closed(tmp_path: Path) -> None:
    def broken(_path: Path) -> list[str]:
        raise PermissionError

    with pytest.raises(Failed) as caught:
        literal_parts(tmp_path, ("projects",), broken)
    assert _code(caught) == "CONTEXT-PATH-001"


@pytest.mark.skipif(sys.platform != "win32", reason="8.3 short names exist only on Windows")
def test_a_short_name_below_the_root(repo: Path) -> None:
    long = repo / "projects" / "a-project-with-a-long-name"
    long.mkdir()
    short = ""
    if sys.platform == "win32":
        import ctypes

        buffer = ctypes.create_unicode_buffer(32768)
        if ctypes.windll.kernel32.GetShortPathNameW(str(long), buffer, len(buffer)):
            short = buffer.value
    if "~" not in Path(short).name:
        pytest.skip("this volume has no 8.3 names")
    with pytest.raises(Failed) as caught:
        discover(repo / "projects" / Path(short).name, None)
    assert _code(caught) == "CONTEXT-PATH-001"


def test_listing_reads_real_names(tmp_path: Path) -> None:
    (tmp_path / "x").mkdir()
    assert "x" in set(discovery._listing(tmp_path))


def test_a_link_above_the_root_is_fine(tmp_path: Path) -> None:
    # U4 (1): only links below the root are refused.
    real = tmp_path / "real"
    shutil.copytree(VALID, real / "repo")
    (real / "repo" / "projects" / "shop" / "envs").mkdir(exist_ok=True)
    _dir_link(tmp_path / "alias", real)
    found = discover(tmp_path / "alias" / "repo" / "projects" / "shop" / "envs", None)
    assert found.rel_parts() == ("projects", "shop", "envs")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows forbids control characters in names")
def test_a_disallowed_directory_name_below_the_root(repo: Path) -> None:
    # U4 (3): the name rules of the path guard apply to the start directory.
    odd = repo / "projects" / "a\x01b"
    odd.mkdir()
    with pytest.raises(Failed) as caught:
        discover(odd, None)
    assert _code(caught) == "INPUT-PATH-001"


def test_repo_with_a_start_inside_gives_the_levels(repo: Path) -> None:
    # Implementation review U1: --repo does not drop the levels of a start inside it.
    start = repo / "projects" / "shop" / "envs" / "dev"
    start.mkdir(parents=True, exist_ok=True)
    assert discover(start, repo).rel_parts() == ("projects", "shop", "envs", "dev")
    other = repo.parent / "other"
    shutil.copytree(VALID, other)
    assert discover(start, other).rel_parts() == ()  # a start outside --repo gives none
