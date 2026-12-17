"""``list_environments``: the directories of ``envs/`` on disk (plan Z1.3.9, D2; condition 4).

Every finding of the listing names a place: the expected directory, the directory read, or
the parent of an entry whose name breaks the rules, never that name.
"""

import errno
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

from fs_links import junction, symlink
from infra.adapters.fs.discovery import discover
from infra.adapters.fs.environment import RENAME
from infra.domain.spec.layout import EnvironmentListing

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid" / "s3"
ENVS = "projects/shop/envs"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    shutil.copytree(FIXTURE, root)
    return root


def _listing(repo: Path) -> EnvironmentListing:
    return discover(repo, None).environments("shop")


def _codes(listing: EnvironmentListing) -> list[tuple[str, str | None]]:
    return [(f.code, f.location.path if f.location else None) for f in listing.findings]


def test_directories_sorted_as_spelled_on_disk_and_files_skipped(repo: Path) -> None:
    for name in ("prod", "Beta"):
        (repo / ENVS / name).mkdir()
    (repo / ENVS / "notes.txt").write_bytes(b"x\n")
    listing = _listing(repo)
    assert listing == EnvironmentListing(("Beta", "dev", "prod"))


def test_no_envs_is_an_empty_listing(repo: Path) -> None:
    shutil.rmtree(repo / ENVS)
    assert _listing(repo) == EnvironmentListing(())


@pytest.mark.parametrize("make", [symlink, junction], ids=["symlink", "junction"])
def test_a_link_is_reported_at_its_entry(repo: Path, tmp_path: Path, make: Any) -> None:
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "spec.yaml").write_bytes(b"x\n")  # a followed link would add it
    if make is symlink:
        symlink(repo / ENVS / "linked", tmp_path / "outside", directory=True)
    else:
        junction(repo / ENVS / "linked", tmp_path / "outside")
    listing = _listing(repo)
    assert listing.names == ("dev",)
    assert _codes(listing) == [("INPUT-PATH-001", f"{ENVS}/linked")]


@pytest.mark.skipif(sys.platform == "win32", reason="a backslash separates paths on Windows")
def test_a_name_outside_the_rules_is_reported_at_envs(repo: Path) -> None:
    (repo / ENVS / "a\\b").mkdir()
    listing = _listing(repo)
    assert listing.names == ("dev",)
    assert _codes(listing) == [("INPUT-PATH-001", ENVS)]


@pytest.mark.parametrize("name", ["envs", "tmp"])  # tmp: outside envs/ (review r2, note 3)
def test_an_unreadable_directory_is_a_read_error(
    repo: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    real, denied = os.scandir, repo / "projects" / "shop" / name
    denied.mkdir(exist_ok=True)

    def scandir(path: Any) -> Any:
        if Path(path) == denied:
            raise PermissionError(errno.EACCES, "denied")
        return real(path)

    found = discover(repo, None)
    monkeypatch.setattr(os, "scandir", scandir)
    assert _codes(found.environments("shop")) == [("INPUT-READ-001", f"projects/shop/{name}")]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_envs_without_read_permission_is_a_read_error(repo: Path) -> None:
    if sys.platform != "win32" and os.geteuid() == 0:
        pytest.skip("root reads every directory")
    (repo / ENVS).chmod(0o300)
    try:
        assert _codes(_listing(repo)) == [("INPUT-READ-001", ENVS)]
    finally:
        (repo / ENVS).chmod(0o700)


def test_envs_spelled_otherwise_is_context_path_without_flag_advice(repo: Path) -> None:
    (repo / ENVS).rename(repo / "projects" / "shop" / "Envs")
    listing = _listing(repo)
    spelled, *strays = _codes(listing)  # each spec.yaml below Envs too (review r1, note 1)
    assert spelled == ("CONTEXT-PATH-001", ENVS)
    assert {code for code, _ in strays} == {"SPEC-CONTEXT-001"} and len(strays) == 2
    assert listing.findings[0].message == RENAME
    assert "--env" not in RENAME
