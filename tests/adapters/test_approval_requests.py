"""``LocalRequestFiles`` on the real file system (plan Z1.8.3e, A1, A2, W7, W10).

A directory spelled otherwise is made beside nothing else, so the same test runs on systems
that ignore letter case and on those that do not: the result comes from the listing.
"""

from pathlib import Path
from typing import Any

import pytest

from fs_links import hardlink, junction, symlink
from infra.adapters.fs import approval_requests as adapter
from infra.adapters.fs import files
from infra.adapters.fs.approval_requests import LocalRequestFiles
from infra.adapters.fs.paths import RepoRoot
from infra.domain.results import Failed
from infra.ports.approval_requests import StageRequests

STAGE = "projects/web/envs/prod/stages/data"
TEXT = 'apiVersion: "infra/v0"\nkind: "ApprovalRequests"\nrequests: []\n'


@pytest.fixture
def reads(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Every file the adapter reads."""
    seen: list[Any] = []
    real = files.read_text

    def spy(root: RepoRoot, rel: Any) -> str:
        seen.append(rel)
        return real(root, rel)

    monkeypatch.setattr(adapter, "read_text", spy)
    return seen


def _repo(tmp_path: Path, stage: str = STAGE, text: str | None = TEXT) -> Path:
    root = tmp_path / "repo"
    (root / stage).mkdir(parents=True)
    if text is not None:
        (root / stage / "approvals.yaml").write_bytes(text.encode("utf-8"))
    return root


def _read(root: Path, *args: Any) -> StageRequests | None:
    return LocalRequestFiles(RepoRoot.resolve(root)).read(*(args or ("web", "prod", "data")))


def _code(root: Path, *args: Any) -> str:
    with pytest.raises(Failed) as caught:
        _read(root, *args)
    return caught.value.findings[0].code


def test_the_file_and_no_file(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    assert _read(root) == StageRequests(f"{STAGE}/approvals.yaml", TEXT)
    (root / STAGE / "approvals.yaml").unlink()
    assert _read(root) == StageRequests(f"{STAGE}/approvals.yaml", None)


@pytest.mark.parametrize(
    "made", ["projects/web/envs/prod/stages/app", "projects/web/envs/dev", "projects/api"]
)
def test_a_stage_environment_or_project_not_in_the_repository(
    tmp_path: Path, made: str, reads: list[Any]
) -> None:
    assert _read(_repo(tmp_path, made)) is None
    assert reads == []


@pytest.mark.parametrize(
    "spelled",
    [
        "projects/web/envs/prod/stages/Data",
        "projects/web/envs/prod/Stages/data",
        "projects/web/envs/Prod/stages/data",
        "projects/web/Envs/prod/stages/data",
        "projects/Web/envs/prod/stages/data",
        "Projects/web/envs/prod/stages/data",
    ],
)
def test_a_directory_spelled_otherwise_is_not_the_stage(
    tmp_path: Path, spelled: str, reads: list[Any]
) -> None:
    """A2, W7: the same on every system, and the file is never read."""
    assert _read(_repo(tmp_path, spelled)) is None
    assert reads == []


def test_the_file_spelled_otherwise(tmp_path: Path, reads: list[Any]) -> None:
    root = _repo(tmp_path, text=None)
    (root / STAGE / "Approvals.yaml").write_bytes(TEXT.encode("utf-8"))
    assert _code(root) == "CONTEXT-PATH-001"
    assert reads == []


@pytest.mark.parametrize(
    "args",
    [
        ("..", None, "x"),
        ("web", "prod", "a/b"),
        ("web", "prod", "a\\b"),
        ("web", "prod", ""),
        ("web", "prod", "."),
        ("web", "..", "data"),
        ("/etc", None, "x"),
        ("web", None, "data"),
        ("web", "prod", "bootstrap"),
    ],
)
def test_only_identifiers_make_a_path(tmp_path: Path, args: Any, reads: list[Any]) -> None:
    """W7, W10: one segment of an identifier each, nothing read outside projects/."""
    root = _repo(tmp_path, "projects/web/envs/prod/stages/a/b")
    (root / "projects/web/envs/prod/stages/a/b/approvals.yaml").write_bytes(b"x: 1\n")
    assert _read(root, *args) is None
    assert reads == []


@pytest.mark.parametrize(
    ("stage", "args"),
    [
        ("projects/web/bootstrap", ("web", None, "bootstrap")),
        ("projects/web/envs/prod/stages/bootstrap-prod", ("web", "prod", "bootstrap-prod")),
    ],
)
def test_the_bootstrap_stages(tmp_path: Path, stage: str, args: Any) -> None:
    root = _repo(tmp_path, stage)
    assert _read(root, *args) == StageRequests(f"{stage}/approvals.yaml", TEXT)


def test_a_link_in_the_place_of_the_file(tmp_path: Path) -> None:
    root = _repo(tmp_path, text=None)
    (tmp_path / "elsewhere.yaml").write_bytes(TEXT.encode("utf-8"))
    symlink(root / STAGE / "approvals.yaml", tmp_path / "elsewhere.yaml")
    assert _code(root) == "INPUT-PATH-001"


def test_a_hard_link(tmp_path: Path) -> None:
    root = _repo(tmp_path, text=None)
    (tmp_path / "elsewhere.yaml").write_bytes(TEXT.encode("utf-8"))
    hardlink(root / STAGE / "approvals.yaml", tmp_path / "elsewhere.yaml")
    assert _code(root) == "INPUT-PATH-001"


@pytest.mark.parametrize("with_file", [True, False])
def test_a_link_or_junction_in_the_place_of_the_stage(tmp_path: Path, with_file: bool) -> None:
    root = _repo(tmp_path, "projects/web/envs/prod/stages", text=None)
    target = tmp_path / "other"
    target.mkdir()
    if with_file:
        (target / "approvals.yaml").write_bytes(TEXT.encode("utf-8"))
    try:
        junction(root / STAGE, target)
    except pytest.skip.Exception:
        symlink(root / STAGE, target, directory=True)
    assert _code(root) == "INPUT-PATH-001"


@pytest.mark.parametrize("data", [b"\xff\xfe x", b"#" * (1024 * 1024 + 1)])
def test_a_file_that_is_not_utf8_or_too_large(tmp_path: Path, data: bytes) -> None:
    root = _repo(tmp_path, text=None)
    (root / STAGE / "approvals.yaml").write_bytes(data)
    assert _code(root) == "INPUT-READ-001"
