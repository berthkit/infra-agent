"""Smoke tests for the project skeleton."""

from importlib.metadata import version
from pathlib import Path

import infra

REPO_ROOT = Path(__file__).resolve().parent.parent
SKIPPED_DIRS = frozenset(
    {".git", ".mypy_cache", ".pytest_cache", ".ruff_cache", "__pycache__", "dist", "build"}
)


def _is_skipped(path: Path, root: Path) -> bool:
    parts = path.relative_to(root).parts
    return any(part in SKIPPED_DIRS or part.startswith(".venv") for part in parts)


def files_with_crlf(root: Path) -> list[Path]:
    """Return text files under ``root`` that contain CRLF line endings, sorted.

    Any file without a NUL byte counts as text, so new file types are covered
    without maintaining a list of extensions.
    """
    found: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file() or _is_skipped(path, root):
            continue
        content = path.read_bytes()
        if b"\0" not in content and b"\r\n" in content:
            found.append(path)
    return sorted(found)


def test_version_matches_distribution_metadata() -> None:
    assert infra.__version__ == version("berthkit")


def test_repository_has_no_crlf() -> None:
    assert files_with_crlf(REPO_ROOT) == []


def test_crlf_guard_detects_crlf(tmp_path: Path) -> None:
    crlf = tmp_path / "crlf.py"
    crlf.write_bytes(b"x = 1\r\n")
    lf = tmp_path / "lf.py"
    lf.write_bytes(b"x = 1\n")
    no_suffix = tmp_path / "Dockerfile"
    no_suffix.write_bytes(b"FROM scratch\r\n")
    binary = tmp_path / "image.bin"
    binary.write_bytes(b"\x00\x01\r\n")
    skipped = tmp_path / ".venv" / "site.py"
    skipped.parent.mkdir()
    skipped.write_bytes(b"x = 1\r\n")

    assert files_with_crlf(tmp_path) == sorted([crlf, no_suffix])
