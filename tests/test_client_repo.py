"""Contents and checks of the client repository files (plan Z1.2.2, D2, D3, D5)."""

from pathlib import Path, PurePosixPath

import pytest

from infra.domain.client_repo import (
    FILES,
    REQUIRED_IGNORE_PATTERNS,
    has_lf_attributes,
    missing_ignore_patterns,
    negation_lines,
)
from infra.domain.repo_paths import parts_problem, rel_problem, segment_problem

GOLDEN = Path(__file__).resolve().parent / "golden" / "init"
COMPLETE = "\n".join(REQUIRED_IGNORE_PATTERNS) + "\n"


def test_complete_gitignore_misses_nothing() -> None:
    assert missing_ignore_patterns(COMPLETE) == []


@pytest.mark.parametrize("pattern", REQUIRED_IGNORE_PATTERNS)
def test_each_missing_pattern_is_reported(pattern: str) -> None:
    text = "\n".join(p for p in REQUIRED_IGNORE_PATTERNS if p != pattern)
    assert missing_ignore_patterns(text) == [pattern]


def test_crlf_bom_and_trailing_spaces_still_count() -> None:
    text = "\ufeff" + "".join(f"{p}  \r\n" for p in REQUIRED_IGNORE_PATTERNS)
    assert missing_ignore_patterns(text) == []


@pytest.mark.parametrize(
    "text",
    [
        "# .terraform/\n# *.tfstate*\n",  # comments
        "*.tfstate\n.terraform\n",  # the phase row's pattern; no directory slash
        "**/*.tfstate*\n",  # equivalent for git, not the canonical line (D3, assumption 5)
        "  *.tfstate*\n",  # a leading space is part of a git pattern
    ],
)
def test_other_lines_are_not_the_required_ones(text: str) -> None:
    assert "*.tfstate*" in missing_ignore_patterns(text)


def test_the_written_gitignore_is_complete() -> None:
    assert missing_ignore_patterns(dict(FILES)[PurePosixPath(".gitignore")]) == []


@pytest.mark.parametrize(
    ("text", "lines"),
    [
        (COMPLETE + "!*.backup\n", [6]),
        (COMPLETE + "!projects/**\n", [6]),
        ("!.env.example\n" + COMPLETE, [1]),  # any negation warns, also a harmless one
        ("!*.tfstate*\n" + COMPLETE + "\r\n!\x1b[31m\r\n", [1, 8]),
        (COMPLETE + "# !not a negation\n \\!literal\n", []),
    ],
)
def test_negation_lines(text: str, lines: list[int]) -> None:
    assert negation_lines(text) == lines


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("* text=auto eol=lf\n", True),
        ("*   text=auto   eol=lf  \r\n", True),
        ("# x\n* text=auto eol=lf\n* -text\n", True),  # literal check (U12)
        ("* text=auto\n", False),
        ("*.tf text eol=lf\n", False),
        ("", False),
    ],
)
def test_lf_attributes(text: str, expected: bool) -> None:
    assert has_lf_attributes(text) is expected


@pytest.mark.parametrize(
    "segment",
    [
        "",
        ".",
        "..",
        "a\\b",
        "c:",
        "file:stream",
        "a\x01",
        "a\u202eb",
        "name.",
        "name ",
        "NUL",
        "nul",
        "con.txt",
        "COM1",
        "lpt9.log",
        "Aux.tar.gz",
    ],
)
def test_rejected_segments(segment: str) -> None:
    assert segment_problem(segment) is not None


@pytest.mark.parametrize(
    "segment", [".gitignore", "README.md", "client.yaml", "COM0", "console", "a.b", "...x"]
)
def test_allowed_segments(segment: str) -> None:
    assert segment_problem(segment) is None


@pytest.mark.parametrize("rel", ["", "/abs", "a//b", "a/./b", "a/../b", "a/"])
def test_rejected_relative_paths(rel: str) -> None:
    assert rel_problem(rel) is not None


def test_pure_paths() -> None:
    assert parts_problem(PurePosixPath("projects/shop/project.yaml")) is None
    assert parts_problem(PurePosixPath()) is not None
    assert parts_problem(PurePosixPath("/etc/passwd")) is not None
    assert parts_problem(PurePosixPath("C:/x")) is not None
    assert parts_problem(PurePosixPath("../x")) is not None


@pytest.mark.parametrize(("rel", "content"), FILES, ids=[str(rel) for rel, _ in FILES])
def test_contents_match_the_golden_files(rel: PurePosixPath, content: str) -> None:
    golden = (GOLDEN / f"{rel.name.lstrip('.')}.golden").read_bytes()
    assert content.encode("utf-8") == golden
    assert b"\r" not in golden
    assert golden.endswith(b"\n")
    assert golden.isascii()
