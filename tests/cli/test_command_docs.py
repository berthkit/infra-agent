"""Every command has a page in docs/commands/, every group a row in the list of its README."""

from pathlib import Path
from typing import Any

import typer

from infra.cli.main import app

DOCS = Path(__file__).resolve().parents[2] / "docs" / "commands"


def _command_paths(command: Any, path: tuple[str, ...]) -> dict[tuple[str, ...], bool]:
    """The path of every command, and whether it is a group (the main command is one)."""
    subcommands = getattr(command, "commands", None)
    paths = {path: subcommands is not None}
    for name, sub in sorted((subcommands or {}).items()):
        paths |= _command_paths(sub, (*path, name))
    return paths


def _doc_name(path: tuple[str, ...]) -> str:
    # Nested commands join their path, e.g. spec-schema.md.
    return "-".join(path[1:]) + ".md"


def missing_pages(paths: dict[tuple[str, ...], bool], pages: set[str]) -> list[str]:
    return [
        _doc_name(path)
        for path, group in paths.items()
        if not group and _doc_name(path) not in pages
    ]


def missing_rows(paths: dict[tuple[str, ...], bool], index: str) -> list[str]:
    names = [" ".join(path) for path, group in paths.items() if group]
    return [name for name in names if f"\n| `{name}` | " not in index]


def test_every_command_has_a_page_and_every_group_a_row() -> None:
    paths = _command_paths(typer.main.get_command(app), ("infra",))
    assert ("infra", "tools") in paths and ("infra", "tools", "install") in paths
    assert missing_pages(paths, {page.name for page in DOCS.glob("*.md")}) == []
    assert missing_rows(paths, (DOCS / "README.md").read_text(encoding="utf-8")) == []


def test_the_rules_hit_and_miss() -> None:
    paths = {("infra", "log"): True, ("infra", "log", "verify"): False}
    assert missing_pages(paths, {"log-verify.md"}) == []
    assert missing_pages(paths, {"log.md"}) == ["log-verify.md"]
    assert missing_rows(paths, "| --- | --- |\n| `infra log` | group |\n") == []
    assert missing_rows(paths, "\n| [infra log verify](log-verify.md) | x |\n") == ["infra log"]


def test_index_lists_every_page() -> None:
    index = (DOCS / "README.md").read_text(encoding="utf-8")
    pages = sorted(p.name for p in DOCS.glob("*.md") if p.name != "README.md")
    assert [p for p in pages if f"({p})" not in index] == []
