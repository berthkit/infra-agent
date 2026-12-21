"""WA-3 of plan Z1.8.1: the reader of plans and the catalogue do not import each other, and
the reader takes nothing from approvals; their agreement is held by tests only."""

import ast
from pathlib import Path

import pytest

DOMAIN = Path(__file__).resolve().parents[2] / "src" / "infra" / "domain"
# What the reader may import: the standard library it names, Pydantic and the results.
ALLOWED = {
    "collections.abc",
    "hashlib",
    "itertools",
    "json",
    "math",
    "pydantic",
    "re",
    "types",
    "typing",
    "infra.domain.results",
}


def imports(package: str) -> set[str]:
    found: set[str] = set()
    for path in sorted((DOMAIN / package).glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                found |= {alias.name for alias in node.names}
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0, path  # relative imports would hide the module
                found.add(node.module or "")
    return found


def test_the_reader_imports_only_its_allowed_modules() -> None:
    found = imports("plan")
    own = {name for name in found if name.startswith("infra.domain.plan")}
    assert found - own <= ALLOWED
    assert not {n for n in found if n.startswith(("infra.domain.catalog", "infra.domain.approval"))}


def test_the_catalogue_does_not_import_the_reader() -> None:
    assert not {n for n in imports("catalog") if n.startswith("infra.domain.plan")}


@pytest.mark.parametrize("package", ["plan", "catalog"])
def test_the_scan_sees_the_imports(package: str) -> None:
    """A miss of the scan would pass every test above."""
    assert "pydantic" in imports(package)
