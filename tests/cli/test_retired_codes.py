"""A retired code never comes back (ADR-010; plan Z1.1.13, P5, proof 2).

Reads the installed package, not src/: the test image has the wheel in a venv and no
src/ (research Z1.1.13, F9), and a stale .pyc under src/ still holds old codes (F10).
"""

import re
from pathlib import Path

import infra

INDEX = Path(__file__).resolve().parents[2] / "docs" / "codes.md"
RETIRED_HEADING = "## Retired codes and values"
CODE = re.compile(r"\b[A-Z]+-[A-Z]+-\d{3}\b")
ROW = re.compile(r"^\| `([^`]+)` \|", re.MULTILINE)
MIN_PACKAGE_FILES = 20  # the package has more; zero would make every check pass


def _sections(text: str) -> tuple[str, str]:
    """(everything but the register, the register)."""
    before, found, after = text.partition(RETIRED_HEADING)
    assert found, f"{INDEX} has no section {RETIRED_HEADING!r}"
    register, nxt, rest = after.partition("\n## ")
    return before + nxt + rest, register


def retired() -> list[str]:
    entries = ROW.findall(_sections(INDEX.read_text(encoding="utf-8"))[1])
    assert entries, "the register of retired codes is empty"
    return entries


def documented_codes() -> set[str]:
    rows = ROW.findall(_sections(INDEX.read_text(encoding="utf-8"))[0])
    return {row for row in rows if CODE.fullmatch(row)}


def package_files(root: Path | None = None) -> list[Path]:
    base = root if root is not None else Path(infra.__file__).parent
    return sorted(p for p in base.rglob("*.py") if "__pycache__" not in p.parts)


def _pattern(entry: str) -> re.Pattern[str]:
    if CODE.fullmatch(entry):
        return re.compile(rf"\b{re.escape(entry)}\b")
    # A value such as a doctor status appears in code as a string literal.
    return re.compile(rf"""["']{re.escape(entry)}["']""")


def find_retired(files: list[Path], entries: list[str]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for path in files:
        text = path.read_text(encoding="utf-8")
        found.extend((path.name, entry) for entry in entries if _pattern(entry).search(text))
    return found


def test_the_register_lists_the_known_retired_entries() -> None:
    assert {"TOOL-LAUNCH-001", "not_runnable"} <= set(retired())


def test_no_retired_code_is_back() -> None:
    files = package_files()
    assert len(files) >= MIN_PACKAGE_FILES, files
    assert find_retired(files, retired()) == []


def test_a_retired_code_in_the_package_is_found(tmp_path: Path) -> None:
    package = tmp_path / "infra"
    (package / "tools").mkdir(parents=True)
    (package / "tools" / "doctor.py").write_text(
        '# was TOOL-LAUNCH-001\nSTATUS = "not_runnable"\n', encoding="utf-8", newline="\n"
    )
    (package / "tools" / "other.py").write_text(
        "NAME = not_runnable_yet = 1  # TOOL-LAUNCH-0012\n", encoding="utf-8", newline="\n"
    )
    stale = package / "tools" / "__pycache__"
    stale.mkdir()
    (stale / "old.py").write_text("# TOOL-LAUNCH-001\n", encoding="utf-8", newline="\n")
    found = find_retired(package_files(package), ["TOOL-LAUNCH-001", "not_runnable"])
    assert found == [("doctor.py", "TOOL-LAUNCH-001"), ("doctor.py", "not_runnable")]


def test_the_package_uses_exactly_the_documented_codes() -> None:
    used = {code for path in package_files() for code in CODE.findall(path.read_text("utf-8"))}
    assert used == documented_codes()


def test_a_retired_code_is_not_also_documented_as_active() -> None:
    assert documented_codes().isdisjoint(retired())
