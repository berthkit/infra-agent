"""The public pages: English, without private references, with links and headings that exist.

The repository is public and the plans behind it are not, so a page must stand on its own.
The test image has docs/, docker/ and tests/ only (no src/, README.md or .github/): there the
missing files and the links to them are skipped; with a full tree README.md is required.
Samples of other languages in tests/**/*.py are data of the tests and are not read here.
"""

import re
import shutil
import subprocess
import sys
from functools import cache
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FULL = (ROOT / "README.md").is_file() and (ROOT / "src").is_dir()
SKIPPED = {".venv", ".git", "node_modules", ".pytest_cache"}
PRIVATE_FILES = {".git", ".env", ".coverage"}  # never in the repository
# The Polish texts of the readiness report: data of the product, chosen by `meta.language`.
POLISH_FILE = "src/infra/report/texts.pl.yaml"
POLISH = re.compile(r"[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ„]")
WORDS = re.compile(
    r"\b(albo|bez|czy|decyzja|dla|etap|etapu|gdy|jak|jest|jako|każdy|klienta|klient|które|który"
    r"|kroki|lub|nie|nigdy|oraz|plik|pliku|przez|przy|się|sie|tak|tego|tylko|uwaga|warunek"
    r"|wiersz|więc|wpis|wpisu|zadanie|zawsze|zgoda|zob|żeby)\b",
    re.IGNORECASE,
)
TASK = re.compile(r"\bZ\d+\.\d+")
# Other labels of the private plans: milestones, decisions and rounds of reviews.
LABEL = re.compile(r"\bM[D\d]\.(?:\d|PoC)|\bplan P\d|\breview r\d|\bdecision of 20\d\d")
DECISION = re.compile(r"\bADR-\d{3}\b")
LINK = re.compile(r"\]\(([^)\s]+)\)")
# A link the rule below cannot follow: with a title, by a reference, or in HTML.
OTHER_LINK = re.compile(r"\]\([^)\s]+\s[^)]*\)|^\[[^\]]+\]: |\]\[|<a\s", re.MULTILINE)
HEADING = re.compile(r"^#+ (.+)$", re.MULTILINE)
# README.md is also the page of the package on PyPI, where a relative link leads nowhere.
BLOB = "https://github.com/berthkit/infra-agent/blob/main/"
FENCE = re.compile(r"^ *```.*?^ *```$", re.MULTILINE | re.DOTALL)
CODE = re.compile(r"`[^`\n]*`")
EXAMPLE = "tests/fixtures/tenancy/valid/s3"
# Headings that messages of the CLI tell the user to read.
CITED = {
    "README.md": ["Requirements"],
    "docs/formats/client.md": ["AWS profile"],
    "docs/formats/spec.md": ["Resource names", "References"],
}


def pages() -> list[str]:
    """Every page, and the README.md that infra init writes for a client."""
    found = [p.relative_to(ROOT) for glob in ("*.md", "README.md.golden") for p in ROOT.rglob(glob)]
    return sorted(p.as_posix() for p in found if not SKIPPED & set(p.parts))


def texts() -> list[str]:
    """The text files a visitor reads besides the pages: code, workflows, the image."""
    places = [ROOT / "src", ROOT / ".github", ROOT / "docker"]
    suffixes = {".py", ".yaml", ".yml", ".toml", ".sh", ".txt", ".lock", ".j2", ".css", ""}
    found = [p for place in places for p in place.rglob("*") if p.is_file()]
    found += [p for p in ROOT.glob("*") if p.is_file() and p.name not in PRIVATE_FILES]
    return sorted(
        p.relative_to(ROOT).as_posix()
        for p in found
        if p.suffix in suffixes and "__pycache__" not in p.parts
    )


@cache
def read(page: str) -> str:
    return (ROOT / page).read_text(encoding="utf-8")


def prose(text: str) -> str:
    return CODE.sub("``", FENCE.sub("", text))


def polish(text: str) -> list[str]:
    return POLISH.findall(text) + WORDS.findall(prose(text))


def private(text: str, *, decisions: bool = True) -> list[str]:
    labels = DECISION.findall(prose(text)) if decisions else []
    return TASK.findall(text) + LABEL.findall(prose(text)) + labels


def slug(heading: str) -> str:
    """The anchor GitHub makes: lower case, punctuation dropped, spaces as hyphens."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def slugs(text: str) -> set[str]:
    return {slug(heading) for heading in HEADING.findall(FENCE.sub("", text))}


def broken(page: str, text: str) -> list[str]:
    """Links of ``page`` inside this repository to a file or a heading that does not exist."""
    found: list[str] = OTHER_LINK.findall(prose(text))
    for link in LINK.findall(FENCE.sub("", text)):
        if re.match(r"[a-z]+:", link) and not link.startswith(BLOB):
            continue
        name, _, anchor = link.removeprefix(BLOB).partition("#")
        start = ROOT if link.startswith(BLOB) else (ROOT / page).parent
        target = start / name if name else ROOT / page
        if name and not target.exists():
            if FULL:
                found.append(link)
        elif anchor and anchor not in slugs(text if not name else target.read_text("utf-8")):
            found.append(link)
    return found


def test_the_pages_are_found() -> None:
    assert "docs/codes.md" in pages() and "docker/README.md" in pages()
    if not FULL:
        pytest.skip("the test image has no README.md and no src/")
    assert {"README.md", "SECURITY.md", "CONTRIBUTING.md", "docs/design.md"} <= set(pages())
    assert "src/infra/cli/main.py" in texts() and ".github/workflows/ci.yml" in texts()


def test_the_pages_are_in_english() -> None:
    assert {page: found for page in pages() if (found := polish(read(page)))} == {}
    # Exactly one file may be in Polish, and no other name, place or language.
    assert [f for f in texts() if polish(read(f))] == ([POLISH_FILE] if FULL else [])


def test_the_pages_have_no_private_references() -> None:
    found = {p: private(read(p), decisions=p != "docs/design.md") for p in pages()}
    assert {page: refs for page, refs in found.items() if refs} == {}


def test_what_a_client_gets_has_no_private_references() -> None:
    """The files infra writes in a client's repository and the JSON schemas, as the goldens."""
    golden = ROOT / "tests" / "golden"
    places = ["init/*", "blueprints/**/*.yaml", "names_lock/*", "stage_file/*"]
    places += ["yaml_output/*", "*.schema.json"]
    files = [p for place in places for p in sorted(golden.glob(place))]
    assert {p.parent.name for p in files} >= {
        "init",
        "names_lock",
        "stage_file",
        "yaml_output",
        "golden",
    }
    labels = (TASK, DECISION, LABEL)
    texts = {p.name: p.read_text(encoding="utf-8") for p in files}
    assert [name for name, text in texts.items() if any(r.search(text) for r in labels)] == []


def test_every_relative_link_leads_to_a_heading_that_exists() -> None:
    assert {page: bad for page in pages() if (bad := broken(page, read(page)))} == {}


def test_the_readme_works_on_pypi() -> None:
    if not FULL:
        pytest.skip("the test image has no README.md")
    links = LINK.findall(FENCE.sub("", read("README.md")))
    assert [link for link in links if not link.startswith(("https://", "#"))] == []
    assert len([link for link in links if link.startswith(BLOB)]) >= 8


def test_the_headings_cited_by_the_cli_exist() -> None:
    for page, headings in CITED.items():
        if (ROOT / page).is_file():
            assert {slug(heading) for heading in headings} <= slugs(read(page)), page


def test_the_license_is_named_once() -> None:
    # No license yet: only the notice of the rights in README.md speaks of a future one.
    files = [*pages(), "pyproject.toml"]
    found = [f for f in files for _ in re.findall(r"open[- ]source", read(f), re.IGNORECASE)]
    assert found == (["README.md"] if FULL else [])
    assert [f for f in files if "apache" in read(f).lower()] == []


def test_the_rules_hit_and_miss() -> None:
    assert polish("Zażółć") and polish("To jest tekst") and polish("x „y”")
    assert polish("Plik w repozytorium klienta, edytuje go czlowiek.")
    assert polish("The stage `nie` is fine.\n\n```text\njest\n```\n") == []
    assert private("see Z1.2.3") and private("see ADR-017") and private("`Z1.2`")
    assert private("in M2.8") and private("in MD.6") and private("plan P7") and private("review r1")
    assert private("`ADR-017` and Zone 1.2, `M2.8`, an M4 Mac") == []
    sample = "# One\n\n## What `x-y` does, now\n\n[a](#one) [b](#what-x-y-does-now)\n"
    assert broken("docs/codes.md", sample) == []
    assert broken("docs/codes.md", sample + "[c](#two)") == ["#two"]
    assert broken("docs/codes.md", "[d](catalog.md#structure) [e](https://example.com/#x)") == []
    assert broken("README.md", f"[f]({BLOB}docs/catalog.md#structure)") == []
    assert broken("README.md", f"[g]({BLOB}docs/catalog.md#nothing)") != []
    for odd in ('[a](catalog.md "t")', "[a][b]", "[b]: catalog.md", '<a href="x">'):
        assert broken("docs/codes.md", odd) != [], odd
    if FULL:
        assert broken("docs/codes.md", "[f](missing.md)") == ["missing.md"]


@pytest.mark.skipif(not FULL, reason="the test image has no README.md")
def test_the_first_run_of_the_readme_works(tmp_path: Path) -> None:
    """The commands of "First run", from the directory the page changes to."""
    section = read("README.md").split("## First run", 1)[1].split("\n## ", 1)[0]
    _, block = re.findall(r"```bash\n(.*?)```", section, re.DOTALL)  # after the clone
    lines = block.splitlines()
    assert lines[:3] == ["uv sync --locked", f"cp -r {EXAMPLE} ../demo", "cd ../demo"]
    demo = tmp_path / "demo"
    shutil.copytree(ROOT / EXAMPLE, demo)
    assert len(lines) == 5
    for line in lines[3:]:
        start = "uv run --locked --project ../infra-agent infra "
        assert line.startswith(start), line
        args = [sys.executable, "-m", "infra", *line.removeprefix(start).split()]
        run = subprocess.run(args, cwd=demo, capture_output=True, encoding="utf-8", timeout=120)  # noqa: S603
        assert (run.returncode, run.stderr) == (0, ""), line
        assert run.stdout
