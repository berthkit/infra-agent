"""The Grype gate fails on fixable high and critical findings without a valid exception
(plan Z1.1.14, P1-P3). The reports are cut from real Grype 0.121.3 scans
(tests/fixtures/grype/README.md)."""

import copy
import datetime
import getpass
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github" / "scripts" / "grype_gate.py"
FIXTURES = ROOT / "tests" / "fixtures" / "grype"
IGNORES = ROOT / ".github" / "grype-ignores.toml"
TODAY = datetime.date(2026, 11, 12)
ZLIB = "1:1.3.dfsg+really1.3.1-1+b1"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("grype_gate", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["grype_gate"] = module  # dataclasses look the module up while it loads
    spec.loader.exec_module(module)
    return module


gate = _load()


def _report(name: str) -> dict[str, Any]:
    data = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _write(tmp_path: Path, report: dict[str, Any], name: str = "report.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def _ignores(tmp_path: Path, *entries: dict[str, Any]) -> Path:
    lines: list[str] = []
    for entry in entries:
        lines.append("[[ignore]]")
        for key, value in entry.items():
            text = value.isoformat() if isinstance(value, datetime.date) else json.dumps(value)
            lines.append(f"{key} = {text}")
    path = tmp_path / "ignores.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _entry(vuln_id: str, package: str, path: str, **changes: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": vuln_id,
        "package": package,
        "path": path,
        "reason": "no fixed release yet (test)",
        "reviewed": TODAY,
        "expires": TODAY + datetime.timedelta(days=30),
    }
    entry.update(changes)
    return entry


BASE_FINDINGS = [
    ("CVE-2026-63073", "openssl", "/usr/bin/openssl"),
    ("CVE-2026-18798", "openssl", "/usr/bin/openssl"),
    ("CVE-2026-76844", "zlib1g", "/var/lib/dpkg/status"),
    ("CVE-2026-85091", "zlib1g", "/var/lib/dpkg/status"),
    ("CVE-2026-119170", "python", "/usr/local/bin/python3.14"),
]


def _all_base(tmp_path: Path, **changes: Any) -> Path:
    return _ignores(tmp_path, *(_entry(*finding, **changes) for finding in BASE_FINDINGS))


def _run(
    tmp_path: Path, report: dict[str, Any], ignores: Path | None = None
) -> tuple[int, list[str]]:
    empty = _ignores(tmp_path) if ignores is None else ignores
    code, lines = gate.check(_write(tmp_path, report), empty, TODAY)
    assert isinstance(code, int)
    return code, lines


# --- compatibility with Grype's own --only-fixed --fail-on high (review r1, U6) ---------


def _table_keys(name: str) -> set[tuple[str, str, str]]:
    lines = (FIXTURES / f"{name}.table.txt").read_text(encoding="utf-8").splitlines()
    keys = set()
    for line in lines[1:]:
        cells = line.split()
        vuln_id = next(c for c in cells if c.startswith(("CVE-", "GHSA-", "GO-")))
        severity = cells[cells.index(vuln_id) + 1]
        if severity in {"High", "Critical"}:
            keys.add((cells[0], cells[1], vuln_id))
    return keys


@pytest.mark.parametrize("name", ["base-image", "binaries"])
def test_the_gate_counts_what_grype_fails_on(name: str) -> None:
    # findings(), not check(): a dir: scan is not an image and check() rejects it (U11).
    matches = gate.parse_matches(_report(name))
    found = {(m.package, m.version, m.vuln_id) for m in gate.findings(matches)}
    assert found == _table_keys(name)
    assert found  # the fixtures hold findings at all


def test_an_empty_fix_state_is_unknown_as_grype_reads_it() -> None:
    matches = gate.parse_matches(_report("base-image"))
    empty = [m for m in matches if m.fix_state == ""]
    assert {m.package for m in empty} == {"gzip"}
    assert not set(empty) & set(gate.findings(matches))


# --- hit and no hit ------------------------------------------------------------------


def test_an_uncovered_finding_fails(tmp_path: Path) -> None:
    code, lines = _run(tmp_path, _report("base-image"))
    assert code == 1
    assert any("CVE-2026-76844 in zlib1g" in line for line in lines)
    assert all(line.startswith("grype-gate:") for line in lines)


def test_every_finding_covered_passes(tmp_path: Path) -> None:
    code, lines = _run(tmp_path, _report("base-image"), _all_base(tmp_path))
    assert code == 0, lines


@pytest.mark.parametrize(
    "field, value",
    [("path", "/usr/lib/other"), ("package", "zlib"), ("id", "CVE-2026-00000")],
)
def test_an_exception_covers_only_its_id_package_and_path(
    tmp_path: Path, field: str, value: str
) -> None:
    entries = [_entry(*finding) for finding in BASE_FINDINGS]
    entries[2][field] = value  # the zlib1g CVE-2026-76844 entry
    code, lines = _run(tmp_path, _report("base-image"), _ignores(tmp_path, *entries))
    assert code == 1
    assert any("CVE-2026-76844 in zlib1g" in line for line in lines)
    assert any("matches nothing" in line for line in lines)


def test_an_alias_covers_the_finding(tmp_path: Path) -> None:
    report = _report("binaries")
    report["source"] = {"type": "image"}
    report["distro"] = {"name": "debian", "version": "13.7"}
    brotli = next(m for m in gate.parse_matches(report) if m.vuln_id == "GO-2026-6888")
    entries = [
        _entry(m.aliases[0] if m.vuln_id == "GO-2026-6888" else m.vuln_id, m.package, m.paths[0])
        for m in gate.findings(gate.parse_matches(report))
    ]
    assert brotli.aliases
    code, lines = _run(tmp_path, report, _ignores(tmp_path, *entries))
    assert code == 0, lines


def test_medium_and_unfixed_findings_do_not_count(tmp_path: Path) -> None:
    matches = gate.parse_matches(_report("base-image"))
    counted = gate.findings(matches)
    assert {m.severity for m in counted} <= {"High", "Critical"}
    assert {m.fix_state for m in counted} == {"fixed"}
    states = {m.fix_state for m in matches}
    assert {"wont-fix", "not-fixed", ""} <= states  # present, and not counted


def test_an_image_without_findings_passes(tmp_path: Path) -> None:
    report = _report("base-image")
    report["matches"] = [m for m in report["matches"] if m["vulnerability"]["severity"] == "Low"]
    code, lines = _run(tmp_path, report)
    assert code == 0, lines


# --- the scan itself (U4, U5, U7, U11) -------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r.__setitem__("source", {"type": "directory", "target": "bins"}),
        lambda r: r.__setitem__("distro", {"name": "alpine", "version": "3.22"}),
        lambda r: r.__setitem__("distro", {"name": "debian", "version": "12.11"}),
        lambda r: r.pop("distro"),
        lambda r: r.__setitem__("ignoredMatches", [{"anything": 1}]),
        lambda r: r["matches"][0]["vulnerability"].__setitem__("severity", "HIGH"),
        lambda r: r["matches"][0]["vulnerability"]["fix"].__setitem__("state", "fixed-later"),
    ],
    ids=["dir", "alpine", "debian-12", "no-distro", "ignored", "severity", "state"],
)
def test_an_untrustworthy_scan_fails(tmp_path: Path, change: Any) -> None:
    report = copy.deepcopy(_report("base-image"))
    change(report)
    code, lines = _run(tmp_path, report, _all_base(tmp_path))
    assert code == 1, lines


def test_missing_ignored_matches_counts_as_none(tmp_path: Path) -> None:
    report = _report("base-image")
    assert "ignoredMatches" not in report  # Grype omits the key when empty
    report["ignoredMatches"] = []
    assert _run(tmp_path, report, _all_base(tmp_path))[0] == 0


@pytest.mark.parametrize(
    "content", ["", "not json", "[]", '{"matches": 1}', '{"matches": [{"artifact": {}}]}']
)
def test_a_broken_report_fails(tmp_path: Path, content: str) -> None:
    path = tmp_path / "report.json"
    path.write_text(content, encoding="utf-8")
    code, lines = gate.check(path, _ignores(tmp_path), TODAY)
    assert code == 1
    assert lines[0].startswith("grype-gate: error:")


def test_a_missing_report_fails(tmp_path: Path) -> None:
    code, _ = gate.check(tmp_path / "absent.json", _ignores(tmp_path), TODAY)
    assert code == 1


# --- exceptions (P2) ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"expires": TODAY - datetime.timedelta(days=1)}, "expired"),
        ({"reviewed": TODAY + datetime.timedelta(days=1)}, "in the future"),
        ({"expires": TODAY + datetime.timedelta(days=31)}, "more than 30 days"),
        ({"reason": " "}, "non-empty"),
        ({"reviewed": "2026-11-12"}, "must be dates"),
    ],
)
def test_an_invalid_exception_fails(tmp_path: Path, changes: dict[str, Any], message: str) -> None:
    ignores = _ignores(tmp_path, _entry(*BASE_FINDINGS[2], **changes))
    code, lines = _run(tmp_path, _report("base-image"), ignores)
    assert code == 1
    assert message in lines[0]


@pytest.mark.parametrize("key", ["path", "expires"])
def test_an_exception_needs_every_key(tmp_path: Path, key: str) -> None:
    entry = _entry(*BASE_FINDINGS[2])
    del entry[key]
    code, lines = _run(tmp_path, _report("base-image"), _ignores(tmp_path, entry))
    assert code == 1
    assert "needs exactly" in lines[0]


def test_an_extra_key_fails(tmp_path: Path) -> None:
    entry = _entry(*BASE_FINDINGS[2], version=ZLIB)
    code, lines = _run(tmp_path, _report("base-image"), _ignores(tmp_path, entry))
    assert code == 1
    assert "needs exactly" in lines[0]


def test_the_repository_exceptions_are_valid() -> None:
    # Judged on their review day, so the test does not depend on today's date.
    text = IGNORES.read_text(encoding="utf-8")
    reviewed = [datetime.date.fromisoformat(d) for d in re.findall(r"reviewed = (\S+)", text)]
    for day in reviewed or [TODAY]:
        ignores, expired, problems = gate.load_ignores(IGNORES, day)
        assert problems == []
        assert expired == []
    assert len(ignores) == len(reviewed)


def test_every_invalid_exception_is_listed_and_the_report_still_judged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Review r1 of the code: all exceptions expire on one day, and then the review needs
    # every problem and the whole table, not only the first expired entry.
    summary_file = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))
    later = TODAY + datetime.timedelta(days=31)
    code, lines = gate.check(_write(tmp_path, _report("base-image")), _all_base(tmp_path), later)
    assert code == 1
    expired = [line for line in lines if "expired on" in line]
    assert len(expired) == len(BASE_FINDINGS)
    assert any("CVE-2026-76844 in zlib1g" in line for line in lines)  # now uncovered
    text = summary_file.read_text(encoding="utf-8")
    assert "| zlib1g |" in text
    assert "## grype: every match" in text


# --- an expired exception in the summary (plan Z1.1.15, P5; plan review r1, U4) ---------


def _summary_row(text: str, vuln_id: str) -> str:
    table = text.split("## grype: every match")[0]
    [row] = [line for line in table.splitlines() if f"| {vuln_id} |" in line]
    return row


def test_an_expired_exception_shows_its_date_but_covers_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary_file = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))
    day = TODAY - datetime.timedelta(days=1)
    entries = [
        _entry(*f, reviewed=day - datetime.timedelta(days=5), expires=day)
        if f[0] == "CVE-2026-76844"
        else _entry(*f)
        for f in BASE_FINDINGS
    ]
    code, lines = _run(tmp_path, _report("base-image"), _ignores(tmp_path, *entries))
    assert code == 1
    assert any("exception 3 (CVE-2026-76844): expired on" in line for line in lines)
    # Still an uncovered finding on stdout, not hidden by the expired exception.
    assert any("CVE-2026-76844 in zlib1g" in line and "fixed in" in line for line in lines)
    assert not any("matches nothing" in line for line in lines)
    assert lines[-1].endswith(f"{len(BASE_FINDINGS) - 1} exception(s)")
    text = summary_file.read_text(encoding="utf-8")
    assert _summary_row(text, "CVE-2026-76844").endswith(f"| expired {day} |")
    assert _summary_row(text, "CVE-2026-85091").endswith(
        f"| until {TODAY + datetime.timedelta(days=30)} |"
    )


def test_a_valid_exception_wins_over_an_expired_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary_file = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))
    day = TODAY - datetime.timedelta(days=1)
    entries = [
        _entry(*BASE_FINDINGS[2], reviewed=day - datetime.timedelta(days=5), expires=day),
        *(_entry(*f) for f in BASE_FINDINGS),
    ]
    code, lines = _run(tmp_path, _report("base-image"), _ignores(tmp_path, *entries))
    assert code == 1  # the expired entry itself is still an error
    assert not any("CVE-2026-76844 in zlib1g" in line for line in lines)  # covered
    text = summary_file.read_text(encoding="utf-8")
    assert "| until " in _summary_row(text, "CVE-2026-76844")


def test_only_an_otherwise_valid_exception_counts_as_expired(tmp_path: Path) -> None:
    long_ago = TODAY - datetime.timedelta(days=60)
    path = _ignores(
        tmp_path,
        _entry(*BASE_FINDINGS[2], reviewed=long_ago, expires=long_ago),
        _entry(
            *BASE_FINDINGS[3], reviewed=long_ago, expires=long_ago + datetime.timedelta(days=31)
        ),
        _entry(*BASE_FINDINGS[4]),
    )
    ignores, expired, problems = gate.load_ignores(path, TODAY)
    assert [i.vuln_id for i in ignores] == ["CVE-2026-119170"]
    assert [i.vuln_id for i in expired] == ["CVE-2026-76844"]
    assert len(problems) == 2
    assert "expired on" in problems[0]
    assert "more than 30 days" in problems[1]


def test_an_unreadable_exceptions_file_still_judges_the_report(tmp_path: Path) -> None:
    broken = tmp_path / "ignores.toml"
    broken.write_text("[[ignore]\n", encoding="utf-8")
    code, lines = gate.check(_write(tmp_path, _report("base-image")), broken, TODAY)
    assert code == 1
    assert lines[0].startswith("grype-gate: error: cannot read")
    assert any("CVE-2026-76844 in zlib1g" in line for line in lines)


def test_an_exception_for_an_uncounted_finding_warns(tmp_path: Path) -> None:
    # zlib1g CVE-2026-27171 is Medium: the gate does not count it, so its exception is stale.
    entries = [
        *(_entry(*f) for f in BASE_FINDINGS),
        _entry("CVE-2026-27171", "zlib1g", "/var/lib/dpkg/status"),
    ]
    code, lines = _run(tmp_path, _report("base-image"), _ignores(tmp_path, *entries))
    assert code == 0, lines
    assert any("CVE-2026-27171" in line and "matches nothing" in line for line in lines)


# --- the summary and stdout (P3, U3, U10) ---------------------------------------------------


def test_paths_and_debian_versions_stay_readable() -> None:
    assert gate.safe("/usr/local/bin/tofu") == "/usr/local/bin/tofu"
    assert gate.safe(ZLIB) == ZLIB
    assert gate.safe("1.2.3~rc1") == "1.2.3~rc1"


@pytest.mark.parametrize("text", ["a|b", "a`b", "<b>", "[x](y)", "a b", "a\nb", "a\rb"])
def test_markdown_and_line_breaks_are_replaced(text: str) -> None:
    assert re.fullmatch(r"[A-Za-z0-9._:/+~?-]+", gate.safe(text))


def test_report_text_never_starts_a_line(tmp_path: Path) -> None:
    report = copy.deepcopy(_report("base-image"))
    for match in report["matches"]:
        match["artifact"]["name"] = "::error::injected\n::warning::x"
    code, lines = _run(tmp_path, report)
    assert code == 1
    assert all(line.startswith("grype-gate:") for line in lines)
    # Workflow commands only act at the start of a line; report text is never there.
    assert not any("\n" in line or "\r" in line for line in lines)


def test_the_summary_lists_findings_and_every_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary_file = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))
    report = copy.deepcopy(_report("base-image"))
    report["matches"][0]["artifact"]["version"] = "1.0|`x`"
    code, _ = _run(tmp_path, report, _all_base(tmp_path))
    text = summary_file.read_text(encoding="utf-8")
    assert "Scan: image, debian 13.7." in text
    assert "| /var/lib/dpkg/status, /usr/share/doc/zlib1g/copyright | zlib1g | " + ZLIB in text
    assert f"until {TODAY + datetime.timedelta(days=30)}" in text
    assert "## grype: every match" in text
    assert text.count("\n| ") >= len(report["matches"]) + 2
    assert "1.0?" in text and "`" not in text.split("## grype: every match")[1]
    assert code == 0


# --- the fixtures carry nothing from the author's host (U12) -----------------------------


def test_the_fixtures_hold_no_home_paths_or_user_names() -> None:
    user = getpass.getuser().lower()
    for path in FIXTURES.iterdir():
        text = path.read_text(encoding="utf-8")
        for marker in ("C:/Users/", "C:\\\\Users\\\\", "C:\\Users\\", "/home/", "/Users/"):
            assert marker not in text, (path.name, marker)
        assert not user or user not in text.lower(), path.name


# --- the command line ---------------------------------------------------------------------


def test_the_script_runs_on_its_own(tmp_path: Path) -> None:
    report = _write(tmp_path, _report("base-image"))
    # Not the repository file, and dated from the day the script runs: it uses the real
    # date, so fixed dates would expire under it (review r1 of the code, blocking).
    today = datetime.datetime.now(datetime.UTC).date()
    entry = _entry(*BASE_FINDINGS[2], reviewed=today, expires=today + datetime.timedelta(days=30))
    covers_zlib = _ignores(tmp_path, entry)
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-I", str(SCRIPT), "check", str(report), "--ignores", str(covers_zlib)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
        cwd=ROOT,
    )
    assert proc.returncode == 1  # the other findings have no exception
    assert "CVE-2026-85091 in zlib1g" in proc.stdout
    assert "CVE-2026-76844 in zlib1g" not in proc.stdout


def test_the_docs_say_the_report_survives_bad_exceptions() -> None:
    # Plan Z1.1.15, P5 (impl-rv Z1.1.14, r2, D2): the page names what the summary shows.
    text = (ROOT / "docs" / "tools-lock.md").read_text(encoding="utf-8")
    section = text.split("### Image vulnerability scan")[1].split("\n## ")[0]
    assert "also when the file of exceptions has wrong or expired entries" in section
    for state in ("`until <date>`", "`expired <date>`", "`none`"):
        assert state in section
