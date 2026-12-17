"""The pip-audit wrapper fails on any vulnerability not covered by a valid exception
(plan Z1.1.9, P7, P7a, P8)."""

import datetime
import importlib.util
import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github" / "scripts" / "audit_deps.py"
TODAY = datetime.date(2026, 11, 11)
HASH = f"    --hash=sha256:{'1' * 64}"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("audit_deps", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["audit_deps"] = module  # dataclasses look the module up while it loads
    spec.loader.exec_module(module)
    return module


audit = _load()


def _requirements(tmp_path: Path, *pins: str) -> Path:
    lines = ["# header"]
    for pin in pins:
        lines += [f"{pin} \\", HASH, "    # via checkov"]
    path = tmp_path / "requirements.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _vuln(vuln_id: str, *aliases: str) -> dict[str, object]:
    return {"id": vuln_id, "fix_versions": [], "aliases": list(aliases), "description": "x"}


class FakePipAudit:
    """Stands in for python -m pip_audit: records the files it got, returns a report.

    By default a report also lists, without vulnerabilities, every pin of the file it
    got that the test did not mention, as the real pip-audit does; ``complete=False``
    returns the report as given, for the coverage tests (plan Z1.1.11, P8).
    """

    def __init__(
        self,
        *reports: object,
        returncode: int = 1,
        stdout: str | None = None,
        complete: bool = True,
    ) -> None:
        self.reports = list(reports)
        self.returncode = returncode
        self.stdout = stdout
        self.complete = complete
        self.files: list[str] = []
        self.argvs: list[list[str]] = []

    def __call__(self, argv: Sequence[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        argv = list(argv)
        self.argvs.append(argv)
        text = Path(argv[argv.index("-r") + 1]).read_text(encoding="utf-8")
        self.files.append(text)
        report = self.reports.pop(0) if self.reports else {"dependencies": [], "fixes": []}
        if self.complete and isinstance(report, dict):
            listed = {d.get("name") for d in report["dependencies"] if isinstance(d, dict)}
            pins = [
                (name, version)
                for name, versions in audit.read_pins(text).items()
                for version in versions
                if name not in listed
            ]
            report = {
                **report,
                "dependencies": [*report["dependencies"], *(_dep(*p) for p in pins)],
            }
        stdout = self.stdout if self.stdout is not None else json.dumps(report)
        return subprocess.CompletedProcess(argv, self.returncode, stdout, "pip-audit stderr")


def _report(*dependencies: dict[str, object]) -> dict[str, object]:
    return {"dependencies": list(dependencies), "fixes": []}


def _dep(name: str, version: str, *vulns: dict[str, object]) -> dict[str, object]:
    return {"name": name, "version": version, "vulns": list(vulns)}


def _ignores(tmp_path: Path, *entries: str) -> Path:
    path = tmp_path / "ignores.toml"
    path.write_text("\n".join(entries), encoding="utf-8")
    return path


ECDSA = """
[[ignore]]
id = "CVE-2024-23342"
package = "ecdsa"
reason = "signing only; Checkov only verifies"
reviewed = 2026-11-11
expires = 2027-05-10
"""


def _check(tmp_path: Path, fake: FakePipAudit, ignores: Path | None = None) -> int:
    requirements = _requirements(tmp_path, "asteval==1.0.10", "ecdsa==0.19.2")
    argv = ["check", str(requirements), "--ignores", str(ignores or _ignores(tmp_path))]
    return int(audit.main(argv, today=TODAY, run=fake))


# --- check ---------------------------------------------------------------------------


def test_no_vulnerability_passes(tmp_path: Path) -> None:
    fake = FakePipAudit(_report(_dep("asteval", "1.0.10")), returncode=0)
    assert _check(tmp_path, fake) == 0


def test_a_vulnerability_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    fake = FakePipAudit(_report(_dep("ecdsa", "0.19.2", _vuln("PYSEC-2026-1325"))))
    assert _check(tmp_path, fake) == 1
    out = capsys.readouterr().out
    assert "::error title=pip-audit::ecdsa 0.19.2 PYSEC-2026-1325" in out
    assert "description" not in out


@pytest.mark.parametrize(
    "vuln", [_vuln("CVE-2024-23342"), _vuln("PYSEC-2026-1325", "CVE-2024-23342")]
)
def test_a_valid_exception_covers_the_id_or_an_alias(
    tmp_path: Path, vuln: dict[str, object]
) -> None:
    fake = FakePipAudit(_report(_dep("ecdsa", "0.19.2", vuln)))
    assert _check(tmp_path, fake, _ignores(tmp_path, ECDSA)) == 0


def test_an_exception_covers_only_its_package(tmp_path: Path) -> None:
    fake = FakePipAudit(_report(_dep("asteval", "1.0.10", _vuln("CVE-2024-23342"))))
    assert _check(tmp_path, fake, _ignores(tmp_path, ECDSA)) == 1


def test_the_audit_never_passes_ignore_flags_to_pip_audit(tmp_path: Path) -> None:
    fake = FakePipAudit(_report(), returncode=0)
    _check(tmp_path, fake, _ignores(tmp_path, ECDSA))
    (argv,) = fake.argvs
    assert "--ignore-vuln" not in argv
    assert argv[:3] == [sys.executable, "-m", "pip_audit"]
    for flag in ("--require-hashes", "--disable-pip", "--progress-spinner"):
        assert flag in argv
    assert argv[argv.index("-f") + 1] == "json"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("expires", "2026-11-10"),  # expired yesterday
        ("expires", "2027-05-11"),  # 181 days after the review
        ("reason", '""'),
        ("reviewed", "2026-11-12"),  # reviewed in the future
    ],
)
def test_a_bad_exception_fails(tmp_path: Path, field: str, value: str) -> None:
    lines = [
        line if not line.startswith(f"{field} =") else f"{field} = {value}"
        for line in ECDSA.splitlines()
    ]
    fake = FakePipAudit(_report(), returncode=0)
    assert _check(tmp_path, fake, _ignores(tmp_path, *lines)) == 1


@pytest.mark.parametrize("missing", ["id", "package", "reason", "reviewed", "expires"])
def test_an_incomplete_exception_fails(tmp_path: Path, missing: str) -> None:
    lines = [line for line in ECDSA.splitlines() if not line.startswith(f"{missing} =")]
    assert _check(tmp_path, FakePipAudit(_report(), returncode=0), _ignores(tmp_path, *lines)) == 1


def test_an_unknown_key_in_an_exception_fails(tmp_path: Path) -> None:
    ignores = _ignores(tmp_path, ECDSA, 'until = "forever"')
    assert _check(tmp_path, FakePipAudit(_report(), returncode=0), ignores) == 1


def test_an_unreadable_ignores_file_fails(tmp_path: Path) -> None:
    ignores = _ignores(tmp_path, "[[ignore]\nid =")
    assert _check(tmp_path, FakePipAudit(_report(), returncode=0), ignores) == 1


def test_an_unused_exception_warns_without_failing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakePipAudit(_report(_dep("ecdsa", "0.19.2")), returncode=0)
    assert _check(tmp_path, fake, _ignores(tmp_path, ECDSA)) == 0
    assert "::warning title=pip-audit::exception CVE-2024-23342 (ecdsa) matched nothing" in (
        capsys.readouterr().out
    )


def test_an_exception_for_a_package_this_file_does_not_pin_stays_quiet(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # uv.lock has no ecdsa: its audit must not warn about the Checkov lock's exception.
    requirements = _requirements(tmp_path, "asteval==1.0.10")
    fake = FakePipAudit(_report(_dep("asteval", "1.0.10")), returncode=0)
    argv = ["check", str(requirements), "--ignores", str(_ignores(tmp_path, ECDSA))]
    assert audit.main(argv, today=TODAY, run=fake) == 0
    assert "::warning" not in capsys.readouterr().out


def test_a_skipped_dependency_fails(tmp_path: Path) -> None:
    skipped: dict[str, object] = {"name": "local-thing", "skip_reason": "could not be audited"}
    assert _check(tmp_path, FakePipAudit(_report(skipped), returncode=0)) == 1


# --- coverage and duplicates (plan Z1.1.11, P8) ---------------------------------------------


def test_a_report_without_a_pinned_package_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The acceptance test of Z1.1.11: pip-audit drops a requirement quietly, e.g. one
    # whose marker does not match the system (research F21).
    fake = FakePipAudit(_report(_dep("asteval", "1.0.10")), returncode=0, complete=False)
    assert _check(tmp_path, fake) == 1
    out = capsys.readouterr().out
    assert "pip-audit did not report ecdsa (pinned 0.19.2, reported none)" in out


def test_a_report_for_another_version_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = _report(_dep("asteval", "1.0.10"), _dep("ecdsa", "0.19.1"))
    assert _check(tmp_path, FakePipAudit(report, returncode=0, complete=False)) == 1
    assert "ecdsa (pinned 0.19.2, reported 0.19.1)" in capsys.readouterr().out


def test_a_report_with_an_unpinned_package_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = _report(_dep("asteval", "1.0.10"), _dep("ecdsa", "0.19.2"), _dep("evil", "1.0"))
    assert _check(tmp_path, FakePipAudit(report, returncode=0, complete=False)) == 1
    assert "pip-audit reported evil 1.0, which is not pinned" in capsys.readouterr().out


def test_another_version_next_to_the_pinned_one_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The pinned version is there, so nothing is missing; the extra one must still fail
    # (implementation review r1, D2).
    report = _report(_dep("asteval", "1.0.10"), _dep("ecdsa", "0.19.2"), _dep("ecdsa", "0.18.0"))
    assert _check(tmp_path, FakePipAudit(report, returncode=0, complete=False)) == 1
    assert "pip-audit reported ecdsa 0.18.0, but the file pins 0.19.2" in capsys.readouterr().out


def test_a_complete_report_passes(tmp_path: Path) -> None:
    report = _report(_dep("asteval", "1.0.10"), _dep("ECDSA", "0.19.2"))  # a name to normalize
    assert _check(tmp_path, FakePipAudit(report, returncode=0, complete=False)) == 0


def test_a_dependency_without_a_version_fails(tmp_path: Path) -> None:
    report = _report(_dep("asteval", "1.0.10"), {"name": "ecdsa", "vulns": []})
    assert _check(tmp_path, FakePipAudit(report, returncode=0, complete=False)) == 1


def test_a_vulnerability_reported_twice_counts_once_with_both_aliases(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # pip-audit keeps both copies of a PYSEC id (research F22, impl-rv Z1.1.9a D1).
    twice = _dep(
        "ecdsa",
        "0.19.2",
        _vuln("PYSEC-2026-1325", "CVE-2024-23342"),
        _vuln("PYSEC-2026-1325", "GHSA-wj6h-64fc-37mp"),
    )
    assert _check(tmp_path, FakePipAudit(_report(twice))) == 1
    out = capsys.readouterr().out
    assert out.count("FAIL ecdsa 0.19.2 PYSEC-2026-1325") == 1
    assert "1 reported, 1 not covered" in out


def test_an_exception_by_the_alias_of_either_copy_covers_the_duplicate(tmp_path: Path) -> None:
    twice = _dep(
        "ecdsa",
        "0.19.2",
        _vuln("PYSEC-2026-1325", "GHSA-wj6h-64fc-37mp"),
        _vuln("PYSEC-2026-1325", "CVE-2024-23342"),  # the exception names this alias
    )
    fake = FakePipAudit(_report(twice))
    assert _check(tmp_path, fake, _ignores(tmp_path, ECDSA)) == 0


@pytest.mark.parametrize("stdout", ["", "not json", "[]", '{"fixes": []}'])
def test_no_report_fails(tmp_path: Path, stdout: str) -> None:
    assert _check(tmp_path, FakePipAudit(returncode=1, stdout=stdout)) == 1


def test_an_unexpected_exit_code_fails(tmp_path: Path) -> None:
    assert _check(tmp_path, FakePipAudit(_report(), returncode=2)) == 1


def test_a_hung_pip_audit_fails(tmp_path: Path) -> None:
    def hung(argv: Sequence[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(list(argv), 1)

    assert _check(tmp_path, hung) == 1  # type: ignore[arg-type]


def test_untrusted_names_are_printed_through_the_allow_list(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakePipAudit(_report(_dep("evil\n::error::x", "1", _vuln("ID\n::warning::y"))))
    assert _check(tmp_path, fake) == 1
    out = capsys.readouterr().out
    assert "\n::error::x" not in out
    assert "\n::warning::y" not in out


# --- markers (P7a) ---------------------------------------------------------------------


def test_markers_are_removed_and_hashes_kept(tmp_path: Path) -> None:
    requirements = _requirements(
        tmp_path, "pywin32==312 ; sys_platform == 'win32'", "asteval==1.0.10"
    )
    fake = FakePipAudit(_report(), returncode=0)
    assert (
        audit.main(
            ["check", str(requirements), "--ignores", str(_ignores(tmp_path))],
            today=TODAY,
            run=fake,
        )
        == 0
    )
    (audited,) = fake.files
    assert "pywin32==312 \\\n" + HASH in audited
    assert "sys_platform" not in audited


def test_two_versions_of_one_name_are_audited_in_separate_files(tmp_path: Path) -> None:
    requirements = _requirements(
        tmp_path,
        "pyyaml==6.0.2 ; python_full_version < '3.15'",
        "pyyaml==6.0.3 ; python_full_version >= '3.15'",
        "asteval==1.0.10",
    )
    fake = FakePipAudit(_report(), _report(), returncode=0)
    assert (
        audit.main(
            ["check", str(requirements), "--ignores", str(_ignores(tmp_path))],
            today=TODAY,
            run=fake,
        )
        == 0
    )
    first, second = fake.files
    assert "pyyaml==6.0.2" in first and "asteval==1.0.10" in first
    assert "pyyaml==6.0.3" in second and "asteval" not in second


def test_a_line_that_is_not_a_hashed_pin_fails(tmp_path: Path) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text("-e ./local\n", encoding="utf-8")
    fake = FakePipAudit(_report(), returncode=0)
    assert (
        audit.main(
            ["check", str(path), "--ignores", str(_ignores(tmp_path))], today=TODAY, run=fake
        )
        == 1
    )
    assert fake.files == []


# --- expect-vulnerable -------------------------------------------------------------------


def _expect(tmp_path: Path, fake: FakePipAudit) -> int:
    requirements = _requirements(tmp_path, "asteval==1.0.6")
    argv = ["expect-vulnerable", str(requirements), "--package", "asteval"]
    return int(audit.main([*argv, "--id", "PYSEC-2026-3807"], today=TODAY, run=fake))


def test_expect_vulnerable_passes_when_the_id_is_reported(tmp_path: Path) -> None:
    fake = FakePipAudit(_report(_dep("asteval", "1.0.6", _vuln("PYSEC-2026-3807"))))
    assert _expect(tmp_path, fake) == 0


def test_expect_vulnerable_accepts_an_alias(tmp_path: Path) -> None:
    fake = FakePipAudit(_report(_dep("asteval", "1.0.6", _vuln("GHSA-89v8", "PYSEC-2026-3807"))))
    assert _expect(tmp_path, fake) == 0


@pytest.mark.parametrize(
    "report",
    [
        _report(_dep("asteval", "1.0.6")),  # nothing found
        _report(_dep("asteval", "1.0.6", _vuln("OTHER-1"))),  # another id
        _report(_dep("numpy", "2.5.4", _vuln("PYSEC-2026-3807"))),  # another package
    ],
)
def test_expect_vulnerable_fails_without_that_vulnerability(
    tmp_path: Path, report: dict[str, object]
) -> None:
    assert _expect(tmp_path, FakePipAudit(report)) == 1


def test_expect_vulnerable_fails_when_pip_audit_fails(tmp_path: Path) -> None:
    # A network error also exits with 1: only the report may prove the finding.
    assert _expect(tmp_path, FakePipAudit(returncode=1, stdout="")) == 1


# --- the shipped files ---------------------------------------------------------------


# Date of the latest review in .github/pip-audit-ignores.toml; move it with each new review.
SHIPPED_REVIEW = datetime.date(2026, 12, 11)


def test_the_shipped_exceptions_are_valid_today() -> None:
    ignores = audit.load_ignores(ROOT / ".github" / "pip-audit-ignores.toml", SHIPPED_REVIEW)
    assert [(ignore.vuln_id, ignore.package) for ignore in ignores] == [
        ("CVE-2024-23342", "ecdsa"),
        ("PYSEC-2026-4403", "orjson"),
        ("PYSEC-2026-4404", "orjson"),
        ("PYSEC-2026-4405", "orjson"),
        ("PYSEC-2026-4406", "orjson"),
    ]


def test_the_proof_fixture_pins_the_vulnerable_asteval() -> None:
    text = (ROOT / "tests" / "fixtures" / "audit" / "vulnerable.requirements.txt").read_text(
        encoding="utf-8"
    )
    assert "asteval==1.0.6 \\" in text
    assert text.count("--hash=sha256:") == 2
