"""``infra readiness render`` through ``main`` and as a process (plan Z2.7b.2a, part c)."""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from infra.cli.main import main

TESTS = Path(__file__).resolve().parents[1]
TEXT = (TESTS / "fixtures" / "readiness" / "synthetic.yaml").read_text(encoding="utf-8")
GOLDEN = (TESTS / "golden" / "readiness" / "synthetic.html").read_bytes()
POLISH = (TESTS / "golden" / "readiness" / "synthetic.pl.html").read_bytes()


@pytest.fixture
def source(tmp_path: Path) -> Path:
    path = tmp_path / "customer-name" / "acme.yaml"
    path.parent.mkdir()
    path.write_text(TEXT, encoding="utf-8", newline="\n")
    return path


def test_the_report_and_its_data(source: Path, capsys: pytest.CaptureFixture[str]) -> None:
    result = source.with_suffix(".html")
    assert main(["readiness", "render", str(source), "--json"]) == 0
    html = result.read_bytes()
    # Nothing of the place: neither the name of the file nor its directory.
    assert html == GOLDEN and b"acme" not in html and b"customer-name" not in html
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["data"] == {
        "path": result.as_posix(),
        "sha256": hashlib.sha256(html).hexdigest(),
        "analysis": "absent",
        "verdict": "feasible_with_changes",
        "rated": 5,
        "not_rated": 1,
        "outside": 1,
        "protection_not_applicable": 0,
        "resources": 19,
        "unassessed_resources": 10,
        "switches_unread": 2,
        "switches_without_effect": 2,
        "switches_not_assessed": 1,
        "switches_blocking_condition": 0,
        "not_compared": 5,
        "conditions_unknown": 1,
        "conditions_not_met": 1,
    }
    assert main(["readiness", "render", str(source)]) == 0  # replaces its own report
    out, err = capsys.readouterr()
    assert "confidential" in out and "Do not commit it" in out and err == ""
    assert "feasible_with_changes: 5 rows rated, 1 not rated, 1 outside infra; 10 of 19" in out
    line = "settings: 2 not read, 2 without an assessed effect, 1 in an unknown state, 0 with a "
    assert line + "condition that blocks; 5 rows not compared\n" in out
    assert "conditions: 1 not known, 1 not met\n" in out


@pytest.mark.parametrize(
    ("old", "new", "code"),
    [
        ('"Made-up page"', '"AKIA' + 'IOSFODNN7EXAMPLE"', "READINESS-SECRET-002"),
        ('value: "partial"', 'value: "full"', "READINESS-EQUIVALENT-001"),
        ('language: "en"', 'language: "de"', "INPUT-SCHEMA-001"),
        ("scope:\n", "scope: [\n", "INPUT-YAML-001"),
    ],
)
def test_a_file_with_a_finding_gives_no_report(
    source: Path, capsys: pytest.CaptureFixture[str], old: str, new: str, code: str
) -> None:
    source.write_text(TEXT.replace(old, new, 1), encoding="utf-8")
    assert main(["readiness", "render", str(source), "--json"]) == 1
    envelope = json.loads(capsys.readouterr().out)
    assert code in {found["code"] for found in envelope["findings"]}
    assert {found["location"]["path"] for found in envelope["findings"]} == {"acme.yaml"}
    assert envelope["data"] is None and list(source.parent.iterdir()) == [source]


def test_a_polish_report_has_the_same_data(
    source: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source.write_text(TEXT.replace('language: "en"', 'language: "pl"'), encoding="utf-8")
    assert main(["readiness", "render", str(source), "--json"]) == 0
    assert source.with_suffix(".html").read_bytes() == POLISH
    data = json.loads(capsys.readouterr().out)["data"]
    assert (data["verdict"], data["rated"]) == ("feasible_with_changes", 5)  # not translated


def test_a_file_of_someone_else_is_kept(source: Path, capsys: pytest.CaptureFixture[str]) -> None:
    other = source.with_suffix(".html")
    other.write_bytes(b"notes")
    assert main(["readiness", "render", str(source)]) == 1
    assert "READINESS-WRITE-001" in capsys.readouterr().err and other.read_bytes() == b"notes"


@pytest.mark.parametrize("name", ["acme.yml", "acme.html", "acme", ".yaml"])
def test_only_a_yaml_file_is_read(
    source: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    source.rename(source.with_name(name))
    assert main(["readiness", "render", str(source.with_name(name))]) == 1
    assert "CLI-USAGE-001" in capsys.readouterr().err
    assert [path.name for path in source.parent.iterdir()] == [name]


@pytest.mark.parametrize("seed", ["1", "2"])
def test_every_process_gives_the_same_bytes(source: Path, seed: str) -> None:
    command = [sys.executable, "-m", "infra", "readiness", "render", source.name]
    environment = {**os.environ, "PYTHONHASHSEED": seed}
    run = subprocess.run(  # noqa: S603
        command, cwd=source.parent, env=environment, capture_output=True, timeout=120
    )
    assert (run.returncode, run.stderr) == (0, b"")
    assert run.stdout.startswith(b"report acme.html\n")
    assert source.with_suffix(".html").read_bytes() == GOLDEN


ANALYSIS = (TESTS / "fixtures" / "readiness" / "analysis.yaml").read_text(encoding="utf-8")
MARK = "CANARY-7f3a"


def test_an_analysis_that_is_left_out_is_a_warning(
    source: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source.write_text(TEXT + ANALYSIS, encoding="utf-8", newline="\n")  # its digests are zeros
    assert main(["readiness", "render", str(source), "--json"]) == 0
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["data"]["analysis"] == "left_out"
    assert {(f["code"], f["severity"]) for f in envelope["findings"]} == {
        ("READINESS-DIGEST-001", "warning")
    }
    sentence = b"it did not pass the checks, so the report does not show it."
    assert source.with_suffix(".html").read_bytes().count(sentence) == 1
    assert main(["readiness", "render", str(source)]) == 0
    out, err = capsys.readouterr()
    assert "analysis: left out of the report" in out and "READINESS-DIGEST-001" in err


@pytest.mark.parametrize("options", [(), ("--json",)])
@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('"claim-1"\n        item', f'"{MARK}"\n        item'),
        ('text: "Made-up: say', f'text: "{MARK} \u0441'),
        ("rounds: 1", f"rounds: [{MARK}]"),
        ("rounds: 1", f"rounds: 1\n    {MARK}: {{{MARK}: 1}}"),
        ('model: "claude-fable-5-2"', f'model: "{MARK}"'),
        ('gap: "gap-002"', f'gap: "{MARK.lower()}"'),
        ('kind: "gap", gap: "gap-002"', f'kind: "{MARK}"'),
        ("undescribed: [", f'undescribed: ["{MARK}", '),
    ],
)
def test_no_output_repeats_a_value_of_the_analysis(
    source: Path, capsys: pytest.CaptureFixture[str], old: str, new: str, options: tuple[str, ...]
) -> None:
    changed = ANALYSIS.replace(old, new, 1)
    assert changed != ANALYSIS
    source.write_text(TEXT + changed, encoding="utf-8", newline="\n")
    assert main(["readiness", "render", str(source), *options]) == 0
    shown = "".join(capsys.readouterr()) + source.with_suffix(".html").read_text(encoding="utf-8")
    assert "READINESS-" in shown and MARK.lower() not in shown.lower()
