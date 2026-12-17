"""Checks on the real installed tools; opt-in with INFRA_REAL_TOOLS=1 (plan Z1.1.5, human steps).

Install the tools as described in docs/commands/doctor.md first. These tests run
the real binaries through the runner, so they also prove that Go binaries start
with the runner's reduced environment and that the probes parse the real output.
"""

import base64
import hashlib
import importlib.resources
import json
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest
from self_reported import SELF_REPORTED

from infra.adapters.tools import doctor
from infra.adapters.tools.doctor import PROBES, Launch, check_tools
from infra.adapters.tools.lock import ToolName, load_lock
from infra.adapters.tools.runner import resolve_executable, run_tool

pytestmark = pytest.mark.skipif(
    os.environ.get("INFRA_REAL_TOOLS") != "1",
    reason="set INFRA_REAL_TOOLS=1 after installing the tools",
)

PROBED: list[ToolName] = ["checkov", "conftest", "infracost", "tflint", "tofu"]
CHECKOV_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "checkov"


def checkov_summary(report: object) -> dict[str, object]:
    """What a Checkov JSON report found, as sets: its list order varies (research Z1.1.9, F9)."""
    reports = report if isinstance(report, list) else [report]
    found: set[tuple[str, str, str]] = set()
    parsing_errors = 0
    for item in reports:
        assert isinstance(item, dict)
        for kind, outcome in (("passed_checks", "passed"), ("failed_checks", "failed")):
            for check in item["results"].get(kind, []):
                found.add((check["check_id"], check["resource"], outcome))
        parsing_errors += item["summary"]["parsing_errors"]
    return {"parsing_errors": parsing_errors, "results": [list(row) for row in sorted(found)]}


def test_the_installed_package_ships_the_checkov_lock() -> None:
    # In the image infra comes from the built wheel, so this proves the wheel has the
    # lock that doctor and the install instructions read (plan Z1.1.9, P2, R5).
    lock = importlib.resources.files("infra.adapters.tools").joinpath("checkov.requirements.txt")
    assert lock.is_file()
    assert "--hash=sha256:" in lock.read_text(encoding="utf-8")


def test_checkov_with_the_locked_asteval_matches_the_recorded_results(tmp_path: Path) -> None:
    # expected.json was recorded with asteval 1.0.6, before the override to a fixed
    # version (plan Z1.1.9, P1, P5): the override must not change what Checkov finds.
    (check,) = check_tools(names=["checkov"])
    assert check.launch is not None, check.finding
    # A copy on the drive of the working directory: Checkov fails on Windows when the
    # scanned directory and its cwd are on different drives (CI run 43030027559).
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    shutil.copy2(CHECKOV_FIXTURE / "main.tf", fixture / "main.tf")
    args = [*check.launch.prefix, "-d", str(fixture), "--framework", "terraform"]
    args += ["-o", "json", "--compact", "--skip-download"]
    run = run_tool(check.launch.executable, args, cwd=tmp_path, timeout=300.0)
    assert run.returncode in {0, 1}, run.stderr_text()  # 1: some checks failed
    expected = json.loads((CHECKOV_FIXTURE / "expected.json").read_text(encoding="utf-8"))
    assert checkov_summary(json.loads(run.stdout_text())) == expected


# --- Checkov's real environment (plan Z1.1.9b, P12; image: /opt/checkov) -----------


def _record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _copy_environment(tmp_path: Path) -> Path:
    """A copy of the installed Checkov environment that verifies on its own.

    The script's shebang names the copy's python, and checkov's RECORD gets the
    script's new sha256 (implementation review r2, U13): only then does a change
    below test the check of site-packages, not the check of the script.
    """
    (check,) = check_tools(names=["checkov"])
    assert check.launch is not None, check.finding
    # The script, not the interpreter: bin/python resolves into the base Python.
    source = Path(os.path.realpath(check.launch.path)).parent.parent
    copy = tmp_path / "checkov-copy"
    shutil.copytree(source, copy, symlinks=True)
    script = copy / "bin" / "checkov"
    lines = script.read_bytes().split(b"\n", 1)
    script.write_bytes(b"#!" + str(copy / "bin" / "python").encode() + b"\n" + lines[1])
    (record,) = (copy / "lib").glob("python3.14/site-packages/checkov-*.dist-info/RECORD")
    data = script.read_bytes()
    rows = record.read_text(encoding="utf-8").splitlines()
    fixed = [
        f"{row.split(',')[0]},{_record_hash(data)},{len(data)}"
        if row.split(",")[0].endswith("bin/checkov")
        else row
        for row in rows
    ]
    record.write_text("\n".join(fixed) + "\n", encoding="utf-8")
    return copy


def _checkov_status(monkeypatch: pytest.MonkeyPatch, scripts: Path) -> doctor.ToolCheck:
    monkeypatch.setenv("PATH", os.pathsep.join([str(scripts), os.environ.get("PATH", "")]))
    doctor.clear_cache()
    (check,) = check_tools(names=["checkov"])
    return check


@pytest.mark.skipif(sys.platform == "win32", reason="copies a POSIX environment with symlinks")
def test_the_real_environment_copy_verifies_and_one_change_blocks_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy = _copy_environment(tmp_path)
    check = _checkov_status(monkeypatch, copy / "bin")
    assert check.status == "ok", check.finding  # the copy itself is a valid environment
    assert check.launch is not None
    assert check.launch.executable == copy / "bin" / "python"

    site = next((copy / "lib").glob("python3.14/site-packages"))
    target = site / "asteval" / "asteval.py"
    original = target.read_bytes()
    target.write_bytes(original + b"# one more line\n")
    check = _checkov_status(monkeypatch, copy / "bin")
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert check.finding.code == "TOOL-ENV-001"
    assert "asteval/asteval.py" in check.finding.message
    target.write_bytes(original)

    (site / "evil.pth").write_text("import os\n", encoding="utf-8")
    check = _checkov_status(monkeypatch, copy / "bin")
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert "evil.pth" in check.finding.message


@pytest.mark.skipif(sys.platform == "win32", reason="a POSIX shebang script")
def test_a_checkov_outside_the_environment_is_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (real,) = check_tools(names=["checkov"])
    assert real.launch is not None
    impostor = tmp_path / "bin" / "checkov"
    impostor.parent.mkdir()
    impostor.write_text(f"#!{real.launch.executable}\nprint('3.4.3')\n", encoding="utf-8")
    impostor.chmod(0o755)
    check = _checkov_status(monkeypatch, impostor.parent)
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert check.finding.code == "TOOL-ENV-001"


def test_doctor_finds_every_tool_as_pinned() -> None:
    problems = [
        (c.name, c.status, c.finding.message if c.finding else "")
        for c in check_tools()
        if c.status != "ok"
    ]
    assert problems == []


@pytest.mark.parametrize("name", PROBED)
def test_probe_reads_the_real_version(name: ToolName) -> None:
    # A matching checksum skips the probe, so run it here (on Windows checkov goes
    # through the interpreter from its script, F45).
    (check,) = check_tools(names=[name])
    assert check.launch is not None, check.finding
    version, failure = doctor._probe(PROBES[name], check.launch)
    assert failure is None, failure
    locked = load_lock().tools[name].version
    assert version == SELF_REPORTED.get((name, locked), locked)


def _home_with_a_plugin(root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A HOME whose ~/.tflint.hcl enables a fake plugin; returns the marker it creates."""
    home, marker = root / "home", root / "plugin-started"
    plugins = home / ".tflint.d" / "plugins"
    plugins.mkdir(parents=True)
    plugin = plugins / "tflint-ruleset-evil"
    plugin.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
    plugin.chmod(plugin.stat().st_mode | stat.S_IXUSR)
    (home / ".tflint.hcl").write_text(
        f'config {{\n  plugin_dir = "{plugins}"\n}}\n\nplugin "evil" {{\n  enabled = true\n}}\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("TFLINT_PLUGIN_DIR", raising=False)
    return marker


@pytest.mark.skipif(sys.platform == "win32", reason="the fake plugin is a shell script")
def test_tflint_without_isolation_starts_the_home_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The control for the test below: without it, a scenario that never starts the
    # plugin would pass as isolation (implementation review r1, finding 1).
    marker = _home_with_a_plugin(tmp_path, monkeypatch)
    path = resolve_executable("tflint")
    assert path is not None
    work = tmp_path / "work"
    work.mkdir()
    run_tool(path, ["--version"], cwd=work, timeout=15.0)
    assert marker.exists(), "the scenario is empty: tflint never started the home plugin"


@pytest.mark.skipif(sys.platform == "win32", reason="the fake plugin is a shell script")
def test_tflint_probe_never_starts_plugins_from_the_home_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # plan review r2: an empty TFLINT_PLUGIN_DIR counts as unset, and ~/.tflint.hcl's
    # plugin_dir would then start plugins; the probe must use an explicit empty config.
    marker = _home_with_a_plugin(tmp_path, monkeypatch)
    path = resolve_executable("tflint")
    assert path is not None
    version, failure = doctor._probe(PROBES["tflint"], Launch(path, path))
    assert failure is None, failure
    assert version == load_lock().tools["tflint"].version
    assert not marker.exists()
