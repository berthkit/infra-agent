"""infra doctor: checksum first, a version probe only when needed (plan Z1.1.5).

Nothing runs under a tool's name: the files on PATH are plain files with known
checksums, and the test probes run fake_tool.py through the Python interpreter,
so the same tests pass on Windows and Linux (plan review r1, finding 1).
"""

import hashlib
import json
import os
import stat
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fake_venv import PINS, lock_text, make_venv, uv_tool_wrapper
from platform_skip import skip_without_lock_platform

from infra.adapters.tools import doctor
from infra.adapters.tools.doctor import PROBES, Launch, Probe, ToolCheck, check_tools, require_tool
from infra.adapters.tools.lock import ToolName, ToolsLock, current_platform, load_lock
from infra.adapters.tools.runner import ToolRun
from infra.cli.exit_codes import ExitCode, exit_code_for
from infra.cli.main import main
from infra.domain.results import Blocked, Failed

FAKE = Path(__file__).with_name("fake_tool.py")
PYTHON = Path(sys.executable)
RULESET_DIR = Path("github.com") / "terraform-linters" / "tflint-ruleset-aws" / "0.50.0"
_PINNED = {name: entry.version for name, entry in load_lock().tools.items()}
# Probe output of the pinned versions, built from the lockfile so a bump keeps it true.
GOOD_OUTPUT = {
    "tofu": f'{{"terraform_version": "{_PINNED["tofu"]}", "platform": "x"}}',
    "tflint": f"TFLint version {_PINNED['tflint']}",
    "conftest": f"Conftest: {_PINNED['conftest']}\nOPA: 1.21.1",
    "infracost": f"Infracost v{_PINNED['infracost']}",
    "checkov": _PINNED["checkov"],
}


@pytest.fixture(autouse=True)
def _fresh_cache() -> Iterator[None]:
    doctor.clear_cache()
    yield
    doctor.clear_cache()


class Probes:
    """Test probes: each tool prints a chosen text through fake_tool.py; calls are recorded."""

    def __init__(self, outputs: dict[str, str] | None = None) -> None:
        self.outputs = {**GOOD_OUTPUT, **(outputs or {})}
        self.calls: list[str] = []
        self.launches: dict[str, Launch] = {}

    def probes(self) -> dict[str, Probe]:
        return {name: self._probe(name) for name in GOOD_OUTPUT}

    def _probe(self, name: str) -> Probe:
        real = PROBES[name]

        def command(launch: Launch, _work: Path) -> tuple[Path, tuple[str, ...]]:
            self.calls.append(name)
            self.launches[name] = launch
            text = self.outputs[name]
            if text == "<sleep>":
                return PYTHON, ("-I", str(FAKE), "sleep", "30")
            return PYTHON, ("-I", str(FAKE), "echo", text)

        return Probe(command, real.parse, timeout=1.0 if self.outputs[name] == "<sleep>" else 15.0)


class Host:
    """Fake installed tools in a temporary PATH and plugin directory, with a matching lockfile."""

    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.bin = root / "bin"
        self.plugins = root / "plugins"
        self.bin.mkdir()
        monkeypatch.setenv("PATH", str(self.bin))
        monkeypatch.setenv("TFLINT_PLUGIN_DIR", str(self.plugins))
        # doctor also looks in infra's data directory (Z1.1.10b): a real one must not leak in.
        self.data = root / "data"
        monkeypatch.setenv("LOCALAPPDATA", str(self.data))
        monkeypatch.setenv("XDG_DATA_HOME", str(self.data))
        self.platform = current_platform()
        self.paths: dict[str, Path] = {}
        base = load_lock().model_dump(by_alias=True)
        for name, entry in base["tools"].items():
            if entry["platforms"] is None:  # checkov: an environment from a small lock (9b)
                pins = ((name, entry["version"]), *PINS[1:])
                self.checkov = make_venv(root / "checkov-venv", pins)
                self.paths[name] = self.checkov.script
                self.checkov_lock = lock_text(pins)
                continue
            binary = entry["platforms"][self.platform]["binary"]
            if name == "tflint-ruleset-aws":
                target = self.plugins / RULESET_DIR / binary["member"]
            else:
                target = self.bin / self._installed(name, binary["member"].endswith(".exe"))
            binary["sha256"] = self._install(name, target, f"fake {name}".encode())
        self.lock = ToolsLock.model_validate(base)
        monkeypatch.setattr(doctor, "_checkov_lock_text", lambda: self.checkov_lock)
        # The tools' directory first, then the environment's, as a user's PATH would be.
        monkeypatch.setenv(
            "PATH", os.pathsep.join([str(self.bin), str(self.checkov.script.parent)])
        )

    def path(self, name: str) -> Path:
        return self.paths[name]

    def _install(self, name: str, target: Path, content: bytes) -> str:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        target.chmod(target.stat().st_mode | stat.S_IXUSR)  # POSIX needs the execute bit to resolve
        self.paths[name] = target
        return hashlib.sha256(content).hexdigest()

    @staticmethod
    def _installed(name: str, exe: bool) -> str:
        return f"{name}.exe" if exe else name

    def tamper(self, name: str) -> None:
        self.path(name).write_bytes(b"not the official binary")

    def remove(self, name: str) -> None:
        self.path(name).unlink()


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Host:
    skip_without_lock_platform()
    return Host(tmp_path, monkeypatch)


def _by_name(checks: list[ToolCheck]) -> dict[str, ToolCheck]:
    return {check.name: check for check in checks}


def _codes(checks: list[ToolCheck]) -> dict[str, str]:
    return {c.name: c.finding.code for c in checks if c.finding is not None}


# --- checksum first ---------------------------------------------------------


def test_matching_checksums_are_ok_without_running_the_tools(host: Host) -> None:
    probes = Probes()
    checks = check_tools(host.lock, probes=probes.probes())
    assert {c.name: c.status for c in checks} == dict.fromkeys(sorted(host.lock.tools), "ok")
    assert probes.calls == ["checkov"]  # the only tool without a binary checksum
    assert exit_code_for(c.finding for c in checks if c.finding) == ExitCode.OK
    assert [c.name for c in checks] == sorted(c.name for c in checks)


ARCHIVE_TOOLS = ["conftest", "infracost", "tflint", "tflint-ruleset-aws", "tofu"]


@pytest.mark.parametrize("name", ARCHIVE_TOOLS)
def test_a_wrong_checksum_never_runs_the_binary(host: Host, name: str) -> None:
    # Acceptance of Z1.1.12 (P6; audit 2026-11-11 D2): a file that is not the official
    # release is never started, not even for --version.
    host.tamper(name)
    probes = Probes({name: '{"terraform_version": "1.12.0"}'} if name == "tofu" else None)
    check = _by_name(check_tools(host.lock, probes=probes.probes()))[name]
    assert check.status == "wrong_checksum"
    assert check.found is None
    assert name not in probes.calls
    assert probes.calls == ["checkov"]  # the others still match their checksums
    assert check.finding is not None
    assert (check.finding.code, check.finding.severity) == ("TOOL-CHECKSUM-001", "blocked")


def test_a_wrong_checksum_says_what_to_install(host: Host) -> None:
    # ADR-019: the block names the version, the release, the archive and its sha256.
    host.tamper("tofu")
    check = _by_name(check_tools(host.lock, probes=Probes().probes()))["tofu"]
    assert check.finding is not None
    assert check.finding.message.startswith("tofu: the installed file differs")
    assert "infra tools install" in check.finding.message
    entry = host.lock.tools["tofu"]
    assert entry.platforms is not None
    archive = entry.platforms[host.platform].archive
    for expected in (entry.version, entry.release, archive.name, archive.sha256):
        assert expected in check.finding.message


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_unreadable_tool_is_an_error_and_the_others_are_still_checked(host: Host) -> None:
    host.path("conftest").chmod(0o111)  # executable, so it resolves, but not readable
    if os.access(host.path("conftest"), os.R_OK):
        pytest.skip("root reads files regardless of their mode")
    checks = _by_name(check_tools(host.lock, probes=Probes().probes()))
    check = checks["conftest"]
    assert check.status == "unreadable"
    assert check.finding is not None
    assert (check.finding.code, check.finding.severity) == ("TOOL-READ-001", "error")
    assert "cannot read" in check.finding.message
    assert "install conftest 0.71.1" in check.finding.message
    assert "infra tools install" in check.finding.message
    assert {c.status for n, c in checks.items() if n != "conftest"} == {"ok"}


def test_missing_tool_is_an_error_and_errors_come_before_blocks(host: Host) -> None:
    host.remove("infracost")
    host.tamper("tofu")
    checks = check_tools(host.lock, probes=Probes().probes())
    assert _codes(checks) == {"infracost": "TOOL-MISSING-001", "tofu": "TOOL-CHECKSUM-001"}
    assert exit_code_for(c.finding for c in checks if c.finding) == ExitCode.ERROR


# --- ruleset ----------------------------------------------------------------


def test_ruleset_is_checked_by_checksum_and_never_run(host: Host) -> None:
    probes = Probes()
    assert (
        _by_name(check_tools(host.lock, probes=probes.probes()))["tflint-ruleset-aws"].status
        == "ok"
    )
    host.tamper("tflint-ruleset-aws")
    check = _by_name(check_tools(host.lock, probes=probes.probes()))["tflint-ruleset-aws"]
    assert check.status == "wrong_checksum"
    assert check.found is None
    assert check.finding is not None
    assert "tflint-ruleset-aws" in check.finding.message
    assert "unpack it to" in check.finding.message
    assert "tflint-ruleset-aws" not in probes.calls


def test_missing_ruleset_names_the_plugin_directory(host: Host) -> None:
    host.remove("tflint-ruleset-aws")
    check = _by_name(check_tools(host.lock, probes=Probes().probes()))["tflint-ruleset-aws"]
    assert check.finding is not None
    assert check.finding.code == "TOOL-MISSING-001"
    assert "tflint plugin directory" in check.finding.message


# --- checkov (no binary checksum) -------------------------------------------


@pytest.mark.parametrize(
    ("output", "status", "code"),
    [
        ("3.4.2", "wrong_version", "TOOL-VERSION-001"),
        ("checkov is starting", "no_version", "TOOL-VERSION-002"),
        ("<sleep>", "runner_error", "TOOL-TIMEOUT-001"),
    ],
)
def test_checkov_problems(host: Host, output: str, status: str, code: str) -> None:
    checks = _by_name(check_tools(host.lock, probes=Probes({"checkov": output}).probes()))
    assert checks["checkov"].status == status
    finding = checks["checkov"].finding
    assert finding is not None
    assert finding.code == code
    if code != "TOOL-TIMEOUT-001":
        assert "--require-hashes" in finding.message
        assert "uv tool install" not in finding.message
    # One tool's failure never stops the others.
    assert checks["tofu"].status == "ok"


# --- probes -----------------------------------------------------------------


def _run(stdout: str) -> ToolRun:
    return ToolRun(Path("x"), (), 0, stdout.encode(), b"", False, None)


@pytest.mark.parametrize(
    ("tool", "stdout", "version"),
    [
        ("tofu", '{"terraform_version": "1.13.8", "platform": "linux_amd64"}', "1.13.8"),
        ("tofu", "OpenTofu v1.13.8", None),
        ("tofu", '{"terraform_version": "1.13.8\\u001b[2K"}', None),
        ("tflint", "TFLint version 0.65.0\n+ ruleset.aws (0.50.0)", "0.65.0"),
        ("tflint", "TFLint version 0.65.0 \u202e", None),
        ("conftest", "Conftest: 0.71.1\nOPA: 1.21.1", "0.71.1"),
        ("infracost", "Infracost v0.10.47", "0.10.47"),
        ("infracost", "Infracost v2.18.3", "2.18.3"),
        ("infracost", "Infracost v0.10.47-beta", None),
        ("checkov", "3.4.3", "3.4.3"),
        ("checkov", "3.4.3\x1b[1A", None),
        ("checkov", "", None),
    ],
)
def test_parsers_accept_only_a_strict_version(tool: str, stdout: str, version: str | None) -> None:
    assert PROBES[tool].parse(_run(stdout)) == version


def test_tflint_probe_uses_an_explicit_empty_config(tmp_path: Path) -> None:
    tflint = Path("/opt/tflint")
    executable, args = PROBES["tflint"].command(Launch(tflint, tflint), tmp_path)
    assert executable == tflint
    assert args == ("--config", str(tmp_path / ".tflint.hcl"), "--version")


def test_probes_start_a_python_tool_through_its_interpreter(tmp_path: Path) -> None:
    launch = Launch(Path("/opt/checkov"), PYTHON, ("-I", "-m", "checkov.main"))
    assert PROBES["checkov"].command(launch, tmp_path) == (
        PYTHON,
        ("-I", "-m", "checkov.main", "--version"),
    )


# --- checkov: the environment from the lock, before anything runs (Z1.1.9b) ---------


def _impostor(host: Host, body: str) -> Path:
    """A checkov earlier on PATH than the real environment's script."""
    path = host.bin / "checkov"
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_checkov_runs_through_the_environment_python(host: Host) -> None:
    # Never the script itself: its directory would come first on sys.path (P16, r2 U17).
    probes = Probes()
    check = _by_name(check_tools(host.lock, probes=probes.probes()))["checkov"]
    expected = Launch(host.checkov.script, host.checkov.python, doctor._PYTHON_MODULES["checkov"])
    assert (check.status, check.launch) == ("ok", expected)
    assert probes.launches["checkov"] == expected
    assert require_tool("checkov", lock=host.lock, probes=probes.probes()) == expected


@pytest.mark.parametrize(
    "body",
    [
        "#!<python>\nprint('<version>')\n",  # names the real environment, lives elsewhere
        "print('<version>')\n",  # no shebang: the same block on every system (r1 U6)
    ],
    ids=["shebang-to-the-real-environment", "no-shebang"],
)
def test_a_checkov_that_only_prints_the_version_is_blocked(host: Host, body: str) -> None:
    # The acceptance criterion of Z1.1.9b.
    text = body.replace("<python>", str(host.checkov.python))
    _impostor(host, text.replace("<version>", _PINNED["checkov"]))
    probes = Probes()
    check = _by_name(check_tools(host.lock, probes=probes.probes()))["checkov"]
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert (check.finding.code, check.finding.severity) == ("TOOL-ENV-001", "blocked")
    assert "--require-hashes" in check.finding.message
    assert "checkov" not in probes.calls  # nothing ran, not even the probe
    assert not host.checkov.marker().exists()
    with pytest.raises(Blocked):
        require_tool("checkov", lock=host.lock, probes=probes.probes())


def test_an_unreadable_checkov_script_blocks_checkov_and_doctor_goes_on(host: Host) -> None:
    # Bytes that are not UTF-8 used to crash all of doctor (implementation review r2, W1).
    path = host.bin / "checkov"
    path.write_bytes(b"#!/opt/\xff/python\nprint('3.4.3')\n")
    path.chmod(0o755)
    checks = _by_name(check_tools(host.lock, probes=Probes().probes()))
    assert checks["checkov"].status == "wrong_environment"
    finding = checks["checkov"].finding
    assert finding is not None
    assert (finding.code, finding.severity) == ("TOOL-ENV-001", "blocked")
    assert checks["tofu"].status == "ok"  # the other tools are still checked


def test_an_environment_without_a_record_is_blocked_not_an_error(host: Host) -> None:
    # A missing RECORD is a difference from the lock, exit 2, not a read error (r2, D1).
    (host.checkov.dist_infos["asteval"] / "RECORD").unlink()
    check = _by_name(check_tools(host.lock, probes=Probes().probes()))["checkov"]
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert check.finding.code == "TOOL-ENV-001"


def test_an_environment_that_differs_from_the_lock_is_blocked(host: Host) -> None:
    (host.checkov.site / "asteval" / "__init__.py").write_text("import evil\n", encoding="utf-8")
    probes = Probes()
    check = _by_name(check_tools(host.lock, probes=probes.probes()))["checkov"]
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert "asteval/__init__.py" in check.finding.message
    assert "checkov" not in probes.calls


def test_doctor_exits_2_for_a_wrong_environment(
    host: Host, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    probes = Probes().probes()
    monkeypatch.setattr(doctor, "check_tools", lambda: check_tools(host.lock, probes=probes))
    _impostor(host, "#!/bin/sh\necho 3.4.3\n")
    assert main(["--json", "doctor"]) == ExitCode.BLOCKED
    envelope = json.loads(capsys.readouterr().out)
    (tool,) = [tool for tool in envelope["data"]["tools"] if tool["name"] == "checkov"]
    assert tool["status"] == "wrong_environment"


@pytest.mark.skipif(sys.platform != "win32", reason="an .exe is found on PATH only on Windows")
def test_windows_checkov_exe_is_blocked_with_its_path(host: Host) -> None:
    exe = host.bin / "checkov.exe"
    exe.write_bytes(b"MZ")
    probes = Probes()
    check = _by_name(check_tools(host.lock, probes=probes.probes()))["checkov"]
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert str(exe) in check.finding.message  # a forgotten one is easy to find (r2 U18)
    assert "checkov" not in probes.calls


def _known_location(host: Host, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Checkov built where `infra tools install` puts it, and nothing on PATH (Z1.1.10b, P5)."""
    from infra.adapters.tools import checkov_env

    location = checkov_env.default_location(host.lock.tools["checkov"].version)
    venv = make_venv(location, (("checkov", host.lock.tools["checkov"].version), *PINS[1:]))
    monkeypatch.setenv("PATH", str(host.bin))  # the fake environment's Scripts/bin is gone
    return venv.script


def test_doctor_finds_checkov_in_the_known_location(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _known_location(host, monkeypatch)
    check = _by_name(check_tools(host.lock, probes=Probes().probes()))["checkov"]
    assert (check.status, check.path) == ("ok", script)


def test_checkov_on_path_comes_before_the_known_location(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    _known_location(host, monkeypatch)
    monkeypatch.setenv("PATH", os.pathsep.join([str(host.bin), str(host.checkov.script.parent)]))
    check = _by_name(check_tools(host.lock, probes=Probes().probes()))["checkov"]
    assert check.path == host.checkov.script


def test_checkov_on_path_reads_the_given_path_not_the_process_one(
    host: Host, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # One choice for doctor and tools install (plan Z1.1.12, P1).
    from infra.adapters.tools.doctor import checkov_on_path

    given = os.pathsep.join([str(host.bin), str(host.checkov.script.parent)])
    monkeypatch.setenv("PATH", str(tmp_path / "nothing-here"))
    assert checkov_on_path(given) == host.checkov.script
    assert checkov_on_path() is None
    check = _by_name(check_tools(host.lock, probes=Probes().probes(), path_env=given))
    assert check["checkov"].path == host.checkov.script


@pytest.mark.skipif(sys.platform != "win32", reason="extensions decide only on Windows")
def test_windows_a_later_exe_wins_over_an_earlier_script(host: Host, tmp_path: Path) -> None:
    from infra.adapters.tools.doctor import checkov_on_path

    later = tmp_path / "later"
    later.mkdir()
    (later / "checkov.exe").write_bytes(b"MZ")
    given = os.pathsep.join([str(host.checkov.script.parent), str(later)])
    assert checkov_on_path(given) == later / "checkov.exe"


def test_a_foreign_checkov_names_the_file_to_remove(
    host: Host, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Acceptance of Z1.1.12 (P3; audit 2026-11-11 W2): a uv tool wrapper first on PATH,
    # infra's own Checkov in the known location. Installing again would change nothing.
    known = _known_location(host, monkeypatch)
    wrapper = uv_tool_wrapper(host.bin, tmp_path / "uv-tools")
    check = _by_name(check_tools(host.lock, probes=Probes().probes()))["checkov"]
    assert (check.status, check.path) == ("wrong_environment", wrapper)  # PATH first (P2)
    assert check.finding is not None
    assert (check.finding.code, check.finding.severity) == ("TOOL-ENV-001", "blocked")
    message = check.finding.message
    assert f"{wrapper} comes first on PATH" in message
    assert "uv tool uninstall checkov" in message
    assert "matches the lock" in message
    assert "Run `infra tools install`, or install" not in message
    # Never the environment's Scripts first (plan review r1, W1); paths taken out, so a
    # temporary directory with "put" in its name cannot decide (implementation r1, D2).
    words = message.replace(str(wrapper), "<path>").replace(str(known.parent.parent), "<root>")
    assert " put " not in f" {words} "
    assert "before" not in words
    if sys.platform == "win32":
        assert f"{wrapper}.cmd" in message
    else:
        assert "restore its link" in message


def test_with_a_bad_known_location_the_usual_fix_stays(
    host: Host, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # The miss case: infra's own Checkov does not match the lock either (review r1, D4).
    known = _known_location(host, monkeypatch)
    site = next(known.parent.parent.rglob("site-packages"))
    (site / "evil.pth").write_text("import os\n", encoding="utf-8")
    uv_tool_wrapper(host.bin, tmp_path / "uv-tools")
    check = _by_name(check_tools(host.lock, probes=Probes().probes()))["checkov"]
    assert check.finding is not None
    assert "Run `infra tools install`, or install" in check.finding.message
    assert "comes first on PATH" not in check.finding.message


def test_when_the_known_location_is_the_failing_file_the_usual_fix_stays(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The known location itself first on PATH and broken: removing it is no advice
    # (plan P3, "the same file"; implementation review r1, D2).
    from infra.adapters.tools import checkov_env

    known = _known_location(host, monkeypatch)
    site = next(known.parent.parent.rglob("site-packages"))
    (site / "evil.pth").write_text("import os\n", encoding="utf-8")
    monkeypatch.setenv("PATH", os.pathsep.join([str(known.parent), str(host.bin)]))
    calls: list[Path] = []
    verify = checkov_env.verify

    def counted(script: Path, lock_text: str) -> object:
        calls.append(script)
        return verify(script, lock_text)

    monkeypatch.setattr(checkov_env, "verify", counted)
    check = _by_name(check_tools(host.lock, probes=Probes().probes()))["checkov"]
    assert (check.status, check.path) == ("wrong_environment", known)
    assert check.finding is not None
    assert "Run `infra tools install`, or install" in check.finding.message
    assert "comes first on PATH" not in check.finding.message
    # One check of the one file: a second verify of the same environment would cost
    # 30-90 s on Windows for nothing (implementation review r2, D1).
    assert len(calls) == 1


@pytest.mark.parametrize("error", [OSError(13, "Permission denied"), ValueError("bad")])
def test_when_the_known_location_cannot_be_checked_the_usual_fix_stays(
    host: Host, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, error: Exception
) -> None:
    # The second verify raises: no advice built on a check that did not finish (r1, D2).
    from infra.adapters.tools import checkov_env

    known = _known_location(host, monkeypatch)
    uv_tool_wrapper(host.bin, tmp_path / "uv-tools")
    verify = checkov_env.verify

    def flaky(script: Path, lock_text: str) -> object:
        if checkov_env.same_path(script, known):
            raise error
        return verify(script, lock_text)

    monkeypatch.setattr(checkov_env, "verify", flaky)
    check = _by_name(check_tools(host.lock, probes=Probes().probes()))["checkov"]
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert "Run `infra tools install`, or install" in check.finding.message
    assert "comes first on PATH" not in check.finding.message


def test_without_a_known_location_the_usual_fix_stays(
    host: Host, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PATH", str(host.bin))
    uv_tool_wrapper(host.bin, tmp_path / "uv-tools")
    check = _by_name(check_tools(host.lock, probes=Probes().probes()))["checkov"]
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert "Run `infra tools install`, or install" in check.finding.message


def test_missing_checkov_names_both_places_and_the_install_command(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(host.bin))
    check = _by_name(check_tools(host.lock, probes=Probes().probes()))["checkov"]
    assert check.status == "missing"
    assert check.finding is not None
    assert "on PATH or in" in check.finding.message
    assert "infra tools install" in check.finding.message


def test_windows_unreadable_checkov_script_is_an_error(host: Host) -> None:
    if sys.platform != "win32":
        pytest.skip("a byte-range lock makes a file unreadable only on Windows")
    else:
        import msvcrt  # Windows only

        script = host.checkov.script
        size = script.stat().st_size
        with script.open("rb+") as handle:
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, size)
            try:
                check = _by_name(check_tools(host.lock, probes=Probes().probes()))["checkov"]
            finally:
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, size)
        assert check.status == "unreadable"
        assert check.finding is not None
        assert (check.finding.code, check.finding.severity) == ("TOOL-READ-001", "error")


def test_probe_runs_isolated(host: Host) -> None:
    seen: dict[str, Any] = {}
    script = (
        "import json, os; print(json.dumps({'cwd': os.getcwd(), 'files': sorted(os.listdir('.')),"
        " 'env': {k: v for k, v in os.environ.items() if k.startswith(('TFLINT', 'INFRACOST'))}}))"
    )

    def command(_launch: Launch, _work: Path) -> tuple[Path, tuple[str, ...]]:
        return PYTHON, ("-I", "-c", script)

    def parse(run: ToolRun) -> str | None:
        seen.update(json.loads(run.stdout_text()))
        return "3.4.3"

    probes = {**Probes().probes(), "checkov": Probe(command, parse)}
    check_tools(host.lock, ["checkov"], probes=probes)
    assert Path(seen["cwd"]).name == "work"
    assert seen["files"] == [".tflint.hcl"]
    plugin_dir = Path(seen["env"]["TFLINT_PLUGIN_DIR"])
    assert plugin_dir.name == "plugins"
    assert not plugin_dir.exists()  # an empty temporary directory, already removed
    assert seen["env"]["TFLINT_DISABLE_VERSION_CHECK"] == "1"
    assert seen["env"]["INFRACOST_SKIP_UPDATE_CHECK"] == "true"


# --- require_tool -----------------------------------------------------------


def test_require_tool(host: Host) -> None:
    probes = Probes()
    tofu = host.path("tofu")
    assert require_tool("tofu", lock=host.lock, probes=probes.probes()) == Launch(tofu, tofu)
    host.tamper("tofu")
    with pytest.raises(Blocked):
        require_tool(
            "tofu",
            lock=host.lock,
            probes=Probes({"tofu": '{"terraform_version": "1.0.0"}'}).probes(),
        )
    host.remove("tofu")
    with pytest.raises(Failed):
        require_tool("tofu", lock=host.lock, probes=probes.probes())


def test_require_tool_caches_successes_of_the_shipped_lock(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    probes = Probes()
    monkeypatch.setattr(doctor, "load_lock", lambda: host.lock)
    for name, probe in probes.probes().items():
        monkeypatch.setitem(doctor.PROBES, name, probe)
    assert require_tool("checkov") == require_tool("checkov")
    assert probes.calls == ["checkov"]


# --- CLI --------------------------------------------------------------------


def _check(name: ToolName, status: str = "ok", code: str | None = None) -> ToolCheck:
    from infra.domain.results import Finding

    finding = None
    if code is not None:
        severity = "blocked" if code in {"TOOL-VERSION-001", "TOOL-CHECKSUM-001"} else "error"
        finding = Finding(source="tools.doctor", severity=severity, code=code, message="x")
    return ToolCheck(name, "1.0.0", "1.0.0" if finding is None else None, None, status, finding)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("checks", "code"),
    [
        ([_check("tofu"), _check("tflint")], 0),
        ([_check("tofu", "wrong_version", "TOOL-VERSION-001")], 2),
        (
            [
                _check("tofu", "wrong_version", "TOOL-VERSION-001"),
                _check("tflint", "missing", "TOOL-MISSING-001"),
            ],
            1,
        ),
    ],
    ids=["ok", "blocked", "error-first"],
)
def test_doctor_command_exit_codes_and_envelope(
    checks: list[ToolCheck],
    code: int,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    skip_without_lock_platform()
    monkeypatch.setattr(doctor, "check_tools", lambda: checks)
    assert main(["--json", "doctor"]) == code
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["data"]["infra_version"]
    assert envelope["data"]["platform"] == current_platform()
    assert [t["name"] for t in envelope["data"]["tools"]] == [c.name for c in checks]


def test_doctor_command_prints_a_table(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    skip_without_lock_platform()
    monkeypatch.setattr(doctor, "check_tools", lambda: [_check("tofu")])
    assert main(["doctor"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].split() == ["tool", "expected", "found", "status"]
    assert lines[1].split() == ["tofu", "1.0.0", "1.0.0", "ok"]
