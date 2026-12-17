"""infra tools install: checked, all or nothing (plan Z1.1.10b, P3-P17).

No network: archives come from fake_releases, uv is a function that builds a fake
environment (fake_venv) where uv venv was asked to, and doctor is replaced by a stub.
"""

import os
import sys
import time
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from fake_releases import Releases
from fake_venv import PINS, lock_text, make_venv, uv_tool_wrapper
from platform_skip import skip_without_lock_platform

from infra.adapters.tools import checkov_env, doctor, install
from infra.adapters.tools.install import (
    UV_REQUIRED_VERSION,
    install_tools,
    uv_message,
    uv_version_ok,
)
from infra.adapters.tools.lock import current_platform
from infra.adapters.tools.runner import ToolRun

ROOT = Path(__file__).resolve().parents[2]
POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="POSIX links and modes")


def _run(args: Sequence[str], code: int = 0, out: str = "", err: str = "") -> ToolRun:
    return ToolRun(Path("uv"), tuple(args), code, out.encode(), err.encode(), False, None)


class FakeUv:
    """uv --version, uv venv <dir> (a fake environment there) and uv pip install."""

    def __init__(self, version: str = "0.13.7", pins: tuple[tuple[str, str], ...] = PINS) -> None:
        self.version, self.pins = version, pins
        self.calls: list[list[str]] = []
        self.pip_error: str | None = None

    def __call__(self, args: Sequence[str]) -> ToolRun:
        argv = list(args)
        self.calls.append(argv)
        if argv == ["--version"]:
            return _run(argv, out=f"uv {self.version} (aaaa 2026-11-01)\n")
        if "venv" in argv:
            # The shebang names the directory uv was given, as real uv does (review r1, U1).
            make_venv(Path(argv[argv.index("venv") + 1]), self.pins)
            return _run(argv)
        if self.pip_error is not None:
            return _run(argv, 2, err=self.pip_error)
        return _run(argv)


class World:
    """A host: fake releases, empty directories, a stub doctor."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        skip_without_lock_platform()
        self.releases = Releases(current_platform())
        self.bin = tmp_path / "home" / ".local" / "bin"
        self.plugins = tmp_path / "plugins"
        self.data = tmp_path / "data" / "infra"
        self.uv = FakeUv(pins=(("checkov", self.releases.lock.tools["checkov"].version), *PINS[1:]))
        self.doctor_calls: list[list[str]] = []
        pins = self.uv.pins
        monkeypatch.setattr(checkov_env, "shipped_lock_text", lambda: lock_text(pins))

        def check_tools(lock: Any, names: Sequence[str], **_: Any) -> list[Any]:
            self.doctor_calls.append(list(names))
            return []

        monkeypatch.setattr(doctor, "check_tools", check_tools)

    def run(self, names: Sequence[Any] | None = None, *, path: str | None = None) -> Any:
        return install_tools(
            names,
            self.bin,
            lock=self.releases.lock,
            download=self.releases.download,
            uv=self.uv,
            plugin_dir=self.plugins,
            data_dir=self.data,
            path_env=str(self.bin) if path is None else path,
        )

    def files(self) -> list[str]:
        roots = [self.bin, self.plugins, self.data]
        return sorted(
            str(p.relative_to(r.parent)) for r in roots if r.exists() for p in r.rglob("*")
        )


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    return World(tmp_path, monkeypatch)


def _codes(result: Any) -> list[str]:
    return [finding.code for finding in result.findings]


# --- the archives ----------------------------------------------------------------------


def test_a_clean_host_gets_every_tool(world: World) -> None:
    result = world.run()
    assert _codes(result) == []
    actions = {a.name: a.action for a in result.actions}
    assert actions == {name: "installed" for name in world.releases.lock.tools}
    tofu = next(a.path for a in result.actions if a.name == "tofu")
    assert tofu.read_bytes() == world.releases.contents["tofu"]
    assert world.doctor_calls == [sorted(world.releases.lock.tools)]
    assert not list(world.bin.glob(".*infra-tmp-*"))


def test_a_changed_byte_blocks_and_installs_nothing(world: World) -> None:
    # The acceptance criterion: tflint is the third archive in name order.
    world.releases.tamper("tflint")
    result = world.run()
    assert _codes(result) == ["TOOL-CHECKSUM-002"]
    assert result.findings[0].severity == "blocked"
    assert result.actions == []
    assert result.doctor is None  # doctor's "missing" errors cannot hide the block (r1 U2)
    assert world.files() == []  # no tool, temporary file, Checkov or directory
    assert world.doctor_calls == []


def test_a_network_error_is_an_error_and_installs_nothing(world: World) -> None:
    def broken(url: str) -> bytes:
        from infra.adapters.tools._fetch import FetchError

        raise FetchError(f"{url}: download failed (ConnectionResetError)", "download")

    world.releases.download = broken  # type: ignore[method-assign]
    result = world.run()
    assert _codes(result) == ["TOOL-DOWNLOAD-001"]
    assert world.files() == []


def test_a_tool_that_already_matches_is_not_downloaded(world: World) -> None:
    world.run(["tofu"])
    world.releases.urls.clear()
    result = world.run(["tofu"])
    assert [a.action for a in result.actions] == ["already_ok"]
    assert world.releases.urls == []


@POSIX_ONLY
def test_a_replaced_tool_is_a_new_inode(world: World) -> None:
    target = world.bin / "tofu"
    world.bin.mkdir(parents=True)
    target.write_bytes(b"an older tofu")
    before = target.stat().st_ino
    world.run(["tofu"])
    assert target.stat().st_ino != before  # macOS caches code signatures per inode (F17)


def test_a_failed_replace_names_what_was_already_replaced(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = Path.replace
    calls: list[Path] = []

    def replace(self: Path, target: Any) -> Path:
        calls.append(Path(target))
        if len(calls) == 2:
            raise PermissionError(13, "in use")
        return real(self, target)

    monkeypatch.setattr(Path, "replace", replace)
    result = world.run(["conftest", "tofu"])
    assert _codes(result) == ["TOOL-INSTALL-001"]
    assert "Already replaced" in result.findings[0].message
    assert str(calls[0]) in result.findings[0].message
    assert not list(world.bin.glob(".*infra-tmp-*"))


def test_stale_leftovers_are_removed_and_lookalikes_stay(world: World) -> None:
    world.bin.mkdir(parents=True)
    stale = world.bin / ".tofu.infra-tmp-0123456789abcdef"
    lookalike = world.bin / ".tofu.backup"
    fresh = world.bin / ".tflint.infra-tmp-fedcba9876543210"
    for path in (stale, lookalike, fresh):
        path.write_bytes(b"x")
    old = time.time() - 7200
    os.utime(stale, (old, old))
    world.run(["conftest"])
    assert not stale.exists()
    assert lookalike.exists()
    assert fresh.exists()  # younger than an hour: maybe another run's


def test_a_bin_dir_off_path_is_an_error_and_doctor_does_not_run(world: World) -> None:
    result = world.run(["tofu"], path=str(Path("/elsewhere")))
    assert _codes(result) == ["TOOL-INSTALL-002"]
    assert result.doctor is None
    assert (world.bin / ("tofu.exe" if sys.platform == "win32" else "tofu")).is_file()
    command = "$env:Path = " if os.name == "nt" else "export PATH="
    assert f"{command}" in result.findings[0].message  # how to add it (r1 U6)
    assert str(world.bin) in result.findings[0].message


def test_the_ruleset_alone_does_not_need_the_bin_dir_on_path(world: World) -> None:
    result = world.run(["tflint-ruleset-aws"], path=str(Path("/elsewhere")))
    assert _codes(result) == []
    assert world.doctor_calls == [["tflint-ruleset-aws"]]  # only what was asked (r2 U16)


def test_a_second_run_waits_for_the_first(world: World) -> None:
    world.data.mkdir(parents=True)
    (world.data / ".infra-install.lock").write_text("", encoding="utf-8")
    foreign = world.data / "checkov-9.9.9"
    foreign.mkdir()
    result = world.run()
    assert _codes(result) == ["TOOL-INSTALL-001"]
    assert "another `infra tools install`" in result.findings[0].message
    assert foreign.is_dir()  # cleanup removes only what this run created (r2 U12)


# --- Checkov -----------------------------------------------------------------------------


def _location(world: World) -> Path:
    return world.data / f"checkov-{world.releases.lock.tools['checkov'].version}"


def test_checkov_is_built_in_place_and_verifies(world: World) -> None:
    result = world.run(["checkov"])
    assert _codes(result) == []
    script = checkov_env.script_in(_location(world))
    checkov_env.verify(script, checkov_env.shipped_lock_text())
    venv, pip = world.uv.calls[1], world.uv.calls[2]
    assert venv[venv.index("venv") + 1] == str(_location(world))
    assert {"--python", "--managed-python", "--no-config"} <= set(venv)
    assert {"--require-hashes", "--no-deps", "--no-config"} <= set(pip)
    assert venv[0] == pip[0] == "-q"  # error and cause lines stay readable (r2 U13)


@POSIX_ONLY
def test_checkov_is_linked_into_the_bin_dir(world: World) -> None:
    world.run(["checkov"])
    link = world.bin / "checkov"
    assert link.is_symlink()
    checkov_env.verify(link, checkov_env.shipped_lock_text())


@POSIX_ONLY
def test_a_foreign_checkov_in_the_bin_dir_is_left_alone(world: World) -> None:
    world.bin.mkdir(parents=True)
    foreign = world.bin / "checkov"
    foreign.write_text("#!/bin/sh\necho pipx\n", encoding="utf-8")
    result = world.run(["checkov"])
    assert _codes(result) == ["TOOL-INSTALL-003"]
    assert foreign.read_text(encoding="utf-8") == "#!/bin/sh\necho pipx\n"


def test_an_unsupported_uv_is_an_error(world: World) -> None:
    world.uv.version = "0.12.9"
    result = world.run(["checkov"])
    assert _codes(result) == ["TOOL-INSTALL-001"]
    assert UV_REQUIRED_VERSION in result.findings[0].message
    assert not _location(world).exists()


def test_a_hash_mismatch_in_uv_blocks_like_a_changed_archive(world: World) -> None:
    world.uv.pip_error = (
        "Using Python 3.14.10 environment at: x\n"
        "error: Failed to install zipp==3.23.0\n"
        "  cause: Hash mismatch for `zipp==3.23.0`\n"
    )
    result = world.run(["checkov"])
    assert _codes(result) == ["TOOL-CHECKSUM-002"]
    assert "Hash mismatch for" in result.findings[0].message
    assert not _location(world).exists()


def test_an_environment_that_differs_is_blocked_and_removed(world: World) -> None:
    world.uv.pins = (*world.uv.pins, ("evil", "1.0"))
    result = world.run(["checkov"])
    assert _codes(result) == ["TOOL-ENV-001"]
    assert not _location(world).exists()


def test_a_bad_old_environment_is_replaced(world: World) -> None:
    old = _location(world)
    old.mkdir(parents=True)
    (old / "leftover").write_text("x", encoding="utf-8")
    result = world.run(["checkov"])
    assert _codes(result) == []
    assert not (old / "leftover").exists()
    assert not list(world.data.glob(".checkov-*.infra-old-*"))


def test_a_bad_old_environment_comes_back_on_failure(world: World) -> None:
    old = _location(world)
    old.mkdir(parents=True)
    (old / "leftover").write_text("x", encoding="utf-8")
    world.uv.version = "0.12.9"
    world.run(["checkov"])
    assert (old / "leftover").read_text(encoding="utf-8") == "x"


def test_a_verified_environment_is_already_ok(world: World) -> None:
    world.run(["checkov"])
    world.uv.calls.clear()
    result = world.run(["checkov"])
    assert [a.action for a in result.actions] == ["already_ok"]
    assert world.uv.calls == []


def test_other_checkov_versions_are_removed_after_success(world: World) -> None:
    older = world.data / "checkov-3.0.0"
    older.mkdir(parents=True)
    world.run(["checkov"])
    assert not older.exists()  # infra's own directory; about 170 MB each (r2 U17)


def test_without_uv_checkov_is_an_error(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(install, "resolve_executable", lambda name: None)
    world.uv = None  # type: ignore[assignment]
    result = world.run(["checkov"])
    assert _codes(result) == ["TOOL-INSTALL-001"]
    assert "uv is not on PATH" in result.findings[0].message


# --- helpers ---------------------------------------------------------------------------


def test_the_uv_range_is_the_projects_required_version() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["tool"]["uv"]["required-version"] == UV_REQUIRED_VERSION


@pytest.mark.parametrize(
    ("version", "ok"),
    [((0, 13, 7), True), ((0, 13, 12), True), ((0, 13, 6), False), ((0, 14, 0), False)],
)
def test_uv_version_ok(version: tuple[int, ...], ok: bool) -> None:
    assert uv_version_ok(version) is ok


def test_uv_message_keeps_error_and_cause_lines() -> None:
    run = _run(["x"], 2, err="Using Python 3.14\nerror: Failed\n  cause: Boom\nhint: try\n")
    assert uv_message(run) == "error: Failed; cause: Boom"
    assert uv_message(_run(["x"], 2, err="Using Python\nsomething odd\n")) == "something odd"


# --- the command -------------------------------------------------------------------------


@pytest.fixture
def cli_world(world: World, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> World:
    """The real `infra tools install` wired to the fake world."""
    from infra.adapters.tools import _fetch

    monkeypatch.setattr(_fetch, "_download", world.releases.download)
    monkeypatch.setattr(install, "load_lock", lambda: world.releases.lock)
    monkeypatch.setattr(install, "_real_uv", lambda cwd: world.uv)
    monkeypatch.setenv("TFLINT_PLUGIN_DIR", str(world.plugins))
    monkeypatch.setenv("LOCALAPPDATA", str(world.data.parent))
    monkeypatch.setenv("XDG_DATA_HOME", str(world.data.parent))
    monkeypatch.setenv("PATH", str(world.bin))
    return world


def test_the_command_blocks_with_exit_2_and_no_doctor(
    cli_world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    import json

    from infra.cli.main import main

    cli_world.releases.tamper("tflint")
    assert main(["--json", "tools", "install", "--bin-dir", str(cli_world.bin)]) == 2
    envelope = json.loads(capsys.readouterr().out)
    assert envelope["status"] == "blocked"
    assert [f["code"] for f in envelope["findings"]] == ["TOOL-CHECKSUM-002"]
    assert envelope["data"]["tools"] == []
    assert envelope["data"]["doctor"] is None  # (review r1, U2a)
    assert cli_world.files() == []


def test_the_command_reports_every_tool(
    cli_world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    import json

    from infra.cli.main import main

    assert main(["--json", "tools", "install", "--bin-dir", str(cli_world.bin)]) == 0
    data = json.loads(capsys.readouterr().out)["data"]
    assert set(data) == {"platform", "bin_dir", "tools", "doctor"}  # the documented shape (r1 U5)
    assert all(set(tool) == {"name", "version", "path", "action"} for tool in data["tools"])
    assert [tool["name"] for tool in data["tools"]] == sorted(cli_world.releases.lock.tools)
    assert {tool["action"] for tool in data["tools"]} == {"installed"}
    assert data["doctor"] == []  # the stub found nothing to report


@pytest.mark.parametrize(
    "argv",
    [["tools", "install", "terraform"], ["tools", "install", "--bin-dir", "relative/bin"]],
)
def test_bad_arguments_are_usage_errors(cli_world: World, argv: list[str]) -> None:
    from infra.cli.main import main

    assert main(argv) == 1
    assert cli_world.files() == []


# --- implementation review r1: file system errors, links, uv --------------------------


def test_a_data_directory_that_is_a_file_is_an_install_error(world: World) -> None:
    # Before the fix this was CLI-INTERNAL-001 with "report the trace" (r1 U2).
    world.data.parent.mkdir(parents=True)
    world.data.write_text("not a directory", encoding="utf-8")
    result = world.run()
    assert _codes(result) == ["TOOL-INSTALL-001"]
    assert "Nothing was installed" in result.findings[0].message
    assert not world.bin.exists()
    assert world.data.read_text(encoding="utf-8") == "not a directory"


def test_an_old_environment_that_cannot_move_is_an_install_error(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    # On Windows a running Checkov keeps its directory from being renamed (r1 U2).
    old = _location(world)
    old.mkdir(parents=True)
    (old / "junk").write_text("x", encoding="utf-8")

    def refuse(self: Path, target: Any) -> Path:
        raise PermissionError(13, "Access is denied", str(self))

    monkeypatch.setattr(Path, "rename", refuse)
    result = world.run()
    assert _codes(result) == ["TOOL-INSTALL-001"]
    assert str(old) in result.findings[0].message
    assert (old / "junk").is_file()
    assert not world.bin.exists()  # the archives staged before are gone too


@POSIX_ONLY
def test_a_link_that_cannot_be_made_keeps_the_result(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    # After the commit the tools are in place: a warning, the actions and doctor (r1 U2).
    symlink_to = Path.symlink_to

    def refuse(self: Path, target: Any, target_is_directory: bool = False) -> None:
        if not self.name.startswith(".checkov.infra-tmp-"):  # the fake venv links python
            return symlink_to(self, target, target_is_directory)
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "symlink_to", refuse)
    result = world.run(["checkov"])
    assert _codes(result) == ["TOOL-INSTALL-003"]
    assert result.findings[0].severity == "warning"
    assert [(a.name, a.action) for a in result.actions] == [("checkov", "installed")]
    assert world.doctor_calls == [["checkov"]]
    assert not list(world.bin.glob(".checkov.infra-tmp-*"))


@POSIX_ONLY
def test_a_stale_looking_link_stays(world: World) -> None:
    # Cleanup never follows or removes a link, even one with our name (plan, Testy; r1 U3).
    world.bin.mkdir(parents=True)
    target = world.bin / "kept"
    target.write_bytes(b"x")
    link = world.bin / ".tofu.infra-tmp-0123456789abcdef"
    link.symlink_to(target)
    old = time.time() - 7200
    os.utime(link, (old, old), follow_symlinks=False)
    world.run(["conftest"])
    assert link.is_symlink()
    assert target.read_bytes() == b"x"


def _fake_run_tool(calls: list[dict[str, Any]], error: Exception | None = None) -> Any:
    def run_tool(executable: Any, args: Sequence[str], **options: Any) -> ToolRun:
        calls.append({"executable": executable, "args": list(args), **options})
        if error is not None:
            raise error
        return _run(args, out="uv 0.13.7\n")

    return run_tool


def test_real_uv_keeps_the_users_data_home_and_a_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(install, "resolve_executable", lambda name: Path("uv"))
    monkeypatch.setattr(install, "run_tool", _fake_run_tool(calls))
    install._real_uv(tmp_path)(["--version"])
    (call,) = calls
    assert call["inherit"] == ("XDG_DATA_HOME",)  # uv's managed Pythons, nothing else (r1 U3)
    assert call["timeout"] == install._UV_TIMEOUT
    assert call["cwd"] == tmp_path


def test_a_uv_that_cannot_run_is_an_install_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from infra.domain.results import Failed, Finding

    timeout = Finding(
        source="tools.runner", severity="error", code="TOOL-TIMEOUT-001", message="uv timed out."
    )
    monkeypatch.setattr(install, "resolve_executable", lambda name: Path("uv"))
    monkeypatch.setattr(install, "run_tool", _fake_run_tool([], Failed(timeout)))
    with pytest.raises(install._Stop) as stop:
        install._real_uv(tmp_path)(["--version"])
    assert stop.value.finding.code == "TOOL-INSTALL-001"  # r1 U6
    assert "uv timed out." in stop.value.finding.message
    assert "Nothing was installed" in stop.value.finding.message


def test_a_directory_that_cannot_be_listed_does_not_stop_the_install(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Cleanup is best effort: before the fix this was UnboundLocalError (review r2, U1).
    world.bin.mkdir(parents=True)
    iterdir = Path.iterdir

    def refuse(self: Path) -> Any:
        if self == world.bin:
            raise PermissionError(13, "Permission denied", str(self))
        return iterdir(self)

    monkeypatch.setattr(Path, "iterdir", refuse)
    result = world.run(["conftest"])
    assert _codes(result) == []
    assert [(a.name, a.action) for a in result.actions] == [("conftest", "installed")]


# --- a foreign Checkov first on PATH (plan Z1.1.12, P4) --------------------------------


def test_a_foreign_checkov_first_on_path_is_a_warning(world: World, tmp_path: Path) -> None:
    # Acceptance of Z1.1.12: a uv tool wrapper in the bin-dir, on every system.
    wrapper = uv_tool_wrapper(world.bin, tmp_path / "uv-tools")
    result = world.run(["checkov"])
    assert _codes(result) == ["TOOL-INSTALL-003"]  # one finding for the file (P4)
    finding = result.findings[0]
    assert finding.severity == "warning"
    assert str(wrapper) in finding.message
    assert "uv tool uninstall checkov" in finding.message
    assert "plan " not in finding.message  # no internal references for users (r1, D1)
    if sys.platform == "win32":
        assert f"{wrapper}.cmd" in finding.message  # the same files doctor names (r1, D3)
    assert [(a.name, a.action) for a in result.actions] == [("checkov", "installed")]


@POSIX_ONLY
def test_a_foreign_checkov_before_the_bin_dir_is_a_warning(world: World, tmp_path: Path) -> None:
    # Before Z1.1.12 nothing looked beyond <bin-dir>/checkov (research F3).
    other = tmp_path / "earlier-bin"
    wrapper = uv_tool_wrapper(other, tmp_path / "uv-tools")
    result = world.run(["checkov"], path=os.pathsep.join([str(other), str(world.bin)]))
    assert _codes(result) == ["TOOL-INSTALL-003"]
    assert str(wrapper) in result.findings[0].message
    assert (world.bin / "checkov").is_symlink()  # infra's own link is made all the same


def test_infra_s_own_checkov_first_on_path_is_no_warning(world: World) -> None:
    # The miss case: the link (POSIX) or nothing at all (Windows) in the bin-dir.
    assert _codes(world.run(["checkov"])) == []


def test_without_checkov_selected_a_foreign_one_is_not_judged(world: World, tmp_path: Path) -> None:
    uv_tool_wrapper(world.bin, tmp_path / "uv-tools")
    assert "TOOL-INSTALL-003" not in _codes(world.run(["tofu"]))


def test_the_final_doctor_gets_the_same_path(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    # Review r1, D3: tests with an explicit PATH judge what doctor judges.
    seen: list[dict[str, Any]] = []

    def check_tools(lock: Any, names: Sequence[str], **options: Any) -> list[Any]:
        seen.append(options)
        return []

    monkeypatch.setattr(doctor, "check_tools", check_tools)
    world.run(["tofu"])
    assert seen == [{"path_env": str(world.bin)}]
