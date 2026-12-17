"""Finding a tool on PATH without ever looking in the current directory."""

import os
import stat
import sys
from pathlib import Path

import pytest

from infra.adapters.tools.runner import resolve_executable

WINDOWS = sys.platform == "win32"
SUFFIX = ".exe" if WINDOWS else ""


def _tool(directory: Path, name: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}{SUFFIX}"
    path.write_bytes(b"")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_finds_a_tool_in_an_absolute_path_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tool = _tool(tmp_path / "bin", "faketool")
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    assert resolve_executable("faketool") == tool


def test_never_finds_a_tool_in_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _tool(tmp_path, "faketool")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert resolve_executable("faketool") is None


def test_skips_relative_path_entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _tool(tmp_path / "rel", "faketool")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join(["rel", "", "."]))
    assert resolve_executable("faketool") is None


@pytest.mark.parametrize("name", ["", ".", "..", "bin/faketool", "a\\b"])
def test_rejects_names_with_directories(name: str) -> None:
    assert resolve_executable(name) is None


@pytest.mark.skipif(not WINDOWS, reason="Windows extension rules")
def test_windows_accepts_only_exe_and_com(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "faketool.bat").write_bytes(b"")
    (tmp_path / "faketool.cmd").write_bytes(b"")
    monkeypatch.setenv("PATH", str(tmp_path))
    assert resolve_executable("faketool") is None
    com = tmp_path / "faketool.com"
    com.write_bytes(b"")
    assert resolve_executable("faketool") == com


@pytest.mark.skipif(WINDOWS, reason="execute permission exists only on POSIX")
def test_posix_skips_files_without_execute_permission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "faketool").write_bytes(b"")
    monkeypatch.setenv("PATH", str(tmp_path))
    assert resolve_executable("faketool") is None


def test_an_explicit_path_replaces_the_process_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # tools install and doctor judge the PATH a run was given (plan Z1.1.12, P1).
    given = _tool(tmp_path / "given", "faketool")
    _tool(tmp_path / "process", "faketool")
    monkeypatch.setenv("PATH", str(tmp_path / "process"))
    assert resolve_executable("faketool", str(tmp_path / "given")) == given
    assert resolve_executable("faketool", "") is None  # an empty PATH, not the process one
