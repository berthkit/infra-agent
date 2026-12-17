"""The installed ``infra`` command and ``python -m infra``, checked on raw bytes."""

import json
import os
import subprocess
import sys
import sysconfig
from collections.abc import Callable
from importlib.metadata import version
from pathlib import Path

import pytest

EnvBuilder = Callable[..., dict[str, str]]

_SCRIPT = Path(sysconfig.get_path("scripts")) / ("infra.exe" if os.name == "nt" else "infra")
_SCHEMA = Path(__file__).resolve().parents[1] / "golden" / "spec.schema.json"
_LAUNCHERS = {
    "module": [sys.executable, "-m", "infra"],
    "script": [str(_SCRIPT)],
}


def _run(
    launcher: list[str], args: list[str], env: dict[str, str], cwd: Path | None = None
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [*launcher, *args], capture_output=True, env=env, cwd=cwd, timeout=60, check=False
    )


@pytest.fixture(params=sorted(_LAUNCHERS))
def launcher(request: pytest.FixtureRequest) -> list[str]:
    return _LAUNCHERS[request.param]


def test_script_is_installed() -> None:
    assert _SCRIPT.is_file()


def test_version(launcher: list[str], subprocess_env: EnvBuilder) -> None:
    proc = _run(launcher, ["--version"], subprocess_env())
    assert proc.returncode == 0
    assert proc.stdout == f"infra {version('berthkit')}\n".encode()


def test_usage_error_exits_one(launcher: list[str], subprocess_env: EnvBuilder) -> None:
    proc = _run(launcher, ["--bogus"], subprocess_env())
    assert proc.returncode == 1
    assert b"[CLI-USAGE-001]" in proc.stderr


def test_stderr_is_utf8_with_lf(launcher: list[str], subprocess_env: EnvBuilder) -> None:
    proc = _run(launcher, ["spec", "zażółć"], subprocess_env())
    assert proc.returncode == 1
    assert "zażółć" in proc.stderr.decode("utf-8")
    assert b"\r\n" not in proc.stderr


def test_json_stdout_is_one_utf8_document_with_lf(
    launcher: list[str], subprocess_env: EnvBuilder
) -> None:
    proc = _run(launcher, ["--json", "spec", "zażółć"], subprocess_env())
    assert proc.returncode == 1
    assert b"\r\n" not in proc.stdout
    envelope = json.loads(proc.stdout.decode("utf-8"))
    assert envelope["exit_code"] == 1
    assert "zażółć" in envelope["findings"][0]["message"]
    assert proc.stderr == b""


def test_spec_schema_prints_the_bytes_of_the_golden(
    launcher: list[str], subprocess_env: EnvBuilder, tmp_path: Path
) -> None:
    """A redirected file is the schema itself, also in a broken client repository."""
    (tmp_path / "client.yaml").write_text("{not: [valid", encoding="utf-8", newline="\n")
    control = _run(launcher, ["context"], subprocess_env(), tmp_path)
    assert (control.returncode, control.stdout) == (1, b"")
    proc = _run(launcher, ["spec", "schema"], subprocess_env(), tmp_path)
    assert (proc.returncode, proc.stderr) == (0, b"")
    assert proc.stdout == _SCHEMA.read_bytes()
    assert proc.stdout.startswith(b"{\n") and b"\r" not in proc.stdout  # no BOM, LF


_CI_ENV = {"GITHUB_ACTIONS": "1", "FORCE_COLOR": "1", "PY_COLORS": "1", "TERMINAL_WIDTH": "40"}

# On Windows rich treats a pipe as a legacy console and colours through the console
# API instead of ANSI codes. Turning that detection off makes both tests below
# meaningful on Windows as well as on Linux.
_NO_LEGACY_WINDOWS = "import rich.console\nrich.console.detect_legacy_windows = lambda: False\n"

_INFRA = _NO_LEGACY_WINDOWS + "from infra.cli.main import entrypoint\nentrypoint()\n"
_ANSI = b"\x1b["

_RICH_APP = (
    _NO_LEGACY_WINDOWS
    + """
import typer

app = typer.Typer(rich_markup_mode="rich", add_completion=False)


@app.command()
def hello(name: str) -> None:
    "Say [bold]hello[/bold]."


app(["--help"])
"""
)


@pytest.mark.parametrize("args", [["--help"], ["--bogus"], []], ids=["help", "bogus", "bare"])
def test_no_ansi_codes_under_ci_variables(args: list[str], subprocess_env: EnvBuilder) -> None:
    proc = _run([sys.executable, "-c", _INFRA], args, subprocess_env(**_CI_ENV))
    assert proc.returncode in {0, 1}
    assert b"Usage:" in proc.stdout + proc.stderr or b"No such option" in proc.stderr
    assert _ANSI not in proc.stdout + proc.stderr


def test_control_rich_app_emits_ansi_under_ci_variables(subprocess_env: EnvBuilder) -> None:
    # Proves the environment above really forces colours, so the test before can fail.
    proc = _run([sys.executable, "-c", _RICH_APP], [], subprocess_env(**_CI_ENV))
    assert proc.returncode == 0
    assert _ANSI in proc.stdout


@pytest.mark.parametrize("arg", ["~", "%PATH%", "*"])
def test_arguments_are_not_expanded(arg: str, subprocess_env: EnvBuilder) -> None:
    # Typer expands ~, %VAR% and globs on Windows unless argv is passed explicitly.
    proc = _run(_LAUNCHERS["script"], ["spec", arg], subprocess_env())
    assert proc.returncode == 1
    assert f"No such command '{arg}'" in proc.stderr.decode("utf-8")


_WRITES_STDOUT = pytest.mark.parametrize(
    "args",
    [["--version"], ["--help"], ["--json", "spec"], ["spec", "schema"]],
    ids=["version", "help", "json", "schema"],
)


@_WRITES_STDOUT
def test_closed_stdout_pipe_exits_one_quietly(
    launcher: list[str], args: list[str], subprocess_env: EnvBuilder
) -> None:
    # The reader is gone before anything is written: Linux reports EPIPE, Windows EINVAL.
    read_end, write_end = os.pipe()
    os.close(read_end)
    try:
        proc = subprocess.run(
            [*launcher, *args],
            stdout=write_end,
            stderr=subprocess.PIPE,
            env=subprocess_env(),
            timeout=60,
            check=False,
        )
    finally:
        os.close(write_end)
    assert proc.returncode == 1
    assert proc.stderr == b""


@pytest.mark.skipif(not Path("/dev/full").exists(), reason="needs /dev/full (Linux)")
@_WRITES_STDOUT
def test_full_disk_on_stdout_exits_one_without_trace(
    launcher: list[str], args: list[str], subprocess_env: EnvBuilder
) -> None:
    with Path("/dev/full").open("wb") as full:
        proc = subprocess.run(
            [*launcher, *args],
            stdout=full,
            stderr=subprocess.PIPE,
            env=subprocess_env(),
            timeout=60,
            check=False,
        )
    assert proc.returncode == 1
    assert b"[CLI-OUTPUT-001]" in proc.stderr
    assert b"Traceback" not in proc.stderr
