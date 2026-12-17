"""Exit codes for every command group and every exit-code group (ADR-010)."""

import io
import json
from collections.abc import Callable
from typing import Any

import pytest
import typer

from infra.cli.exit_codes import ExitCode, exit_code_for
from infra.cli.main import build_app, main, write_output
from infra.cli.output import CommandResult, render_findings
from infra.domain.results import Blocked, Failed, Finding, LeftBehind, Location, Severity

GROUPS = ["spec", "stage", "state", "log", "tools"]


def _finding(severity: Severity, code: str = "TEST-PROBE-001") -> Finding:
    return Finding(source="test", severity=severity, code=code, message="Probe.")


def _app_with(command: Callable[..., Any]) -> typer.Typer:
    app = build_app()
    app.command("probe")(command)
    return app


def _envelope(out: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(out)
    return document


# --- command groups ---------------------------------------------------------


@pytest.mark.parametrize("prefix", [[], *[[g] for g in GROUPS]], ids=["infra", *GROUPS])
def test_help_exits_zero(prefix: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main([*prefix, "--help"]) == 0
    captured = capsys.readouterr()
    assert "Usage:" in captured.out
    assert captured.err == ""


@pytest.mark.parametrize("prefix", [[], *[[g] for g in GROUPS]], ids=["infra", *GROUPS])
def test_unknown_option_exits_one(prefix: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main([*prefix, "--bogus"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "No such option: --bogus" in captured.err
    assert "[CLI-USAGE-001]" in captured.err


@pytest.mark.parametrize("prefix", [[], *[[g] for g in GROUPS]], ids=["infra", *GROUPS])
def test_unknown_command_exits_one(prefix: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main([*prefix, "nosuch"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "nosuch" in captured.err
    assert "[CLI-USAGE-001]" in captured.err


@pytest.mark.parametrize("prefix", [[], *[[g] for g in GROUPS]], ids=["infra", *GROUPS])
def test_missing_command_exits_one_with_help_on_stderr(
    prefix: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(prefix) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Usage:" in captured.err
    assert "Missing command." in captured.err


def test_empty_argv_is_passed_as_empty_list(capsys: pytest.CaptureFixture[str]) -> None:
    # If None reached Typer, it would parse pytest's own sys.argv instead.
    assert main([]) == 1
    assert "Missing command." in capsys.readouterr().err


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    from importlib.metadata import version

    assert main(["--version"]) == 0
    assert capsys.readouterr().out == f"infra {version('berthkit')}\n"


def test_help_has_no_shell_completion_options(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == 0
    assert "completion" not in capsys.readouterr().out


# --- exit-code groups -------------------------------------------------------


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        ("error", ExitCode.ERROR),
        ("blocked", ExitCode.BLOCKED),
        ("approval_required", ExitCode.APPROVAL_REQUIRED),
        ("warning", ExitCode.OK),
        ("info", ExitCode.OK),
    ],
)
def test_exit_code_follows_finding_severity(
    severity: Severity, expected: ExitCode, capsys: pytest.CaptureFixture[str]
) -> None:
    def probe() -> CommandResult:
        return CommandResult(findings=[_finding(severity)])

    assert main(["probe"], app=_app_with(probe)) == expected
    assert "[TEST-PROBE-001]" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("severities", "expected"),
    [
        (["blocked", "error"], ExitCode.ERROR),
        (["approval_required", "blocked"], ExitCode.BLOCKED),
        (["warning", "approval_required"], ExitCode.APPROVAL_REQUIRED),
        (["warning", "info"], ExitCode.OK),
        ([], ExitCode.OK),
    ],
)
def test_precedence(severities: list[Severity], expected: ExitCode) -> None:
    assert exit_code_for(_finding(s) for s in severities) == expected


def test_command_text_goes_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    def probe() -> CommandResult:
        return CommandResult(text="done\n")

    assert main(["probe"], app=_app_with(probe)) == 0
    assert capsys.readouterr().out == "done\n"


@pytest.mark.parametrize("value", [None, CommandResult()], ids=["none", "empty-result"])
def test_empty_results_exit_zero(value: CommandResult | None) -> None:
    def probe() -> CommandResult | None:
        return value

    assert main(["probe"], app=_app_with(probe)) == 0


@pytest.mark.parametrize(
    "value", [0, False, True, 7, "ok"], ids=["zero", "false", "true", "seven", "str"]
)
def test_unsupported_return_values_are_internal_errors(
    value: object, capsys: pytest.CaptureFixture[str]
) -> None:
    def probe() -> object:
        return value

    assert main(["--json", "probe"], app=_app_with(probe)) == 1
    envelope = _envelope(capsys.readouterr().out)
    assert envelope["exit_code"] == 1
    assert envelope["findings"][0]["code"] == "CLI-INTERNAL-001"


@pytest.mark.parametrize("code", [0, 3], ids=["exit-0", "exit-3"])
def test_typer_exit_from_command_is_internal_error(
    code: int, capsys: pytest.CaptureFixture[str]
) -> None:
    def probe() -> None:
        raise typer.Exit(code)

    assert main(["--json", "probe"], app=_app_with(probe)) == 1
    assert _envelope(capsys.readouterr().out)["findings"][0]["code"] == "CLI-INTERNAL-001"


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (KeyboardInterrupt(), "Interrupted."),
        (EOFError(), "Aborted."),
        (typer.Abort(), "Aborted."),
    ],
    ids=["keyboard-interrupt", "eof", "abort"],
)
def test_interruptions_exit_one(
    error: BaseException, message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    def probe() -> None:
        raise error

    assert main(["probe"], app=_app_with(probe)) == 1
    err = capsys.readouterr().err
    assert message in err
    assert "[CLI-INTERRUPTED-001]" in err


LEFT = Finding(source="guard", severity="warning", code="GUARD-CLEANUP-002", message="Remove it.")


@pytest.mark.parametrize(
    ("cause", "code"),
    [
        (KeyboardInterrupt(), "CLI-INTERRUPTED-001"),
        (typer.Abort(), "CLI-INTERRUPTED-001"),
        (EOFError(), "CLI-INTERRUPTED-001"),
        (RuntimeError("secret-value"), "CLI-INTERNAL-001"),
    ],
    ids=["ctrl-c", "abort", "eof", "bug"],
)
def test_what_stayed_on_the_disk_is_reported_next_to_the_cause(
    cause: BaseException, code: str, capsys: pytest.CaptureFixture[str]
) -> None:
    def probe() -> None:
        raise LeftBehind(cause, LEFT) from cause

    assert main(["--json", "probe"], app=_app_with(probe)) == 1
    out = capsys.readouterr().out
    assert [f["code"] for f in _envelope(out)["findings"]] == [code, "GUARD-CLEANUP-002"]
    assert "secret-value" not in out
    assert main(["probe"], app=_app_with(probe)) == 1
    err = capsys.readouterr().err
    assert f"[{code}]" in err and "Remove it." in err and "secret-value" not in err


def test_bad_parameter_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    def probe(count: int) -> None:
        del count

    assert main(["probe", "x"], app=_app_with(probe)) == 1
    assert "[CLI-USAGE-001]" in capsys.readouterr().err


def test_other_typer_exception_is_cli_error(capsys: pytest.CaptureFixture[str]) -> None:
    def probe() -> None:
        raise typer.TyperException("Something went wrong.")

    assert main(["probe"], app=_app_with(probe)) == 1
    assert "[CLI-ERROR-001]" in capsys.readouterr().err


def test_unexpected_exception_hides_trace_by_default(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("INFRA_DEBUG", raising=False)

    def probe() -> None:
        raise RuntimeError("secret-value")

    assert main(["probe"], app=_app_with(probe)) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1
    assert "RuntimeError" in err
    assert "secret-value" not in err
    assert "[CLI-INTERNAL-001]" in err


def test_unexpected_exception_shows_trace_with_debug(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("INFRA_DEBUG", "1")

    def probe() -> None:
        raise RuntimeError("boom")

    assert main(["probe"], app=_app_with(probe)) == 1
    err = capsys.readouterr().err
    assert "Traceback" in err
    assert "RuntimeError" in err
    assert "boom" not in err  # frames and types only (plan Z1.3.9, D6)


# --- writing output ---------------------------------------------------------


class _BrokenStream(io.StringIO):
    def __init__(self, error: OSError) -> None:
        super().__init__()
        self._error = error

    def write(self, s: str, /) -> int:
        raise self._error


@pytest.mark.parametrize(
    "error",
    [BrokenPipeError(32, "Broken pipe"), OSError(22, "Invalid argument")],
    ids=["epipe", "einval"],
)
def test_write_output_survives_closed_pipe(error: OSError) -> None:
    assert write_output(_BrokenStream(error), "data\n") is False


def test_write_output_reraises_other_os_errors() -> None:
    with pytest.raises(OSError, match="No space"):
        write_output(_BrokenStream(OSError(28, "No space left on device")), "data\n")


def test_main_returns_one_when_stdout_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdout", _BrokenStream(BrokenPipeError(32, "Broken pipe")))

    def probe() -> CommandResult:
        return CommandResult(text="done\n")

    assert main(["probe"], app=_app_with(probe)) == 1


@pytest.mark.parametrize(
    "error",
    [OSError(22, "Invalid argument"), OSError(28, "No space")],
    ids=["einval", "enospc"],
)
def test_os_errors_from_a_command_are_reported_while_stdout_works(
    error: OSError, capsys: pytest.CaptureFixture[str]
) -> None:
    # EINVAL only means "reader gone" when stdout itself fails; otherwise report it.
    # (EPIPE from a command is caught by Typer itself and ends as SystemExit, F7.)
    def probe() -> None:
        raise error

    assert main(["probe"], app=_app_with(probe)) == 1
    err = capsys.readouterr().err
    assert "OSError" in err
    assert "[CLI-INTERNAL-001]" in err


@pytest.mark.parametrize("argv", [["--version"], ["--help"], ["--json", "spec"], ["spec"]], ids=str)
def test_stdout_write_failure_exits_one_with_one_line(
    argv: list[str], capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # A full disk is not a closed pipe: the reader is still there, so say what failed.
    monkeypatch.setattr("sys.stdout", _BrokenStream(OSError(28, "No space left on device")))
    assert main(argv) == 1
    err = capsys.readouterr().err
    if argv != ["spec"]:  # plain "spec" writes only to stderr, which still works
        assert "[CLI-OUTPUT-001]" in err
        assert "No space left on device" in err
    assert "Traceback" not in err


# --- Blocked and untrusted text (Z1.1.3) -------------------------------------


@pytest.mark.parametrize(
    ("severities", "expected", "status"),
    [
        (["blocked"], ExitCode.BLOCKED, "blocked"),
        (["approval_required"], ExitCode.APPROVAL_REQUIRED, "approval_required"),
        (["warning", "approval_required", "blocked"], ExitCode.BLOCKED, "blocked"),
    ],
)
def test_blocked_from_a_command_sets_exit_code_and_keeps_context(
    severities: list[Severity], expected: ExitCode, status: str, capsys: pytest.CaptureFixture[str]
) -> None:
    findings = [_finding(s, code=f"TEST-PROBE-00{i}") for i, s in enumerate(severities, 1)]

    def probe() -> None:
        raise Blocked(*findings, data={"stage": "bootstrap"})

    assert main(["--json", "probe"], app=_app_with(probe)) == expected
    envelope = _envelope(capsys.readouterr().out)
    assert envelope["status"] == status
    assert [f["code"] for f in envelope["findings"]] == [f.code for f in findings]
    assert envelope["data"] == {"stage": "bootstrap"}


def test_blocked_in_text_mode_lists_findings_on_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    def probe() -> None:
        raise Blocked(_finding("blocked"), _finding("warning", code="TEST-PROBE-002"))

    assert main(["probe"], app=_app_with(probe)) == ExitCode.BLOCKED
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.splitlines() == [
        "Blocked: Probe. [TEST-PROBE-001]",
        "Warning: Probe. [TEST-PROBE-002]",
    ]


@pytest.mark.parametrize(
    "char", ["\u202e", "\u2028", "\x1b", "\n"], ids=["rlo", "lsep", "esc", "lf"]
)
@pytest.mark.parametrize("json_mode", [True, False], ids=["json", "text"])
def test_control_characters_in_arguments_are_escaped(
    char: str, json_mode: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = [f"--x{char}y"]
    assert main(["--json", *argv] if json_mode else argv) == 1
    captured = capsys.readouterr()
    if json_mode:
        finding = _envelope(captured.out)["findings"][0]
        assert finding["code"] == "CLI-USAGE-001"
        assert char not in finding["message"]
    else:
        assert len(captured.err.splitlines()) == 1
        assert char not in captured.err.removesuffix("\n")
        assert "[CLI-USAGE-001]" in captured.err


@pytest.mark.parametrize("value", [float("nan"), float("inf")], ids=["nan", "inf"])
def test_non_finite_data_is_an_internal_error_with_a_valid_envelope(
    value: float, capsys: pytest.CaptureFixture[str]
) -> None:
    def probe() -> CommandResult:
        return CommandResult(data={"x": value})

    assert main(["--json", "probe"], app=_app_with(probe)) == 1
    assert _envelope(capsys.readouterr().out)["findings"][0]["code"] == "CLI-INTERNAL-001"


@pytest.mark.parametrize("data", [{"x": object()}, {"x": float("nan")}], ids=["object", "nan"])
def test_invalid_blocked_data_is_an_internal_error(
    data: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    def probe() -> None:
        raise Blocked(_finding("blocked"), data=data)

    assert main(["--json", "probe"], app=_app_with(probe)) == 1
    assert _envelope(capsys.readouterr().out)["findings"][0]["code"] == "CLI-INTERNAL-001"


def test_n_findings_render_as_n_lines() -> None:
    findings = [
        Finding(
            source="test",
            severity="warning",
            code=f"TEST-PROBE-{i:03d}",
            message="Probe with spaces.",
            location=Location(path="a.tf", line=i, field="f g", address="x y"),
        )
        for i in range(1, 6)
    ]
    assert len(render_findings(findings).splitlines()) == len(findings)


@pytest.mark.parametrize("json_mode", [True, False], ids=["json", "text"])
def test_failed_from_a_command_keeps_its_code(
    json_mode: bool, capsys: pytest.CaptureFixture[str]
) -> None:
    def probe() -> None:
        raise Failed(_finding("error", code="TOOL-TIMEOUT-001"), _finding("warning"))

    argv = ["--json", "probe"] if json_mode else ["probe"]
    assert main(argv, app=_app_with(probe)) == ExitCode.ERROR
    captured = capsys.readouterr()
    if json_mode:
        codes = [f["code"] for f in _envelope(captured.out)["findings"]]
        assert codes == ["TOOL-TIMEOUT-001", "TEST-PROBE-001"]
    else:
        assert "[TOOL-TIMEOUT-001]" in captured.err
        assert "CLI-INTERNAL-001" not in captured.err
