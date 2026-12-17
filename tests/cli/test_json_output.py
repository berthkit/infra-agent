"""The ``--json`` flag and the envelope (ADR-010, ADR-020)."""

import json
from typing import Any

import pytest
import typer
from pydantic import ValidationError

from infra.cli.exit_codes import ExitCode
from infra.cli.main import build_app, extract_json_flag, main
from infra.cli.output import STATUS_BY_EXIT_CODE, CommandResult, Envelope, render_json
from infra.domain.results import Finding, Location


def _single_document(out: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads(out)  # fails if stdout holds anything else
    return document


@pytest.mark.parametrize(
    "argv",
    [
        ["--json", "spec"],
        ["spec", "--json"],
        ["--json", "--bogus"],
        ["--bogus", "--json"],
        ["--json"],
    ],
    ids=["before", "after", "bogus-after", "bogus-before", "bare"],
)
def test_usage_errors_give_one_envelope(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(argv) == 1
    captured = capsys.readouterr()
    envelope = _single_document(captured.out)
    assert envelope["schema"] == "infra.cli/v0"
    assert envelope["status"] == "error"
    assert envelope["exit_code"] == 1
    assert [f["code"] for f in envelope["findings"]] == ["CLI-USAGE-001"]
    assert envelope["data"] is None
    assert captured.err == ""


def test_json_after_subcommand_reaches_the_command(capsys: pytest.CaptureFixture[str]) -> None:
    app = build_app()

    @app.command("probe")
    def probe() -> CommandResult:
        return CommandResult(
            findings=[
                Finding(source="test", severity="blocked", code="TEST-PROBE-001", message="x")
            ],
            data={"stage": "bootstrap"},
            text="never printed in JSON mode\n",
        )

    assert main(["probe", "--json"], app=app) == 2
    envelope = _single_document(capsys.readouterr().out)
    assert envelope["status"] == "blocked"
    assert envelope["data"] == {"stage": "bootstrap"}
    assert "text" not in envelope


def test_help_and_version_stay_text_in_json_mode(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--json", "--help"]) == 0
    assert capsys.readouterr().out.startswith("Usage:")
    assert main(["--json", "--version"]) == 0
    assert capsys.readouterr().out.startswith("infra ")


@pytest.mark.parametrize(
    ("argv", "expected_flag", "expected_rest"),
    [
        (["--json", "spec"], True, ["spec"]),
        (["spec", "--json", "x"], True, ["spec", "x"]),
        (["spec", "--", "--json"], False, ["spec", "--", "--json"]),
        (["--json", "--", "--json"], True, ["--", "--json"]),
        (["spec"], False, ["spec"]),
        (["--json=1", "spec"], True, ["--json=1", "spec"]),
        (["spec", "--jsonx"], False, ["spec", "--jsonx"]),
    ],
)
def test_extract_json_flag(argv: list[str], expected_flag: bool, expected_rest: list[str]) -> None:
    assert extract_json_flag(argv) == (expected_flag, expected_rest)


def test_envelope_golden() -> None:
    result = CommandResult(
        findings=[
            Finding(
                source="guard.account",
                severity="blocked",
                code="GUARD-ACCOUNT-001",
                message="Konto się nie zgadza ✓",
                location=Location(path="client.yaml", line=3),
            )
        ],
        data={"stage": "bootstrap", "accounts": ["b", "a"]},
    )
    expected = (
        "{\n"
        '  "data": {\n'
        '    "accounts": [\n'
        '      "b",\n'
        '      "a"\n'
        "    ],\n"
        '    "stage": "bootstrap"\n'
        "  },\n"
        '  "exit_code": 2,\n'
        '  "findings": [\n'
        "    {\n"
        '      "code": "GUARD-ACCOUNT-001",\n'
        '      "location": {\n'
        '        "address": null,\n'
        '        "column": null,\n'
        '        "field": null,\n'
        '        "line": 3,\n'
        '        "path": "client.yaml"\n'
        "      },\n"
        '      "message": "Konto się nie zgadza ✓",\n'
        '      "severity": "blocked",\n'
        '      "source": "guard.account"\n'
        "    }\n"
        "  ],\n"
        '  "schema": "infra.cli/v0",\n'
        '  "status": "blocked"\n'
        "}\n"
    )
    assert render_json(Envelope.from_result(ExitCode.BLOCKED, result)) == expected


@pytest.mark.parametrize("code", list(ExitCode))
def test_from_result_pairs_status_with_exit_code(code: ExitCode) -> None:
    envelope = Envelope.from_result(code, CommandResult())
    assert envelope.status == STATUS_BY_EXIT_CODE[code]


def test_inconsistent_envelope_is_rejected() -> None:
    with pytest.raises(ValidationError, match="does not match"):
        Envelope(status="ok", exit_code=ExitCode.ERROR, findings=[], data=None)


def test_typer_minor_version_is_pinned() -> None:
    # The exit-code table above is verified for Typer 0.27.x only; re-check it on upgrade.
    assert typer.__version__.startswith("0.27.")


@pytest.mark.parametrize("argv", [["--json=1", "spec"], ["spec", "--json=true"]])
def test_json_with_a_value_is_a_usage_error_inside_an_envelope(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(argv) == 1
    captured = capsys.readouterr()
    envelope = _single_document(captured.out)
    assert [f["code"] for f in envelope["findings"]] == ["CLI-USAGE-001"]
    assert captured.err == ""
