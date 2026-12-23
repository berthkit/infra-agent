"""The reader of ``tofu validate -json``: findings without values, and a block for every
output infra does not know."""

import json
from typing import Any

import pytest

from infra.cli.exit_codes import exit_code_for
from infra.domain.render.generated import GENERATED_FILES
from infra.domain.results import Finding, Location
from infra.domain.tofu import CLI_CONFIG, read_validation, stage_values

DIRECTORY = "projects/shop/envs/dev/stages/files/generated"
MARK = "s3cr3t-value"


def place(filename: str = "main.tf", line: int = 2, column: int = 11) -> dict[str, Any]:
    start = {"line": line, "column": column, "byte": 27}
    return {"filename": filename, "start": start, "end": start}


def diagnostic(severity: str = "error", summary: str = "Bad", **more: Any) -> dict[str, Any]:
    quoted = {"code": MARK, "values": [{"traversal": "var.x", "statement": MARK}]}
    return {
        "severity": severity,
        "summary": summary,
        "detail": f"The value is {MARK}.",
        "range": place(),
        "snippet": quoted,
        **more,
    }


def result(*found: dict[str, Any], **changes: Any) -> dict[str, Any]:
    errors = sum(each["severity"] == "error" for each in found)
    return {
        "format_version": "1.0",
        "valid": errors == 0,
        "error_count": errors,
        "warning_count": len(found) - errors,
        "diagnostics": list(found),
        **changes,
    }


def read(document: object, code: int | None = None, values: Any = ()) -> tuple[Finding, ...]:
    raw = document if isinstance(document, bytes) else json.dumps(document).encode()
    if code is None:
        code = 0 if isinstance(document, dict) and document.get("valid") else 1
    found = read_validation(
        raw, code, directory=DIRECTORY, names=GENERATED_FILES, values=frozenset(values)
    )
    assert all(MARK not in each.model_dump_json() for each in found)
    return found


def test_a_valid_stage_has_no_findings() -> None:
    assert read(result()) == ()


def test_an_error_and_a_warning_lead_to_the_line() -> None:
    summary = "Reference to undeclared module\nsecond line"
    error, warning = read(
        result(
            diagnostic(summary=summary, address="module.x", difference={"a": 1}),
            diagnostic("warning", "Deprecated", range=place("outputs.tf", 1, 1)),
        )
    )
    assert (error.source, error.severity, error.code) == ("tofu", "blocked", "TOFU-VALIDATE-001")
    assert error.message == "Reference to undeclared module"
    assert error.location == Location(path=f"{DIRECTORY}/main.tf", line=2, column=11)
    assert (warning.severity, warning.code) == ("warning", "TOFU-VALIDATE-002")
    assert exit_code_for([error, warning]) == 2 and exit_code_for([warning]) == 0


@pytest.mark.parametrize(
    "filename", [".terraform/modules/assets/main.tf", "../module/main.tf", "C:\\Users\\x\\m.tf", ""]
)
def test_an_error_in_a_module_has_no_path(filename: str) -> None:
    (found,) = read(result(diagnostic(range=place(filename))))
    assert found.location is None and "in the code of a module" in found.message
    assert not filename or filename not in found.message


def test_a_diagnostic_without_a_place_points_at_the_directory() -> None:
    bare = diagnostic(summary=" ")
    del bare["range"]
    (found, known) = read(result(bare, diagnostic(range=place(line=0, column=0))))
    assert found.location == Location(path=DIRECTORY) and "without a text" in found.message
    assert known.location == Location(path=f"{DIRECTORY}/main.tf")


def test_a_summary_with_a_value_of_the_stage_is_not_shown() -> None:
    # The form of the validators of a provider, also when they change the case.
    files = {
        "inputs.auto.tfvars.json": b'{"component_a": {"tags": ["Acme-Logs", "ab"], "n": 12345}}'
    }
    values = stage_values(files)
    assert values == {"Acme-Logs"}  # no key, no number, nothing shorter than three characters
    summary = "expected length of name to be in the range (3 - 63), got acme-logs"
    (found,) = read(result(diagnostic(summary=summary)), values=values)
    assert found.code == "TOFU-VALIDATE-001" and found.location is not None
    assert "acme" not in found.message.lower() and "not shown" in found.message
    (shown,) = read(result(diagnostic(summary="Unsupported argument")), values=values)
    assert shown.message == "Unsupported argument"


@pytest.mark.parametrize("name", ["inputs.auto.tfvars.json", "names.lock.yaml"])
def test_the_values_come_only_from_files_of_a_render(name: str) -> None:
    with pytest.raises(ValueError, match="not one of a render"):
        stage_values({name: b"{"})


GOOD = result(diagnostic())


@pytest.mark.parametrize(
    ("document", "code"),
    [
        ({**GOOD, "format_version": "1.1"}, "TOFU-OUTPUT-001"),
        ({**GOOD, "format_version": "2.0", "new": 1}, "TOFU-OUTPUT-001"),
        ({**GOOD, "format_version": 1.0}, "TOFU-OUTPUT-001"),
        ({k: v for k, v in GOOD.items() if k != "format_version"}, "TOFU-OUTPUT-001"),
        ({k: v for k, v in GOOD.items() if k != "error_count"}, "TOFU-OUTPUT-002"),
        ({**GOOD, "new": 1}, "TOFU-OUTPUT-002"),
        ({**GOOD, "error_count": True}, "TOFU-OUTPUT-002"),
        (result(diagnostic(new=1)), "TOFU-OUTPUT-002"),
        (result(diagnostic("fatal")), "TOFU-OUTPUT-002"),
        ({**GOOD, "valid": True}, "TOFU-OUTPUT-002"),
        ({**GOOD, "error_count": 0}, "TOFU-OUTPUT-002"),
        ({**GOOD, "warning_count": 1}, "TOFU-OUTPUT-002"),
        (json.dumps(GOOD).encode()[:-2], "TOFU-OUTPUT-002"),
        (b"Warning: x\n" + json.dumps(GOOD).encode(), "TOFU-OUTPUT-002"),
        (b'{"format_version": "1.0", "format_version": "1.0"}', "TOFU-OUTPUT-002"),
        (b"[]", "TOFU-OUTPUT-002"),
        (b"", "TOFU-OUTPUT-002"),
        (b"\xff", "TOFU-OUTPUT-002"),
    ],
)
def test_an_unknown_output_blocks(document: object, code: str) -> None:
    (found,) = read(document)
    assert (found.code, found.severity) == (code, "blocked")


@pytest.mark.parametrize(("document", "code"), [(result(), 1), (GOOD, 0), (GOOD, 2), (GOOD, -9)])
def test_an_exit_code_that_disagrees_blocks(document: object, code: int) -> None:
    (found,) = read(document, code)
    assert found.code == "TOFU-OUTPUT-002"


def test_the_configuration_of_the_command_line_leaves_only_the_registry() -> None:
    assert CLI_CONFIG == "provider_installation {\n  direct {}\n}\n"
