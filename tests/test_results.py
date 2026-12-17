"""Tests for the result types: Location, Finding, CheckResult and Blocked."""

import pickle
import warnings
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from infra.domain.results import (
    Blocked,
    CheckResult,
    Failed,
    Finding,
    Location,
    Severity,
    first_line,
    sanitize_text,
)


def _finding(**overrides: Any) -> Finding:
    fields: dict[str, Any] = {
        "source": "guard.account",
        "severity": "blocked",
        "code": "GUARD-ACCOUNT-001",
        "message": "Account mismatch.",
    }
    fields.update(overrides)
    return Finding.model_validate(fields)


# --- Finding ----------------------------------------------------------------


def test_valid_finding_with_location() -> None:
    finding = _finding(location={"path": "client.yaml", "line": 3})
    assert finding.location == Location(path="client.yaml", line=3)


def test_location_defaults_to_none() -> None:
    assert _finding().location is None


@pytest.mark.parametrize(
    "code",
    ["GUARD-ACCOUNT-1", "guard-account-001", "GUARD-S3-001", "CKV_AWS_18", "GUARD-001", ""],
)
def test_code_must_match_area_name_number(code: str) -> None:
    with pytest.raises(ValidationError):
        _finding(code=code)


@pytest.mark.parametrize("source", ["", "Guard", "1cli", "cli tool"])
def test_source_must_be_lowercase_identifier(source: str) -> None:
    with pytest.raises(ValidationError):
        _finding(source=source)


def test_unknown_severity_is_rejected() -> None:
    with pytest.raises(ValidationError):
        _finding(severity="fatal")


def test_empty_message_is_rejected() -> None:
    with pytest.raises(ValidationError):
        _finding(message="")


def test_extra_fields_are_forbidden() -> None:
    with pytest.raises(ValidationError):
        _finding(rule="CKV_AWS_18")


def test_finding_is_frozen() -> None:
    finding = _finding()
    with pytest.raises(ValidationError):
        finding.code = "GUARD-ACCOUNT-002"  # type: ignore[misc]


# --- text fields ------------------------------------------------------------

REJECTED_CHARACTERS = {
    "lf": "\n",
    "cr": "\r",
    "tab": "\t",
    "vt": "\v",
    "ff": "\f",
    "nel": "\x85",
    "line-sep": "\u2028",
    "para-sep": "\u2029",
    "ansi": "\x1b[2K",
    "rlo": "\u202e",
    "lri": "\u2066",
    "zwsp": "\u200b",
    "lrm": "\u200e",
    "bom": "\ufeff",
}


def _with_text(field: str, text: str) -> Finding:
    if field == "message":
        return _finding(message=f"a{text}b")
    location: dict[str, Any] = {field: f"a{text}b"}
    return _finding(location=location)


@pytest.mark.parametrize("field", ["message", "path", "field", "address"])
@pytest.mark.parametrize("char", REJECTED_CHARACTERS.values(), ids=REJECTED_CHARACTERS.keys())
def test_text_fields_reject_control_and_format_characters(field: str, char: str) -> None:
    with pytest.raises(ValidationError):
        _with_text(field, char)


@pytest.mark.parametrize("field", ["message", "field", "address"])
def test_text_fields_accept_unicode_letters_and_symbols(field: str) -> None:
    text = " zażółć ✓ "
    assert _with_text(field, text) is not None


def test_sanitize_text_escapes_rejected_characters() -> None:
    assert sanitize_text("a\nb\u202ec\x1b") == "a\\u000ab\\u202ec\\u001b"
    assert sanitize_text("zażółć ✓") == "zażółć ✓"


@pytest.mark.parametrize("char", REJECTED_CHARACTERS.values(), ids=REJECTED_CHARACTERS.keys())
def test_sanitized_text_is_always_accepted(char: str) -> None:
    assert _finding(message=sanitize_text(f"x{char}y")).message.startswith("x\\u")


# --- Location ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("fields", "rendered"),
    [
        ({"path": "a.tf"}, "a.tf"),
        ({"path": "stages/x/a.tf", "line": 12}, "stages/x/a.tf:12"),
        ({"path": "a.tf", "line": 12, "column": 3}, "a.tf:12:3"),
        ({"field": "spec.components[1].domain"}, "spec.components[1].domain"),
        ({"address": "module.x.aws_s3_bucket.this"}, "module.x.aws_s3_bucket.this"),
        (
            {"path": "spec.yaml", "line": 4, "field": "spec.components[1].domain"},
            "spec.yaml:4 spec.components[1].domain",
        ),
    ],
)
def test_valid_locations_and_rendering(fields: dict[str, Any], rendered: str) -> None:
    assert Location.model_validate(fields).render() == rendered


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"line": 1},
        {"path": "a.tf", "column": 1},
        {"path": "a.tf", "line": 0},
        {"path": "a.tf", "line": 1, "column": 0},
        {"path": "C:\\x"},
        {"path": "a\\b"},
        {"path": "/abs"},
        {"path": "C:/x"},
        {"path": ""},
        {"path": "./a"},
        {"path": "a/./b"},
        {"path": "a/../b"},
        {"path": ".."},
        {"path": "a//b"},
        {"path": "a/"},
        {"field": ""},
        {"address": ""},
        {"path": "a.tf", "url": "x"},
    ],
    ids=str,
)
def test_invalid_locations(fields: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Location.model_validate(fields)


def test_location_field_name_raises_no_pydantic_warning() -> None:
    # Guards the name "field" against a future Pydantic release that reserves it.
    with warnings.catch_warnings():
        warnings.simplefilter("error")

        class Probe(BaseModel):
            field: str | None = None

    assert Probe(field="x").field == "x"


# --- sorting ----------------------------------------------------------------

_VARIANTS: list[Location | None] = [
    None,
    Location(path="a.tf"),
    Location(path="b.tf"),
    Location(path="a.tf", line=1),
    Location(path="a.tf", line=2),
    Location(path="a.tf", line=2, column=1),
    Location(path="a.tf", line=2, column=2),
    Location(field="x"),
    Location(field="y"),
    Location(address="a"),
    Location(address="b"),
    Location(path="a.tf", field="x"),
]


def test_sort_key_is_a_total_order() -> None:
    findings = [_finding(severity="warning", location=loc) for loc in _VARIANTS]
    assert len({f.sort_key() for f in findings}) == len(findings)


def _orderings(items: list[Finding]) -> list[list[Finding]]:
    # Every rotation, forwards and backwards: each item lands first and last.
    rotations = [items[k:] + items[:k] for k in range(len(items))]
    return rotations + [list(reversed(r)) for r in rotations]


def test_check_result_order_does_not_depend_on_input_order() -> None:
    findings = [_finding(severity="warning", location=loc) for loc in _VARIANTS]
    expected = CheckResult.of("probe", findings)
    for order in _orderings(findings):
        assert CheckResult.of("probe", order) == expected


def test_severity_ranks_before_everything_else() -> None:
    order: list[Severity] = ["info", "warning", "approval_required", "blocked", "error"]
    result = CheckResult.of("probe", [_finding(severity=s, source="z") for s in order])
    assert [f.severity for f in result.findings] == list(reversed(order))


# --- CheckResult ------------------------------------------------------------


@pytest.mark.parametrize(
    ("severities", "passed"),
    [
        ([], True),
        (["warning", "info"], True),
        (["error"], False),
        (["blocked"], False),
        (["approval_required", "info"], False),
    ],
)
def test_passed_follows_severities(severities: list[Severity], passed: bool) -> None:
    assert CheckResult.of("probe", [_finding(severity=s) for s in severities]).passed is passed


def test_inconsistent_passed_is_rejected() -> None:
    with pytest.raises(ValidationError, match="passed"):
        CheckResult(check="probe", findings=(_finding(severity="error"),), passed=True)


def test_duplicates_are_kept() -> None:
    finding = _finding(severity="warning")
    assert len(CheckResult.of("probe", [finding, finding]).findings) == 2


def test_check_result_is_hashable_and_frozen() -> None:
    result = CheckResult.of("probe", [_finding()])
    assert hash(result) == hash(CheckResult.of("probe", [_finding()]))
    with pytest.raises(ValidationError):
        result.check = "other"  # type: ignore[misc]


@pytest.mark.parametrize("check", ["", "Tflint", "policy stateful"])
def test_check_name_must_be_lowercase_identifier(check: str) -> None:
    with pytest.raises(ValidationError):
        CheckResult.of(check, [])


# --- Blocked ----------------------------------------------------------------


@pytest.mark.parametrize(
    "severities",
    [
        ["blocked"],
        ["approval_required"],
        ["blocked", "approval_required"],
        ["blocked", "warning", "info"],
    ],
)
def test_blocked_accepts_blocking_findings_with_context(severities: list[Severity]) -> None:
    findings = [_finding(severity=s) for s in severities]
    error = Blocked(*findings, data={"stage": "bootstrap"})
    assert error.findings == tuple(findings)
    assert error.data == {"stage": "bootstrap"}
    assert str(error) == "Account mismatch."


@pytest.mark.parametrize(
    "severities", [[], ["warning"], ["info", "warning"], ["blocked", "error"]], ids=str
)
def test_blocked_rejects_missing_block_or_error(severities: list[Severity]) -> None:
    with pytest.raises(ValueError, match="Blocked"):
        Blocked(*[_finding(severity=s) for s in severities])


@pytest.mark.parametrize(
    "data",
    [{"x": object()}, {"x": float("nan")}, {"x": float("inf")}],
    ids=["object", "nan", "inf"],
)
def test_blocked_validates_data(data: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        Blocked(_finding(), data=data)


def test_blocked_survives_pickle() -> None:
    # A block raised in a worker process must reach main() as a block.
    original = Blocked(_finding(), _finding(severity="warning"), data={"stage": "bootstrap"})
    restored = pickle.loads(pickle.dumps(original))  # noqa: S301 - round trip of our own object
    assert isinstance(restored, Blocked)
    assert restored.findings == original.findings
    assert restored.data == original.data
    assert str(restored) == str(original)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", "No details."),
        ("   ", "No details."),
        ("\n\n", "No details."),
        ("abc", "abc"),
        ("\n\nabc\ndef", "abc"),
        ("\u2028x\u2029y", "x"),
        ("   \n  y  ", "y"),
        ("a\x1bb\nc", r"a\u001bb"),
        ("x\u202ey", r"x\u202ey"),
    ],
    ids=repr,
)
def test_first_line_gives_one_safe_line(text: str, expected: str) -> None:
    line = first_line(text, fallback="No details.")
    assert line == expected
    assert _finding(message=line).message == expected


def test_first_line_sanitizes_the_fallback() -> None:
    assert first_line("", fallback="a\nb") == r"a\u000ab"


# --- Failed -----------------------------------------------------------------


def _error(code: str = "TOOL-TIMEOUT-001") -> Finding:
    return Finding(source="tools.runner", severity="error", code=code, message="Timed out.")


@pytest.mark.parametrize(
    "extra", [[], ["warning"], ["warning", "info"]], ids=["error", "warning", "warning-info"]
)
def test_failed_accepts_errors_with_context(extra: list[Severity]) -> None:
    findings = [_error(), *(_finding(severity=s) for s in extra)]
    error = Failed(*findings)
    assert error.findings == tuple(findings)
    assert str(error) == "Timed out."


@pytest.mark.parametrize(
    "severities",
    [[], ["warning"], ["error", "blocked"], ["error", "approval_required"]],
    ids=str,
)
def test_failed_rejects_missing_error_or_a_block(severities: list[Severity]) -> None:
    findings = [_error() if s == "error" else _finding(severity=s) for s in severities]
    with pytest.raises(ValueError, match="Failed"):
        Failed(*findings)


def test_failed_survives_pickle() -> None:
    original = Failed(_error(), _finding(severity="warning"))
    restored = pickle.loads(pickle.dumps(original))  # noqa: S301 - round trip of our own object
    assert isinstance(restored, Failed)
    assert restored.findings == original.findings
