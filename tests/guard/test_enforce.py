"""The second gate before the body of a cloud command (plan Z1.2.6, D2; plan-rv r1, warunek 2).

Every stopping severity stops the body, also with tofu's environment present (the direction
that would fail open); no environment without a stopping finding is ``GUARD-ENFORCE-001``.
"""

import ast
from pathlib import Path

import pytest

from infra.domain.guard import enforce
from infra.domain.guard.enforce import ENFORCE, BodyGate, body_gate
from infra.domain.results import Finding, Severity


def finding(severity: Severity, code: str = "GUARD-TEST-001") -> Finding:
    return Finding(source="guard", severity=severity, code=code, message="Probe.")


BOOTSTRAP = finding("approval_required", "GUARD-BOOTSTRAP-001")
STOP = BodyGate(runs=False)


@pytest.mark.parametrize("has_tool_env", [True, False], ids=["with-env", "without-env"])
@pytest.mark.parametrize(
    "findings",
    [
        pytest.param([finding("error")], id="error"),
        pytest.param([finding("blocked")], id="blocked"),
        pytest.param([finding("approval_required", "GUARD-TLS-001")], id="approval"),
        # guard_aws hands out the environment with the bootstrap exception (S8); D2 does not.
        pytest.param([BOOTSTRAP], id="bootstrap-alone"),
        pytest.param([finding("warning"), BOOTSTRAP, finding("info")], id="bootstrap-and-more"),
        pytest.param([finding("error"), finding("blocked")], id="error-and-blocked"),
    ],
)
def test_a_stopping_finding_stops_the_body(findings: list[Finding], has_tool_env: bool) -> None:
    assert body_gate(findings, has_tool_env=has_tool_env) == STOP


@pytest.mark.parametrize(
    "findings",
    [
        pytest.param([], id="none"),
        pytest.param([finding("warning")], id="warning"),
        pytest.param([finding("info"), finding("warning")], id="info-and-warning"),
    ],
)
def test_no_environment_without_a_reason_is_a_bug(findings: list[Finding]) -> None:
    gate = body_gate(findings, has_tool_env=False)
    assert not gate.runs
    (only,) = gate.findings
    assert (only.code, only.severity, only.source) == (ENFORCE, "error", "guard")
    assert "report it" in only.message


@pytest.mark.parametrize(
    "findings",
    [
        pytest.param([], id="none"),
        pytest.param([finding("warning"), finding("info")], id="warning-and-info"),
        # Only the severity counts: a bootstrap code as a warning does not stop (no code rule).
        pytest.param([finding("warning", "GUARD-BOOTSTRAP-001")], id="code-is-not-read"),
    ],
)
def test_the_body_runs_with_the_environment_and_no_stopping_finding(
    findings: list[Finding],
) -> None:
    assert body_gate(findings, has_tool_env=True) == BodyGate(runs=True)


def test_the_gate_does_not_lean_on_the_guards_own_rule() -> None:
    # A change in tool_env_allowed (e.g. for the bootstrap exception) must not loosen D2.
    tree = ast.parse(Path(enforce.__file__).read_text(encoding="utf-8"))
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    assert "tool_env_allowed" not in names | attributes | imported
    assert "code" not in attributes
