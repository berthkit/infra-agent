"""When the body of a cloud command may run (plan Z1.2.6, D2, D3).

A second gate outside the guard, so the guard's own ``tool_env_allowed`` is never the only
check: the body runs only when the guard's result has no ``error``, no ``blocked`` and no
``approval_required`` finding and the guard handed out tofu's environment. The rule looks
at severities only, never at codes, so the bootstrap exception (``GUARD-BOOTSTRAP-001``,
which ``guard_aws`` lets through to its caller) stops a body as well until Z1.5.8 adds an
explicit declaration that a command asks for that approval. No environment without a
stopping finding is a bug in infra: ``GUARD-ENFORCE-001`` (fail-closed).
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from infra.domain.results import Finding, Severity

SOURCE: Final = "guard"
ENFORCE: Final = "GUARD-ENFORCE-001"
STOPPING: Final[frozenset[Severity]] = frozenset({"error", "blocked", "approval_required"})


@dataclass(frozen=True)
class BodyGate:
    """Whether the body runs; ``findings`` explains a stop the guard did not explain."""

    runs: bool
    findings: tuple[Finding, ...] = ()


def enforce_finding() -> Finding:
    message = (
        "The account guard gave no environment for the cloud tools and no finding that"
        " explains why, so the command did not run. This is a bug in infra: report it with"
        " the command."
    )
    return Finding(source=SOURCE, severity="error", code=ENFORCE, message=message)


def body_gate(findings: Sequence[Finding], *, has_tool_env: bool) -> BodyGate:
    """The rules of D2 on the guard's findings and on whether it gave tofu's environment."""
    if any(finding.severity in STOPPING for finding in findings):
        return BodyGate(runs=False)
    if not has_tool_env:
        return BodyGate(runs=False, findings=(enforce_finding(),))
    return BodyGate(runs=True)
