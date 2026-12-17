"""CLI exit codes and their precedence (ADR-010)."""

from collections.abc import Iterable
from enum import IntEnum

from infra.domain.results import Finding, Severity


class ExitCode(IntEnum):
    OK = 0
    ERROR = 1
    BLOCKED = 2
    APPROVAL_REQUIRED = 3


_EXIT_BY_SEVERITY: dict[Severity, ExitCode] = {
    "error": ExitCode.ERROR,
    "blocked": ExitCode.BLOCKED,
    "approval_required": ExitCode.APPROVAL_REQUIRED,
}

# An error hides a block, and a block hides a missing approval.
_PRECEDENCE = (ExitCode.ERROR, ExitCode.BLOCKED, ExitCode.APPROVAL_REQUIRED)


def exit_code_for(findings: Iterable[Finding]) -> ExitCode:
    """Return the exit code for ``findings``; warnings and info never change it."""
    present = {_EXIT_BY_SEVERITY[f.severity] for f in findings if f.severity in _EXIT_BY_SEVERITY}
    for code in _PRECEDENCE:
        if code in present:
            return code
    return ExitCode.OK
