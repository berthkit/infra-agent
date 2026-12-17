"""Command results, the ``--json`` envelope and their rendering."""

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from infra.cli.exit_codes import ExitCode
from infra.domain.results import Finding, Severity
from infra.domain.serialization import dumps_json

Status = Literal["ok", "error", "blocked", "approval_required"]

STATUS_BY_EXIT_CODE: dict[ExitCode, Status] = {
    ExitCode.OK: "ok",
    ExitCode.ERROR: "error",
    ExitCode.BLOCKED: "blocked",
    ExitCode.APPROVAL_REQUIRED: "approval_required",
}

_LABELS: dict[Severity, str] = {
    "error": "Error",
    "blocked": "Blocked",
    "approval_required": "Approval required",
    "warning": "Warning",
    "info": "Info",
}


class CommandResult(BaseModel):
    """What a command returns; only ``main`` writes it out."""

    # NaN and Infinity fail here, inside the command, instead of while printing.
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    findings: list[Finding] = Field(default_factory=list)
    data: dict[str, JsonValue] | None = None
    # Human-readable output for text mode; never part of the JSON envelope.
    text: str | None = None


class Envelope(BaseModel):
    """The single JSON document printed on stdout in ``--json`` mode."""

    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)

    # Named schema_id because "schema" shadows a BaseModel attribute.
    schema_id: Literal["infra.cli/v0"] = Field(default="infra.cli/v0", alias="schema")
    status: Status
    exit_code: ExitCode
    findings: list[Finding]
    data: dict[str, JsonValue] | None

    @model_validator(mode="after")
    def _status_matches_exit_code(self) -> Self:
        if STATUS_BY_EXIT_CODE[self.exit_code] != self.status:
            msg = f"status {self.status!r} does not match exit code {int(self.exit_code)}"
            raise ValueError(msg)
        return self

    @classmethod
    def from_result(cls, exit_code: ExitCode, result: CommandResult) -> Self:
        return cls(
            status=STATUS_BY_EXIT_CODE[exit_code],
            exit_code=exit_code,
            findings=result.findings,
            data=result.data,
        )


def render_json(envelope: Envelope) -> str:
    return dumps_json(envelope.model_dump(mode="json", by_alias=True))


def render_findings(findings: list[Finding]) -> str:
    """Render findings for stderr, one per line: ``<Label>: <message> [<code>] (<location>)``."""
    lines = []
    for finding in findings:
        line = f"{_LABELS[finding.severity]}: {finding.message} [{finding.code}]"
        if finding.location is not None:
            line += f" ({finding.location.render()})"
        lines.append(line + "\n")
    return "".join(lines)
