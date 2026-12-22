"""Result types shared by checks, guards and the CLI.

Rules for producers. They live here and not in class docstrings, because class
docstrings become part of the JSON schema that consumers read.

- ``message`` and ``Location`` fields never contain input values: no secrets, no
  values from ``plan.json`` and no ``snippet.values`` from OpenTofu. Build messages
  from Pydantic errors with ``errors(include_input=False, include_url=False)``.
- Text fields reject control, format and line-separator characters. Turn text
  taken from tools, arguments or client data into a message with ``first_line``:
  it keeps the first non-blank line and then applies ``sanitize_text``, and it
  returns a fallback for blank text, so a finding never fails validation.
- ``Location.path`` is relative to the root of the client repository, in
  canonical POSIX form.
- ``Location.field`` at client.yaml, project.yaml or spec.yaml keeps the syntax of
  the ``--json`` contract (docs/commands/README.md, "--json"; plan Z1.3.9, D5).
- Create results with the constructor or ``model_validate``. ``model_copy(update=...)``
  skips validation.
"""

import unicodedata
from collections.abc import Iterable
from typing import Annotated, Any, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    TypeAdapter,
    field_validator,
    model_validator,
)

Severity = Literal["error", "blocked", "approval_required", "warning", "info"]

# Same order as ADR-010's precedence, then the informational severities.
_SEVERITY_RANK: dict[Severity, int] = {
    "error": 0,
    "blocked": 1,
    "approval_required": 2,
    "warning": 3,
    "info": 4,
}
_BLOCKING: frozenset[Severity] = frozenset({"blocked", "approval_required"})
_FAILING: frozenset[Severity] = frozenset({"error", "blocked", "approval_required"})

# Control, format (incl. bidi overrides and zero-width), surrogate and line or
# paragraph separator characters: they can forge or hide lines on a terminal.
_REJECTED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

_IDENTIFIER = r"^[a-z][a-z0-9_.-]*$"


def _is_rejected(char: str) -> bool:
    return unicodedata.category(char) in _REJECTED_CATEGORIES


def _escape(char: str) -> str:
    code = ord(char)
    return f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}"


def sanitize_text(text: str) -> str:
    """Replace the characters that text fields reject with ``\\uXXXX`` escapes."""
    return "".join(_escape(char) if _is_rejected(char) else char for char in text)


def first_line(text: str, fallback: str) -> str:
    """Return the first non-blank line of ``text``, sanitized, or ``fallback``.

    Lines are split before sanitizing: escaping first would turn every newline
    into ``\\u000a`` and leave nothing to cut.
    """
    for line in text.splitlines():
        if line.strip():
            return sanitize_text(line.strip())
    return sanitize_text(fallback)


def _check_text(value: str) -> str:
    for char in value:
        if _is_rejected(char):
            msg = f"contains a control or format character (U+{ord(char):04X})"
            raise ValueError(msg)
    return value


def _check_repo_path(value: str) -> str:
    if "\\" in value:
        msg = "must use '/' as the separator"
        raise ValueError(msg)
    if value.startswith("/") or value[1:2] == ":":
        msg = "must be relative to the client repository root"
        raise ValueError(msg)
    if any(part in {"", ".", ".."} for part in value.split("/")):
        msg = "must be canonical: no empty, '.' or '..' segments"
        raise ValueError(msg)
    return value


Text = Annotated[str, Field(min_length=1), AfterValidator(_check_text)]
RepoPath = Annotated[Text, AfterValidator(_check_repo_path)]


class Location(BaseModel):
    """Where a finding applies: a file position, a document field or a resource address."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    path: RepoPath | None = None
    line: int | None = Field(default=None, ge=1)
    column: int | None = Field(default=None, ge=1)
    field: Text | None = None
    address: Text | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.line is not None and self.path is None:
            msg = "line requires path"
            raise ValueError(msg)
        if self.column is not None and self.line is None:
            msg = "column requires line"
            raise ValueError(msg)
        if self.path is None and self.field is None and self.address is None:
            msg = "location needs path, field or address"
            raise ValueError(msg)
        return self

    def render(self) -> str:
        """Human-readable form: ``path[:line[:column]] field address``."""
        parts: list[str] = []
        if self.path is not None:
            position = self.path
            if self.line is not None:
                position += f":{self.line}"
            if self.column is not None:
                position += f":{self.column}"
            parts.append(position)
        parts.extend(part for part in (self.field, self.address) if part is not None)
        return " ".join(parts)


class Finding(BaseModel):
    """A single result reported by the tool, with a stable code."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source: str = Field(pattern=_IDENTIFIER)
    severity: Severity
    # OBSZAR-NAZWA-NNN (ADR-010); IDs of external tools' rules never go here.
    code: str = Field(pattern=r"^[A-Z]+-[A-Z]+-[0-9]{3}$")
    message: Text
    location: Location | None = None

    def sort_key(self) -> tuple[int, str, str, bool, str, int, int, str, str, str]:
        """Canonical order; equal keys mean equal findings."""
        loc = self.location
        return (
            _SEVERITY_RANK[self.severity],
            self.source,
            self.code,
            loc is not None,
            (loc.path or "") if loc else "",
            (loc.line or 0) if loc else 0,
            (loc.column or 0) if loc else 0,
            (loc.field or "") if loc else "",
            (loc.address or "") if loc else "",
            self.message,
        )


def _passes(findings: Iterable[Finding]) -> bool:
    return not any(finding.severity in _FAILING for finding in findings)


class CheckResult(BaseModel):
    """The findings of one check in canonical order; passed is false if any of them fails it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    check: str = Field(pattern=_IDENTIFIER)
    findings: tuple[Finding, ...]
    passed: bool

    @field_validator("findings")
    @classmethod
    def _canonical_order(cls, value: tuple[Finding, ...]) -> tuple[Finding, ...]:
        return tuple(sorted(value, key=Finding.sort_key))

    @model_validator(mode="after")
    def _passed_matches_findings(self) -> Self:
        if self.passed != _passes(self.findings):
            msg = "passed does not match the findings"
            raise ValueError(msg)
        return self

    @classmethod
    def of(cls, check: str, findings: Iterable[Finding]) -> Self:
        items = tuple(findings)
        return cls(check=check, findings=items, passed=_passes(items))


_DATA = TypeAdapter(dict[str, JsonValue], config=ConfigDict(allow_inf_nan=False))


class Blocked(Exception):
    """Stops a command because a guard or policy blocked it (exit code 2 or 3, ADR-010).

    Warnings and info gathered before the block travel with it, as does ``data``.
    An error is a failure rather than a decision, so it cannot be part of a block.
    """

    def __init__(self, *findings: Finding, data: dict[str, JsonValue] | None = None) -> None:
        if not any(finding.severity in _BLOCKING for finding in findings):
            msg = "Blocked needs at least one blocked or approval_required finding"
            raise ValueError(msg)
        if any(finding.severity == "error" for finding in findings):
            msg = "Blocked cannot carry an error finding; return or raise the error instead"
            raise ValueError(msg)
        self.findings: tuple[Finding, ...] = findings
        self.data: dict[str, JsonValue] | None = (
            None if data is None else _DATA.validate_python(data)
        )
        first = next(f for f in findings if f.severity in _BLOCKING)
        super().__init__(first.message)

    def __reduce__(self) -> tuple[Any, ...]:
        # Exception pickles as cls(*args), and args holds only the message; rebuild
        # from the findings so a block raised in a worker process stays a block.
        return (_restore_blocked, (self.findings, self.data))


def _restore_blocked(findings: tuple[Finding, ...], data: dict[str, JsonValue] | None) -> Blocked:
    return Blocked(*findings, data=data)


class Failed(Exception):
    """Stops a command because of an error that is not a bug in infra (exit code 1, ADR-010).

    Typical sources are the environment: a missing tool, a timeout, unreadable input.
    Blocks and missing approvals are decisions, so they use ``Blocked`` instead.
    """

    def __init__(self, *findings: Finding) -> None:
        if not any(finding.severity == "error" for finding in findings):
            msg = "Failed needs at least one error finding"
            raise ValueError(msg)
        if any(finding.severity in _BLOCKING for finding in findings):
            msg = "Failed cannot carry a blocked or approval_required finding; raise Blocked"
            raise ValueError(msg)
        self.findings: tuple[Finding, ...] = findings
        first = next(f for f in findings if f.severity == "error")
        super().__init__(first.message)

    def __reduce__(self) -> tuple[Any, ...]:
        return (_restore_failed, (self.findings,))


class LeftBehind(Exception):
    """An unexpected error or an interruption (``cause``) after which a clean-up failed too,
    or after which an interrupted write may have left files changed (``infra render``).

    ``findings`` are the clean-up's warnings and what the write left: without this they would
    be lost with the cause,
    and a file with a secret could stay unnoticed. ``Blocked`` and ``Failed`` carry findings
    themselves, so they are never a cause.
    """

    def __init__(self, cause: BaseException, *findings: Finding) -> None:
        self.cause = cause
        self.findings: tuple[Finding, ...] = findings
        super().__init__("A clean-up failed after an unexpected error or an interruption.")


def _restore_failed(findings: tuple[Finding, ...]) -> Failed:
    return Failed(*findings)
