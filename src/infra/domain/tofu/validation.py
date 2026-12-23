"""The reader of ``tofu validate -json``: the findings of a stage, without values.

The binary is pinned by its checksum, so another format comes only with another version of
``tofu``: exactly ``format_version`` 1.0 and the keys of OpenTofu 1.13.12 pass
(``internal/command/views/validate.go``, ``internal/command/jsonentities/diagnostic.go``), and
the exit code, ``valid`` and the counts must agree. Anything else blocks: ``TOFU-OUTPUT-001``
for the version, ``TOFU-OUTPUT-002`` for the rest.

A finding has the first line of ``summary`` only; ``detail``, ``snippet`` and ``address`` can
quote a value and never leave this module. A provider can put a value into ``summary`` too, so
a summary with a text value of the stage (``stage_values``) is replaced by a fixed text.
"""

from collections.abc import Collection, Iterator, Mapping
from typing import Any, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from infra.domain.naming import LOCK_PATH, read_names_lock
from infra.domain.render.generated import LOCK_FILE
from infra.domain.render.stack import INPUTS_FILE
from infra.domain.results import Finding, Location, first_line
from infra.domain.state_guard.pulled import NOT_JSON, strict_json

SOURCE: Final = "tofu"
ERROR: Final = "TOFU-VALIDATE-001"
WARNING: Final = "TOFU-VALIDATE-002"
OUTPUT_VERSION: Final = "TOFU-OUTPUT-001"
OUTPUT: Final = "TOFU-OUTPUT-002"
FORMAT_VERSION: Final = "1.0"
_SHORTEST_VALUE: Final = 3  # shorter values are in ordinary words
_ADVICE: Final = "; install the tofu of tools.lock.yaml (infra tools install)"
_HIDDEN: Final = "tofu validate reported a problem; its text has a value of the stage: not shown"
_EMPTY: Final = "tofu validate reported a problem without a text"
_IN_A_MODULE: Final = " (in the code of a module, not in a file of the stage)"


class _Raw(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)


class _Position(_Raw):
    line: int = Field(ge=0)
    column: int = Field(ge=0)
    byte: int = Field(ge=0)


class _Range(_Raw):
    filename: str
    start: _Position
    end: _Position


class _Diagnostic(_Raw):
    severity: Literal["error", "warning"]
    summary: str
    detail: str
    address: str | None = None
    range: _Range | None = None
    snippet: Any = None
    difference: Any = None


class _Result(_Raw):
    format_version: str
    valid: bool
    error_count: int
    warning_count: int
    diagnostics: list[_Diagnostic]

    def consistent(self, returncode: int) -> bool:
        errors = sum(found.severity == "error" for found in self.diagnostics)
        return (
            self.error_count == errors
            and self.warning_count == len(self.diagnostics) - errors
            and self.valid == (errors == 0)
            and returncode == (0 if self.valid else 1)
        )


def output_finding(command: str, reason: str, code: str = OUTPUT) -> Finding:
    """The block for an output of ``tofu command`` that infra cannot trust; fixed texts only."""
    message = f"tofu {command}: {reason}{_ADVICE}"
    return Finding(source=SOURCE, severity="blocked", code=code, message=message)


def _texts(node: object) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, Mapping):
        for value in node.values():
            yield from _texts(value)
    elif isinstance(node, list | tuple):
        for value in node:
            yield from _texts(value)


def stage_values(files: Mapping[str, bytes]) -> frozenset[str]:
    """The text values of the file of inputs and of the lock of names in ``files``, those of
    three characters or more. ``ValueError`` for a file that infra did not render."""
    found: list[str] = []
    if INPUTS_FILE in files:
        inputs = strict_json(files[INPUTS_FILE])
        if inputs is NOT_JSON:
            msg = "the file of inputs is not one of a render"
            raise ValueError(msg)
        found.extend(_texts(inputs))
    if LOCK_FILE in files:
        lock, _ = read_names_lock(files[LOCK_FILE], LOCK_PATH)
        if lock is None:
            msg = "the lock of names is not one of a render"
            raise ValueError(msg)
        found.extend(_texts(lock.model_dump()))
    return frozenset(text for text in found if len(text) >= _SHORTEST_VALUE)


def _finding(
    found: _Diagnostic, directory: str, names: Collection[str], values: Collection[str]
) -> Finding:
    summary = found.summary.casefold()
    hidden = any(value.casefold() in summary for value in values)
    message = _HIDDEN if hidden else first_line(found.summary, _EMPTY)
    location: Location | None = Location(path=directory)
    if found.range is not None and found.range.filename in names:
        start = found.range.start  # 0: tofu knows the file, not the place
        line = start.line or None
        location = Location(
            path=f"{directory}/{found.range.filename}",
            line=line,
            column=(start.column or None) if line else None,
        )
    elif found.range is not None:
        message, location = message + _IN_A_MODULE, None
    return Finding(
        source=SOURCE,
        severity="blocked" if found.severity == "error" else "warning",
        code=ERROR if found.severity == "error" else WARNING,
        message=message,
        location=location,
    )


def read_validation(
    raw: bytes,
    returncode: int,
    *,
    directory: str,
    names: Collection[str],
    values: Collection[str],
) -> tuple[Finding, ...]:
    """The findings of ``raw``, the stdout of ``tofu validate -json`` that ended with
    ``returncode``; empty for a valid stage without warnings. ``directory`` is the path of the
    stage's ``generated/`` in the repository, ``names`` its files, ``values`` the texts that no
    message may repeat."""
    document = strict_json(raw)
    if not isinstance(document, dict):
        return (output_finding("validate", "its result is not one JSON object"),)
    if document.get("format_version") != FORMAT_VERSION:
        reason = f"its result is not in format {FORMAT_VERSION}"
        return (output_finding("validate", reason, OUTPUT_VERSION),)
    try:
        result = _Result.model_validate(document)
    except ValidationError:
        result = None
    if result is None:
        return (output_finding("validate", "its result has unknown or missing fields"),)
    if not result.consistent(returncode):
        reason = "its result contradicts its exit code or its own counts"
        return (output_finding("validate", reason),)
    return tuple(_finding(found, directory, names, values) for found in result.diagnostics)
