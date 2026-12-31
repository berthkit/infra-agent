"""The strict reader of ``stage.yaml`` (plan Z1.11.1b, D3, D8-D10; ADR-045).

The file is in the client's repository, so it is untrusted data. Before the YAML parser sees
it, every line has to look like a line of the emitter: a parser takes about a minute for 1 MiB
of YAML made for that, and a few seconds for ``LINES_MAX`` lines of this form. After the parser
and the model the bytes are compared with what infra writes for the model, so a diff shows
exactly what infra reads.

Codes: ``STAGE-FILE-001`` (not as infra writes it) and ``STAGE-FILE-002`` (the file of another
stage) block (exit code 2, ADR-010); ``INPUT-READ-001`` and ``INPUT-YAML-001`` (source
``input``) and ``INPUT-SCHEMA-001`` (source ``stage``) are errors. Messages and locations never
hold a value of the file (invariants 8 and 9). No I/O (ADR-028): the port gives the bytes, and
a missing file is its result, never one of this reader (D9).
"""

import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

from pydantic import BaseModel, ValidationError

from infra.domain.human_file import SCHEMA
from infra.domain.log.keys import ChainRef
from infra.domain.results import Finding, Location
from infra.domain.stage_file.model import (
    HEADER,
    HistoryItem,
    StageFile,
    StageMetadata,
    stage_file_bytes,
)
from infra.domain.yaml_input import MAX_BYTES, READ, DataPath, Parsed, parse

__all__ = ["LINES_MAX", "OTHER_FORM", "OTHER_STAGE", "read_stage_file"]

# The largest file infra writes has 1615 lines (DEPENDS_MAX and HISTORY_MAX).
LINES_MAX: Final = 2000
OTHER_FORM: Final = "STAGE-FILE-001"
OTHER_STAGE: Final = "STAGE-FILE-002"
SOURCE: Final = "stage"
# One line of the emitter after the header (D3): its indentation, a plain key, and a value that
# is null, [], a number or a text in quotes of printable ASCII without '"' and '\'. No comment,
# anchor, tag, alias, '<<', directive or empty line fits. Used with fullmatch only.
_KEY = r"[A-Za-z_]{1,32}"
_VALUE = r'(?:null|\[\]|[0-9]{1,16}|"[ !#-\[\]-~]{0,256}")'
LINE: Final = re.compile(
    rf"{_KEY}:(?: {_VALUE})?|  {_KEY}: {_VALUE}|    {_KEY}: {_VALUE}|  - (?:{_KEY}: )?{_VALUE}"
)
_RESTORE: Final = (
    " Restore stage.yaml from the history of the repository, or run infra stage sync, which "
    "writes it again from the decision log. See docs/formats/stage.md."
)
_FORM: Final = (
    "stage.yaml is not as infra writes it (a comment, the header, the order or quotes of keys, "
    "the indentation or a character differs), so infra does not trust it." + _RESTORE
)
_CRLF: Final = (
    "stage.yaml is not as infra writes it: it has CRLF line endings, and infra writes LF only. "
    "Add '* text=auto eol=lf' to .gitattributes (infra init writes it) and check the file out "
    "again." + _RESTORE.replace("Restore", "If that does not help, restore", 1)
)
_BOM: Final = (
    "stage.yaml is not as infra writes it: it starts with a byte order mark (BOM), so an "
    "editor saved it." + _RESTORE
)
_PLACE: Final = (
    "stage.yaml belongs to another client, project, environment or stage than its directory. "
    "Never copy the file from one stage to another." + _RESTORE
)
# The words of the format that a location may show; any other key of the file is <key>.
_WORDS: Final = frozenset(
    field.alias or name
    for model in (StageFile, StageMetadata, HistoryItem)
    for name, field in model.model_fields.items()
)
_SCHEMA_TEXT: Final[Mapping[str, str]] = {
    "missing": "This field is required.",
    "extra_forbidden": "Unknown field; see docs/formats/stage.md for the fields.",
    "invalid_key": "Unknown field; see docs/formats/stage.md for the fields.",
    "string_type": "Must be text.",
    "int_type": "Must be a whole number, without quotes.",
    "greater_than_equal": "The number is too small.",
    "less_than_equal": "The number is too large.",
    "tuple_type": "Must be a list.",
    "too_long": "Has too many entries.",
    "model_type": "Must be a mapping.",
    "model_attributes_type": "Must be a mapping.",
}

type _Read = tuple[StageFile | None, tuple[Finding, ...]]


def _shown(path: DataPath) -> str | None:
    """``history[2].status`` with the words of the format only: another key is ``<key>``."""
    text = ""
    for step in path:
        if isinstance(step, int):
            text += f"[{step}]"
        else:
            text += ("." if text else "") + (step if step in _WORDS else "<key>")
    return text or None


def _location(parsed: Parsed, path: DataPath) -> Location:
    line, column = parsed.position(path) or (None, None)
    return Location(path=parsed.path, line=line, column=column, field=_shown(path))


def _error_location(parsed: Parsed, error: Mapping[str, Any]) -> Location:
    path: DataPath = error["loc"]
    found = _location(parsed, path)
    if error["type"] != "invalid_key":
        return found
    # A key YAML reads as a boolean ("true:"): Pydantic gives it as 1, like an index.
    return Location(
        path=found.path, line=found.line, column=found.column, field=_shown((*path[:-1], ""))
    )


def _blocked(code: str, message: str, location: Location) -> _Read:
    found = Finding(
        source=SOURCE, severity="blocked", code=code, message=message, location=location
    )
    return None, (found,)


def _error(source: str, code: str, message: str, location: Location | None) -> Finding:
    return Finding(
        source=source,
        severity="error",
        code=code,
        message=message + _RESTORE,
        location=location,
    )


def _unreadable(message: str, here: Location) -> _Read:
    return None, (_error("input", READ, message, here),)


def _schema_message(error: Mapping[str, Any]) -> str:
    kind, text = str(error["type"]), str(error["msg"])
    if kind in _SCHEMA_TEXT:
        return _SCHEMA_TEXT[kind]
    if kind == "literal_error":  # Pydantic names the expected values only
        return text + "."
    if kind == "value_error":  # the fixed text of the validators
        text = text.removeprefix("Value error, ")
        return text[:1].upper() + text[1:] + "."
    return f"The value is not valid ({kind})."


def _schema(exc: ValidationError, parsed: Parsed) -> _Read:
    found = {
        _error(SOURCE, SCHEMA, _schema_message(error), _error_location(parsed, error))
        for error in exc.errors(include_input=False, include_url=False)
    }
    return None, tuple(sorted(found, key=Finding.sort_key))


def _odd_line(lines: Sequence[str]) -> int | None:
    """The number of the first line infra does not write, or None. The last of ``lines`` is
    what follows the last line break: nothing in a file of infra."""
    *whole, rest = lines
    for number, line in enumerate(whole, start=1):
        if number <= len(HEADER):
            if line != HEADER[number - 1]:
                return number
        elif not LINE.fullmatch(line):
            return number
    return len(lines) if rest or len(whole) <= len(HEADER) else None


def _form_message(lines: Sequence[str], odd: int) -> str:
    """The advice for line ``odd``: a BOM or CRLF elsewhere in the file is not its problem."""
    line = lines[odd - 1]
    if odd < len(lines) and line.endswith("\r"):
        return _CRLF
    return _BOM if odd == 1 and line.startswith("\ufeff") else _FORM


def _changed_line(model: StageFile, lines: Sequence[str]) -> int | None:
    """The first line that differs from what infra writes for ``model``; 0 for a model the
    emitter cannot write, None for the same bytes."""
    try:
        written = stage_file_bytes(model).decode("utf-8").split("\n")
    except ValueError, TypeError, AssertionError:
        return 0
    if written == lines:
        return None
    same = (a == b for a, b in zip(written, lines, strict=False))
    return next((n for n, equal in enumerate(same, start=1) if not equal), 0)


def _other_place(metadata: BaseModel, expected: ChainRef) -> str | None:
    for name in ("client", "project", "environment", "stage"):
        if getattr(metadata, name) != getattr(expected, name):
            return name
    return None


def read_stage_file(data: bytes, path: str, expected: ChainRef) -> _Read:
    """The file in ``data`` (the bytes at ``path``, relative to the root of the repository) of
    the stage ``expected``, and its findings; the model is None when there is any.

    In order, each step ending the read: the size, UTF-8 and the number of lines
    (``INPUT-READ-001``), the form of the lines (``STAGE-FILE-001``), the strict YAML reader
    (``INPUT-YAML-001``), the model (``INPUT-SCHEMA-001``), the bytes against what infra writes
    (``STAGE-FILE-001``), the stage (``STAGE-FILE-002``). Never raises for any bytes; what it
    accepts, ``stage_file`` takes with one more item. ``ValueError`` with fixed text (a bug of
    the caller), for a good file too, when ``path`` is not relative to the root with '/'.

    No field of the result is a proof or a source: status, hashes, ``seq``, ``entry_hash``,
    role, time and ``dependsOn`` come from an untrusted file, and ``author`` is a declaration
    nobody checked. The reader does not compare ``status`` and ``tool_version`` with the last
    item, nor count the items or look for missing ones. A file agrees with the log only when
    the whole file, with None for every ``author``, equals what ``stage_file`` builds from the
    log: ``status`` and ``tool_version`` at the top too, and every field of every item.
    ``dependsOn`` is not in the log; it is compared with ``spec.yaml``.
    """
    try:
        here = Location(path=path)
    except ValidationError:  # its text repeats the path
        msg = "the path of stage.yaml must be relative to the root of the repository, with '/'"
        raise ValueError(msg) from None
    if len(data) > MAX_BYTES:
        return _unreadable("The file is larger than 1 MiB.", here)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return _unreadable("The file is not UTF-8.", here)
    # One list for the limit and for the form, split at LF alone: a CR or U+2028 stays in its
    # line and never fits, so the parser sees no more lines than were counted (WI-3).
    lines = text.split("\n")
    if len(lines) - (lines[-1] == "") > LINES_MAX:
        return _unreadable(f"The file has more than {LINES_MAX} lines.", here)
    odd = _odd_line(lines)
    if odd is not None:
        return _blocked(OTHER_FORM, _form_message(lines, odd), Location(path=path, line=odd))
    parsed = parse(text, path)
    if parsed.findings:
        return None, tuple(_error(f.source, f.code, f.message, f.location) for f in parsed.findings)
    try:
        model = StageFile.model_validate(parsed.data)
    except ValidationError as exc:
        return _schema(exc, parsed)
    changed = _changed_line(model, lines)
    if changed is not None:
        return _blocked(OTHER_FORM, _FORM, Location(path=path, line=changed or None))
    other = _other_place(model.metadata, expected)
    if other is not None:
        return _blocked(OTHER_STAGE, _PLACE, _location(parsed, ("metadata", other)))
    return model, ()
