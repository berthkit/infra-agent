"""YAML files that a human edits: client.yaml, project.yaml and later spec.yaml.

Plan Z1.2.1, P6. The reader is ``typ='rt'`` (ADR-020), which gives line and column of
every node but accepts tags without complaint (research F18). A pass over the parser's
events therefore runs first and rejects everything that changes a value's meaning
silently or carries instructions: tags, anchors, aliases, merge keys, directives and more
than one document. Only then is the document composed, and turned into plain Python
values with a map of positions.

Messages never contain values from the file, and library exceptions are never chained:
``DuplicateKeyError`` and Pydantic errors carry input values (research F15, F20).
"""

import datetime
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.error import MarkedYAMLError, YAMLError
from ruamel.yaml.events import (
    AliasEvent,
    CollectionStartEvent,
    DocumentStartEvent,
    Event,
    MappingEndEvent,
    MappingStartEvent,
    NodeEvent,
    ScalarEvent,
    SequenceEndEvent,
    SequenceStartEvent,
)

from infra.domain.results import Finding, Location

MAX_BYTES = 1 << 20
# Deeper nesting is rejected before composing: the composer, the conversion and
# Pydantic recurse, and ~400 levels overflow the stack (implementation review r1, 2).
MAX_DEPTH = 32
SOURCE = "input"
READ = "INPUT-READ-001"
SYNTAX = "INPUT-YAML-001"
CONSTRUCT = "INPUT-YAML-002"

DataPath = tuple[str | int, ...]
Position = tuple[int, int]  # line and column, both from 1


@dataclass(frozen=True)
class Scalar:
    """A scalar as the parser resolved it (escapes applied), with its extent in the file."""

    value: str
    start: Position
    end: Position


@dataclass(frozen=True)
class Parsed:
    """A parsed file: ``data`` is None when the file could not be loaded."""

    path: str
    data: object | None
    findings: tuple[Finding, ...]
    scalars: tuple[Scalar, ...]
    # The position of each value, and of the key that names it.
    values: Mapping[DataPath, Position] = field(default_factory=dict)
    keys: Mapping[DataPath, Position] = field(default_factory=dict)

    def position(self, path: Iterable[str | int]) -> Position | None:
        """Where ``path`` is written: its key, else its value, else its nearest parent."""
        steps = tuple(path)
        while True:
            for table in (self.keys, self.values):
                if steps in table:
                    return table[steps]
            if not steps:
                return None
            steps = steps[:-1]


def finding(
    code: str, message: str, path: str, pos: Position | None = None, *, at: str | None = None
) -> Finding:
    line, column = pos if pos is not None else (None, None)
    return Finding(
        source=SOURCE if code.startswith("INPUT-") else "tenancy",
        severity="error",
        code=code,
        message=message,
        location=Location(path=path, line=line, column=column, field=at),
    )


def _mark(error: Exception) -> Position | None:
    mark = error.problem_mark if isinstance(error, MarkedYAMLError) else None
    return None if mark is None else (mark.line + 1, mark.column + 1)


def _syntax(error: Exception) -> str:
    # The class name only: problem texts can quote values (DuplicateKeyError, F20), and
    # so can the ValueError of an impossible date or of a number with too many digits.
    if not isinstance(error, YAMLError):
        return (
            "A value cannot be read: e.g. a date that does not exist or a number with too "
            "many digits; put text values in quotes."
        )
    kind = type(error).__name__
    if kind == "DuplicateKeyError":
        return "A key appears twice in the same mapping."
    if kind == "ComposerError":
        return "The file must hold exactly one YAML document."
    if kind == "ReaderError":
        return "The file contains a character that YAML does not allow (e.g. a control character)."
    return f"The YAML is not valid ({kind})."


@dataclass
class _Level:
    mapping: bool
    expect_key: bool = True


def _start(event: Event) -> Position:
    mark = event.start_mark
    return (mark.line + 1, mark.column + 1)


def _end(event: Event) -> Position:
    mark = event.end_mark
    return (mark.line + 1, mark.column + 1)


def _check_events(events: Iterator[Event], path: str) -> tuple[list[Finding], list[Scalar]]:
    """Reject constructs (P6) and collect every scalar, also before a syntax error. Reading
    stops at the first level over ``MAX_DEPTH`` (plan Z1.3.9b, D8): the cost of the scanner
    grows with the square of the depth, so a small file would hold a command for hours."""
    findings: list[Finding] = []
    scalars: list[Scalar] = []
    stack: list[_Level] = []
    documents = 0
    try:
        for event in events:
            if isinstance(event, DocumentStartEvent):
                documents += 1
                if documents > 1:
                    findings.append(
                        finding(
                            SYNTAX,
                            "The file must hold exactly one YAML document.",
                            path,
                            _start(event),
                        )
                    )
                if event.version is not None or event.tags:
                    message = "Remove the %YAML or %TAG directive."
                    findings.append(finding(CONSTRUCT, message, path, _start(event)))
                continue
            if isinstance(event, (MappingEndEvent, SequenceEndEvent)):
                if stack:
                    stack.pop()
                continue
            if not isinstance(event, NodeEvent):
                continue
            is_key = bool(stack) and stack[-1].mapping and stack[-1].expect_key
            if stack and stack[-1].mapping:
                stack[-1].expect_key = not stack[-1].expect_key
            if isinstance(event, AliasEvent):
                message = "Remove the alias (*name) and write the value in full."
                findings.append(finding(CONSTRUCT, message, path, _start(event)))
                continue
            if event.anchor is not None:
                message = "Remove the anchor (&name) and write values in full."
                findings.append(finding(CONSTRUCT, message, path, _start(event)))
            if getattr(event, "tag", None) is not None:
                message = "Remove the tag (!...) and write a plain value."
                findings.append(finding(CONSTRUCT, message, path, _start(event)))
            if isinstance(event, ScalarEvent):
                scalars.append(Scalar(event.value, _start(event), _end(event)))
                if is_key and event.value == "<<" and event.style is None:
                    message = "Remove the merge key (<<) and write the values in full."
                    findings.append(finding(CONSTRUCT, message, path, _start(event)))
            elif isinstance(event, CollectionStartEvent):
                if is_key:
                    message = "A key must be a plain value, not a list or mapping."
                    findings.append(finding(CONSTRUCT, message, path, _start(event)))
                stack.append(_Level(mapping=isinstance(event, MappingStartEvent)))
                if isinstance(event, SequenceStartEvent):
                    stack[-1].expect_key = False
                if len(stack) > MAX_DEPTH:
                    message = f"Lists and mappings must not nest deeper than {MAX_DEPTH} levels."
                    findings.append(finding(SYNTAX, message, path, _start(event)))
                    return findings, scalars
    except Exception as exc:  # any library error is a finding, never a crash
        findings.append(finding(SYNTAX, _syntax(exc), path, _mark(exc)))
    return findings, scalars


def _plain(
    node: Any, here: DataPath, values: dict[DataPath, Position], keys: dict[DataPath, Position]
) -> object:
    """``rt`` nodes as plain values, recording positions (ruamel counts from 0)."""
    if isinstance(node, CommentedMap):
        out: dict[object, object] = {}
        for key, value in node.items():
            plain_key = _scalar(key)
            step = plain_key if isinstance(plain_key, (str, int)) else str(plain_key)
            child = (*here, step)
            try:
                k_line, k_col = node.lc.key(key)
                v_line, v_col = node.lc.value(key)
            except AttributeError, KeyError, TypeError:
                pass
            else:
                keys[child] = (k_line + 1, k_col + 1)
                values[child] = (v_line + 1, v_col + 1)
            out[plain_key] = _plain(value, child, values, keys)
        return out
    if isinstance(node, CommentedSeq):
        items: list[object] = []
        for index, value in enumerate(node):
            child = (*here, index)
            try:
                line, col = node.lc.item(index)
            except AttributeError, KeyError, TypeError, IndexError:
                pass
            else:
                values[child] = (line + 1, col + 1)
            items.append(_plain(value, child, values, keys))
        return items
    return _scalar(node)


def _scalar(node: Any) -> object:
    # ScalarBoolean subclasses int, so bool goes first; the rt subclasses become builtins.
    if node is None or isinstance(node, bool):
        return node
    if isinstance(node, int):
        return bool(node) if type(node).__name__ == "ScalarBoolean" else int(node)
    if isinstance(node, float):
        return float(node)
    if isinstance(node, datetime.datetime):
        return datetime.datetime.fromisoformat(node.isoformat())
    if isinstance(node, datetime.date):
        return datetime.date.fromisoformat(node.isoformat())
    if isinstance(node, str):
        return str(node)
    return node


def parse(text: str, path: str) -> Parsed:
    """Check constructs, then load. Never raises; problems are in ``findings``.

    ``data`` is None both for a file that could not be loaded (with findings) and for an
    empty one (no findings): the model then reports that it needs a mapping.
    """
    findings, scalars = _check_events(YAML(typ="rt", pure=True).parse(text), path)
    if findings:
        return Parsed(path, None, tuple(findings), tuple(scalars))
    values: dict[DataPath, Position] = {}
    keys: dict[DataPath, Position] = {}
    try:
        node = YAML(typ="rt", pure=True).load(text)
        data = _plain(node, (), values, keys)
    except Exception as exc:  # e.g. ValueError for 2024-13-45 (review r1, 2)
        problem = finding(SYNTAX, _syntax(exc), path, _mark(exc))
        return Parsed(path, None, (problem,), tuple(scalars))
    return Parsed(path, data, (), tuple(scalars), values, keys)
