"""The bytes of an entry and their strict reading (plan Z1.11.7a, D1-D3).

The bytes are the canonical form (ADR-020): the model as compact JSON with sorted keys,
ASCII only, one LF at the end and no other LF or CR, at most ``MAX_ENTRY_BYTES``. The
chain is computed from the bytes before any parsing: ``entry_hash`` is the SHA-256 of the
raw bytes.

Reading has two levels (P5). The chain header (``schema``, ``seq``, ``prev_hash``,
``kind``, ``client``, ``project``, ``environment``, ``stage``) comes from the JSON object
without the full model, so an entry of a newer version breaks no chain check. The full
interpretation uses the model of v0 and classifies the bytes (conditions 3 and 12):

- ``LOG-ENTRY-001`` when the only deviation is another ``schema``, an unknown ``kind`` or
  fields this version does not know, and the rest is a valid entry in canonical JSON
  (checked for every entry of v0, an unknown kind too; another ``schema`` is not checked);
  in an ``approval`` entry also a document of another ``schema`` or an unknown kind, and
  unknown fields of a known document, with ``document_hash`` the hash of the raw document
  object (plan Z1.8.3a, condition 2);
- ``GUARD-LOG-001`` for anything else that is not the canonical form of a valid v0 entry:
  broken byte rules or header, a wrong or missing value, another form of the same data.

The bytes are untrusted (invariant 9): the size is checked before parsing, and no input
makes the reader raise. Findings never contain values from the entry.
"""

import copy
import hashlib
import json
import math
import re
from dataclasses import dataclass
from typing import Any, Final, TypeIs

from pydantic import ValidationError

from infra.domain.approval.document import DOCUMENT_TYPES, raw_document_hash
from infra.domain.approval.document import SCHEMA as DOCUMENT_SCHEMA
from infra.domain.digests import SHA256_HEX
from infra.domain.log.entry import (
    ENTRY_TYPES,
    RAW_DOCUMENT_HASH,
    SCHEMA_V0,
    ApprovalEntry,
    Entry,
    OpaqueApprovalEntry,
)
from infra.domain.log.keys import SEQ_MAX, SEQ_MIN, ChainRef
from infra.domain.results import Finding
from infra.domain.serialization import dumps_json

SOURCE: Final = "log"
GUARD_LOG: Final = "GUARD-LOG-001"
LOG_ENTRY: Final = "LOG-ENTRY-001"
MAX_ENTRY_BYTES: Final = 64 * 1024
# Entries of v0 nest three levels; the limit keeps the parser far from Python's recursion.
MAX_DEPTH: Final = 32
_SCHEMA = re.compile(r"infra\.log/v[0-9]{1,4}")
_KIND = re.compile(r"[a-z][a-z0-9-]{0,31}")
_DOCUMENT_SCHEMA = re.compile(r"infra\.approval/v[0-9]{1,4}")
_DOCUMENT = ("approval", "document")

Model = type[Entry] | type[OpaqueApprovalEntry]


@dataclass(frozen=True)
class EntryHeader:
    """The part of an entry that every version of the format shares (D2)."""

    schema: str
    seq: int
    prev_hash: str | None
    kind: str
    chain: ChainRef


def guard_finding(message: str) -> Finding:
    return Finding(source=SOURCE, severity="blocked", code=GUARD_LOG, message=message)


def unreadable_finding(message: str) -> Finding:
    return Finding(source=SOURCE, severity="error", code=LOG_ENTRY, message=message)


def encode(entry: Entry) -> bytes:
    """The canonical bytes of ``entry``; ValueError when they break D1 (a bug in infra)."""
    data = _canonical(entry)
    if _byte_problem(data) is not None:
        msg = "the entry's canonical form breaks the byte rules of infra.log/v0"
        raise ValueError(msg)
    return data


def entry_hash(data: bytes) -> str:
    """SHA-256 of the raw bytes, 64 lowercase hex digits."""
    return hashlib.sha256(data).hexdigest()


def _byte_problem(data: bytes) -> str | None:
    if len(data) > MAX_ENTRY_BYTES:
        return f"is larger than {MAX_ENTRY_BYTES} bytes"
    if not data.isascii() or b"\r" in data or data.count(b"\n") != 1 or data[-1:] != b"\n":
        return "is not one line of ASCII with one LF at the end"
    return None


def _too_deep(text: str) -> bool:
    if text.count("[") + text.count("{") <= MAX_DEPTH:
        return False
    depth, in_string, escaped = 0, False, False
    for char in text:
        if in_string:
            escaped, in_string = (False, True) if escaped else (char == "\\", char != '"')
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                return True
        elif char in "]}":
            depth -= 1
    return False


class _InvalidJsonError(ValueError):
    pass


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _InvalidJsonError
        result[key] = value
    return result


def _constant(_: str) -> Any:
    raise _InvalidJsonError


def _float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise _InvalidJsonError
    return value


def _load(text: str) -> Any:
    """JSON without duplicate keys, NaN or Infinity; ValueError for anything else."""
    try:
        return json.loads(
            text, object_pairs_hook=_object, parse_constant=_constant, parse_float=_float
        )
    except RecursionError as error:  # MAX_DEPTH should prevent it; never a traceback
        raise _InvalidJsonError from error


def _is_text(value: object, pattern: re.Pattern[str]) -> TypeIs[str]:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _chain(obj: dict[str, Any]) -> ChainRef | None:
    client, project, stage = obj.get("client"), obj.get("project"), obj.get("stage")
    environment = obj.get("environment", "")
    if not isinstance(client, str) or not isinstance(project, str) or not isinstance(stage, str):
        return None
    if environment is not None and not isinstance(environment, str):
        return None
    try:
        return ChainRef(client, project, environment, stage)
    except ValueError:
        return None


def _header(obj: dict[str, Any]) -> EntryHeader | str:
    schema, seq, kind = obj.get("schema"), obj.get("seq"), obj.get("kind")
    if not _is_text(schema, _SCHEMA):
        return "schema"
    if type(seq) is not int or not SEQ_MIN <= seq <= SEQ_MAX:
        return "seq"
    prev = obj.get("prev_hash", "")
    if prev is not None and not _is_text(prev, SHA256_HEX):
        return "prev_hash"
    if (prev is None) != (seq == SEQ_MIN):
        return "prev_hash"
    if not _is_text(kind, _KIND):
        return "kind"
    chain = _chain(obj)
    if chain is None:
        return "client, project, environment or stage"
    return EntryHeader(schema=schema, seq=seq, prev_hash=prev, kind=kind, chain=chain)


def _parse(data: bytes) -> tuple[EntryHeader, dict[str, Any]] | Finding:
    problem = _byte_problem(data)
    if problem is not None:
        return guard_finding(f"the entry {problem}")
    text = data.decode("ascii")
    try:
        if _too_deep(text):
            raise _InvalidJsonError
        obj = _load(text)
    except ValueError:
        return guard_finding("the entry is not valid JSON without duplicate keys and NaN")
    if not isinstance(obj, dict):
        return guard_finding("the entry is not a JSON object")
    header = _header(obj)
    if isinstance(header, str):
        return guard_finding(f"the entry's chain header has a missing or invalid {header}")
    return header, obj


def read_header(data: bytes) -> EntryHeader | Finding:
    """The chain header of ``data``, or ``GUARD-LOG-001`` (D2, D3)."""
    parsed = _parse(data)
    return parsed if isinstance(parsed, Finding) else parsed[0]


def _without(obj: dict[str, Any], locations: list[tuple[int | str, ...]]) -> dict[str, Any] | None:
    """``obj`` without the fields at ``locations``; None if a location is not in it."""
    result = copy.deepcopy(obj)
    try:
        for location in locations:
            node: Any = result
            for part in location[:-1]:
                node = node[part]
            del node[location[-1]]
    except KeyError, IndexError, TypeError:
        return None
    return result


def _document(obj: dict[str, Any]) -> Any:
    approval = obj.get("approval")
    return approval.get("document") if isinstance(approval, dict) else None


def _location(loc: tuple[int | str, ...]) -> tuple[int | str, ...]:
    """The path of an error in the JSON object: Pydantic puts the tag of the document's
    kind after ``approval.document``, which the object does not have (G15)."""
    if loc[:2] == _DOCUMENT and len(loc) > len(_DOCUMENT) + 1:
        return loc[:2] + loc[3:]
    return loc


def _unknown_fields_only(model: Model, obj: dict[str, Any], data: bytes, errors: list[Any]) -> bool:
    """Whether the only deviation is unknown fields, with the rest a valid entry in canonical
    form and the whole object in canonical JSON (condition 12). ``document_hash`` is checked
    against the raw document, unknown fields included (plan Z1.8.3a, condition 2)."""
    if any(item["type"] != "extra_forbidden" for item in errors):
        return False
    known = _without(obj, [_location(tuple(item["loc"])) for item in errors])
    if known is None:
        return False
    document = _document(obj)
    context = {RAW_DOCUMENT_HASH: raw_document_hash(document)} if isinstance(document, dict) else {}
    try:
        entry = model.model_validate_json(dumps_json(known, compact=True), context=context)
    except ValidationError:
        return False
    canonical = dumps_json(obj, compact=True).encode("utf-8")
    return canonical == data and _canonical(entry) == dumps_json(known, compact=True).encode(
        "utf-8"
    )


def _canonical(entry: Entry | OpaqueApprovalEntry) -> bytes:
    return dumps_json(
        entry.model_dump(mode="json", by_alias=True, exclude_defaults=True), compact=True
    ).encode("utf-8")


def _foreign_document(obj: dict[str, Any]) -> bool:
    """Whether an ``approval`` entry carries a document of another ``schema`` or of a kind
    this version does not know (ADR-037 as of 2026-12-02)."""
    document = _document(obj)
    if not isinstance(document, dict):
        return False
    schema, kind = document.get("schema"), document.get("kind")
    if not _is_text(schema, _DOCUMENT_SCHEMA) or not _is_text(kind, _KIND):
        return False
    return schema != DOCUMENT_SCHEMA or kind not in DOCUMENT_TYPES


def decode(data: bytes) -> Entry | Finding:
    """The entry of ``data``, or a finding classified as in the module's docstring."""
    parsed = _parse(data)
    if isinstance(parsed, Finding):
        return parsed
    header, obj = parsed
    if header.schema != SCHEMA_V0:
        return unreadable_finding("the entry has a format version this version of infra lacks")
    known = ENTRY_TYPES.get(header.kind)
    if known is None:
        # Every entry of v0 is canonical JSON, an unknown kind too (impl-rv Z1.11.7a r1, 3).
        if dumps_json(obj, compact=True).encode("utf-8") != data:
            return guard_finding("the entry is not in canonical form")
        return unreadable_finding("the entry has a kind this version of infra does not know")
    foreign = known is ApprovalEntry and _foreign_document(obj)
    model: Model = OpaqueApprovalEntry if foreign else known
    try:
        entry = model.model_validate_json(data)
    except ValidationError as error:
        errors = error.errors(include_input=False, include_url=False)
        if _unknown_fields_only(model, obj, data, errors):
            return unreadable_finding("the entry has a field this version of infra does not know")
        return guard_finding("the entry has a missing, invalid or non-canonical field of v0")
    if _canonical(entry) != data:
        return guard_finding("the entry is not in canonical form")
    if isinstance(entry, OpaqueApprovalEntry):
        return unreadable_finding(
            "the entry has an approval document this version of infra does not know"
        )
    return entry
