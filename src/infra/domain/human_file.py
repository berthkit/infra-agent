"""The check of a YAML file that a human edits, from its text (plan Z1.3.1, D8).

client.yaml and project.yaml (plan Z1.2.1) and spec.yaml share one order: scan the raw
text for secrets; check YAML constructs and collect resolved scalars; scan the scalars for
secrets the text scan missed; scan key names; validate the model. What differs between
the formats travels in ``HumanFile``: the source and codes of findings, the field names
that may appear in a path, maps keyed by identifiers and messages for special keys.

Messages come from the error type, the field path and fixed text only: never from input
values, ``str()`` of a library exception or a Pydantic error's ``msg`` with input in it.

No I/O (ADR-028): reading the file is an adapter's job. This module imports nothing that
imports ``infra.domain.tenancy.check``, so it can be the first module a process imports
(review r1 of the plan, condition 1).
"""

import datetime
import types
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import (
    Annotated,
    Any,
    Literal,
    TypeAliasType,
    TypeIs,
    Union,
    get_args,
    get_origin,
)

from pydantic import BaseModel, ValidationError
from pydantic.fields import FieldInfo

from infra.domain.results import Failed, Finding, Location
from infra.domain.tenancy.secrets import (
    render_path,
    scan_scalars,
    scan_text,
    secret_key_paths,
)
from infra.domain.yaml_input import DataPath, Parsed, Position, parse

SCHEMA = "INPUT-SCHEMA-001"

Locate = Callable[[DataPath], Location]

# The checked model (None when the file has findings), every finding of the file, and the
# parsed file for locating later rule findings (None when the file could not be read).
type FileCheck[M: BaseModel] = tuple[M | None, list[Finding], Parsed | None]

_QUOTE = 'Must be text: put the value in quotes, e.g. "{example}".'
_FIXED: Mapping[str, str] = {
    "missing": "This field is required.",
    "extra_forbidden": "Unknown field; see docs/formats/ for the fields of this file.",
    "string_pattern_mismatch": "The value does not have the required format.",
    "string_too_short": "The value is too short.",
    "string_too_long": "The value is too long.",
    "bool_type": "Must be true or false, without quotes.",
    "int_type": "Must be a whole number, without quotes.",
    "dict_type": "Must be a mapping.",
    "model_type": "Must be a mapping.",
    "model_attributes_type": "Must be a mapping.",
    "tuple_type": "Must be a list.",
    "list_type": "Must be a list.",
    "too_short": "Must not be empty.",
    "too_long": "Has too many entries.",
    "finite_number": "Must be a finite number.",
}
# Types whose Pydantic message names expected values only, never the input.
_SAFE_MSG = frozenset({"literal_error"})
# Types whose message is the model's limit from the error's context, never the input
# (plan Z1.3.2, D10; review r1, condition 10).
_LIMITS: Mapping[str, tuple[str, str]] = {
    "greater_than_equal": ("ge", "Must be at least {}."),
    "less_than_equal": ("le", "Must be at most {}."),
    "multiple_of": ("multiple_of", "Must be a multiple of {}."),
}
SELECTOR_MISSING = "The field that selects the variant (type or method) is missing."


def _no_message(path: DataPath) -> str | None:
    return None


def _no_note(path: DataPath) -> str:
    return ""


def _selector_missing(path: DataPath) -> str:
    return SELECTOR_MISSING


@dataclass(frozen=True)
class HumanFile:
    """What differs between the formats of the files a human edits."""

    source: str
    key_name_code: str  # a key named like a credential
    value_code: str  # a value, key or comment shaped like a credential
    credentials: str  # where credentials belong: the end of both secret messages
    field_names: frozenset[str]  # names that may appear in a finding's field path
    # The example in "Must be text: put the value in quotes, e.g. …": a value of this
    # format, so spec.yaml does not suggest an account number (plan Z1.3.2, D9).
    quote_example: str
    identifier_maps: frozenset[DataPath] = frozenset()  # maps keyed by identifiers
    # The message for an unknown field at a path, instead of the generic one.
    unknown_field: Callable[[DataPath], str | None] = _no_message
    # Appended to "Unknown value; expected one of: …" for a union's selector at a path, and
    # to the message of a literal field.
    other_variant: Callable[[DataPath], str] = _no_note
    # The message when a union's selector field is missing (the path ends with it).
    selector_missing: Callable[[DataPath], str] = _selector_missing


def _value_at(data: object, path: DataPath) -> object:
    node = data
    for step in path:
        if isinstance(node, dict):
            if step not in node:
                return None
            node = node[step]
        elif isinstance(node, list) and isinstance(step, int) and 0 <= step < len(node):
            node = node[step]
        else:
            return None
    return node


# --- the walk along the model's types (plan Z1.3.2, D8) ----------------------------------
#
# A place in the data has a type of the model and the discriminator that applies to it: from
# the field (``Field(discriminator=…)`` on the field) or from ``Annotated`` metadata (an item
# of a list, a value of a mapping). Only a discriminator that names a field is walked; a
# callable ``Discriminator`` with ``Tag`` is left to Z1.3.3 (plan Z1.3.2, decision 4), and
# ``unsupported_unions`` fails on it.

type _Place = tuple[Any, object]  # (type, discriminator or None)


def _origin(tp: object) -> object:
    return get_origin(tp)


def _is_union(tp: object) -> bool:
    return _origin(tp) in (Union, types.UnionType)


def _is_model(tp: object) -> TypeIs[type[BaseModel]]:
    return isinstance(tp, type) and issubclass(tp, BaseModel)


def _strip(tp: Any, discriminator: object) -> _Place:
    """``tp`` without ``Annotated``, ``type`` aliases and ``| None``, with the discriminator
    found on the way."""
    while True:
        if isinstance(tp, TypeAliasType):
            tp = tp.__value__
        elif _origin(tp) is Annotated:
            tp, *metadata = get_args(tp)
            for item in metadata:
                if isinstance(item, FieldInfo) and item.discriminator is not None:
                    discriminator = item.discriminator
        elif _is_union(tp) and len(get_args(tp)) == 2 and type(None) in get_args(tp):
            tp = next(arg for arg in get_args(tp) if arg is not type(None))
        else:
            return tp, discriminator


def _field(model: type[BaseModel], key: object) -> FieldInfo | None:
    """The field that ``key`` names in the data and in ``loc``: its alias, else its name."""
    for name, info in model.model_fields.items():
        if (info.alias or name) == key:
            return info
    return None


def _variants(tp: Any, discriminator: object) -> dict[str, type[BaseModel]] | None:
    """The models of a union with ``Field(discriminator="<field>")`` by their tags, or None
    when ``tp`` is no such union. One model with a discriminator is a union of one."""
    if not isinstance(discriminator, str):
        return None
    members = get_args(tp) if _is_union(tp) else (tp,)
    found: dict[str, type[BaseModel]] = {}
    for member in members:
        if member is type(None):
            continue
        model, _ = _strip(member, None)
        selector = _field(model, discriminator) if _is_model(model) else None
        if selector is None:
            return None
        tags, _ = _strip(selector.annotation, None)
        if _origin(tags) is not Literal:
            return None
        found.update((str(tag), model) for tag in get_args(tags))
    return found


def _step(place: _Place, step: int | str) -> tuple[bool, _Place] | None:
    """Where ``step`` leads from ``place``: whether the step is in the data (a tag is not)
    and the place it leads to; None when the step leaves the model."""
    tp, discriminator = _strip(*place)
    variants = _variants(tp, discriminator)
    if variants is not None:
        if isinstance(step, str) and step in variants:
            return False, (variants[step], None)
        return None
    if _is_model(tp):
        info = _field(tp, step)
        return None if info is None else (True, (info.annotation, info.discriminator))
    origin = _origin(tp)
    args = get_args(tp)
    if origin is tuple and isinstance(step, int):
        if len(args) == 2 and args[1] is Ellipsis:
            return True, (args[0], None)
        return (True, (args[step], None)) if 0 <= step < len(args) else None
    if origin is list and isinstance(step, int) and len(args) == 1:
        return True, (args[0], None)
    if origin is dict and len(args) == 2:
        return True, (args[1], None)
    return None


def data_path(model: type[BaseModel], loc: Iterable[int | str]) -> DataPath:
    """Pydantic's ``loc`` as a path in the data, from a walk along the model's types.

    A step where the model has a union with ``Field(discriminator=…)`` is the union's tag
    (``backend.s3.account``), not a key in the data, and is left out; so is ``[key]``. The
    walk never looks at the data, so a value or a field named like a tag changes nothing
    (research Z1.3.2, F35, F36). Once a step leaves the model (an unknown field, a step past
    a leaf, a type the walk does not know), the remaining steps stay as they are; it never
    raises (review r1 of plan Z1.3.2, condition 2).
    """
    path: list[str | int] = []
    place: _Place | None = (model, None)
    for step in loc:
        if step == "[key]":
            continue
        moved = _step(place, step) if place is not None else None
        if moved is not None and not moved[0]:
            place = moved[1]
            continue
        path.append(step)
        place = None if moved is None else moved[1]
    return tuple(path)


def _types_in(tp: Any, discriminator: object) -> Iterator[_Place]:
    """Every type within an annotation, stripped, down to the models (not into them)."""
    tp, discriminator = _strip(tp, discriminator)
    yield tp, discriminator
    if _is_model(tp) or _origin(tp) is Literal:
        return
    variants = _variants(tp, discriminator)
    if variants is not None:
        yield from ((model, None) for model in variants.values())
        return
    for arg in get_args(tp):
        if arg is not Ellipsis and arg is not type(None):
            yield from _types_in(arg, None)


def unsupported_unions(*models: type[BaseModel]) -> list[str]:
    """Fields of the models, and of every model they reach, with a union ``data_path``
    cannot walk: two or more members besides None without ``Field(discriminator=…)``, or a
    discriminator that is not a field name (a callable ``Discriminator`` with ``Tag``).

    The test of every format calls this, so a new union joins the walk on purpose (review
    r1 of plan Z1.3.2, condition 3).
    """
    found: list[str] = []
    seen: set[type[BaseModel]] = set()
    pending = list(models)
    while pending:
        model = pending.pop(0)
        if model in seen:
            continue
        seen.add(model)
        for name, info in model.model_fields.items():
            for tp, discriminator in _types_in(info.annotation, info.discriminator):
                walkable = _variants(tp, discriminator) is not None
                if (_is_union(tp) or discriminator is not None) and not walkable:
                    found.append(f"{model.__name__}.{info.alias or name}")
                if _is_model(tp):
                    pending.append(tp)
    return list(dict.fromkeys(found))


def error_message(error: Mapping[str, Any], value: object, path: DataPath, kind: HumanFile) -> str:
    """The fixed text of one Pydantic error, never its input; also for the parameters of
    blueprints (plan Z1.3.10e, D2)."""
    error_type = str(error["type"])
    if error_type == "extra_forbidden":
        special = kind.unknown_field(path)
        if special is not None:
            return special
    if error_type == "string_type":
        scalar = isinstance(value, (int, float, bool, datetime.date))
        return _QUOTE.format(example=kind.quote_example) if scalar else "Must be text."
    if error_type in _FIXED:
        return _FIXED[error_type]
    if error_type in _LIMITS:
        key, text = _LIMITS[error_type]
        limit = (error.get("ctx") or {}).get(key)
        if isinstance(limit, int) and not isinstance(limit, bool):
            return text.format(limit)
    if error_type == "value_error":
        return str(error["msg"]).removeprefix("Value error, ")
    if error_type == "union_tag_invalid":
        expected = (error.get("ctx") or {}).get("expected_tags", "")
        return f"Unknown value; expected one of: {expected}.{kind.other_variant(path)}"
    if error_type == "union_tag_not_found":
        return kind.selector_missing(path)
    if error_type in _SAFE_MSG:
        # A literal field may get the same note as a union's selector (plan Z1.3.10b, D2).
        return str(error["msg"]) + "." + kind.other_variant(path)
    return f"The value is not valid ({error_type})."


def locator(parsed: Parsed, kind: HumanFile) -> Locate:
    """Where a path of the parsed file is written, with the field path that may be shown."""

    def locate(path: DataPath) -> Location:
        position = parsed.position(path)
        line, column = position if position is not None else (None, None)
        field = render_path(path, kind.field_names)
        return Location(path=parsed.path, line=line, column=column, field=field)

    return locate


def _secret_value(shown: str, position: Position, kind: HumanFile) -> Finding:
    message = (
        "This looks like a credential. Remove it from the file and from git history, and "
        f"revoke it with its issuer; {kind.credentials}"
    )
    location = Location(path=shown, line=position[0], column=position[1])
    return Finding(
        source=kind.source,
        severity="error",
        code=kind.value_code,
        message=message,
        location=location,
    )


def unreadable(failed: Failed) -> tuple[None, list[Finding], None]:
    """The check of a file that could not be read: its read findings only."""
    return None, list(failed.findings), None


def validate_part[M: BaseModel](
    data: object, model: type[M], kind: HumanFile, base: DataPath = ()
) -> tuple[M | None, list[tuple[DataPath, str]]]:
    """``data``, which stands at ``base`` of its file, as the model, or the place and the fixed
    text of each error."""
    problems: list[tuple[DataPath, str]] = []
    try:
        return model.model_validate(data), problems
    except ValidationError as exc:
        for error in exc.errors(include_input=False, include_url=False):
            path = data_path(model, error["loc"])
            if str(error["type"]).startswith("union_tag_"):
                # Point at the field that selects the variant (type, method, cloud).
                selector = str((error.get("ctx") or {}).get("discriminator", "")).strip("'")
                if selector:
                    path = (*path, selector)
            here = (*base, *path)
            problems.append((here, error_message(error, _value_at(data, path), here, kind)))
        return None, problems


def check_text[M: BaseModel](
    text: str, shown: str, model: type[M], kind: HumanFile, *, apart: str | None = None
) -> FileCheck[M]:
    """Secrets, YAML constructs, key names and the model, for the text of one file. The key
    ``apart`` of the file is scanned like the rest, but the model does not get it."""
    text_hits = scan_text(text)
    findings = [_secret_value(shown, hit, kind) for hit in text_hits]
    parsed = parse(text, shown)
    findings.extend(parsed.findings)
    findings.extend(
        _secret_value(shown, s.start, kind) for s in scan_scalars(parsed.scalars, text_hits)
    )
    if parsed.findings:
        return None, findings, parsed
    # An empty file (or only a comment, or null) has no data and no finding yet; the
    # model reports that it needs a mapping (implementation review r1 of Z1.2.1, 1).
    locate = locator(parsed, kind)
    for path in secret_key_paths(parsed.data, identifier_maps=kind.identifier_maps):
        message = (
            "A field with this name holds a credential; remove it. "
            f"{kind.credentials[:1].upper()}{kind.credentials[1:]}"
        )
        findings.append(
            Finding(
                source=kind.source,
                severity="error",
                code=kind.key_name_code,
                message=message,
                location=locate(path),
            )
        )
    data = parsed.data
    if apart is not None and isinstance(data, dict):
        data = {key: value for key, value in data.items() if key != apart}
    obj, problems = validate_part(data, model, kind)
    findings.extend(
        Finding(
            source=kind.source,
            severity="error",
            code=SCHEMA,
            message=message,
            location=locate(path),
        )
        for path, message in problems
    )
    return obj, findings, parsed


@dataclass(frozen=True)
class Validated[T]:
    """A checked value with the warnings of its check (plan Z1.3.5, D3): a warning reaches
    the caller with the value, never lost on the way."""

    value: T
    warnings: tuple[Finding, ...]  # warning and info, unique, in canonical order


_DECISIONS = frozenset({"blocked", "approval_required"})


def raise_findings(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    """Raise ``Failed`` with every finding, unique and in canonical order, when one of them
    is an error (warnings travel with the errors); otherwise return the findings, unique and
    in canonical order (plan Z1.3.5, D3).

    A check of a file decides nothing that needs a human: ``blocked`` or
    ``approval_required`` here is a bug of infra (``ValueError``).
    """
    unique = tuple(sorted(dict.fromkeys(findings), key=Finding.sort_key))
    if any(finding.severity in _DECISIONS for finding in unique):
        msg = "a check of a file gives no blocked or approval_required finding"
        raise ValueError(msg)
    if any(finding.severity == "error" for finding in unique):
        raise Failed(*unique)
    return unique


__all__ = [
    "SCHEMA",
    "SELECTOR_MISSING",
    "FileCheck",
    "HumanFile",
    "Locate",
    "Validated",
    "check_text",
    "data_path",
    "error_message",
    "locator",
    "raise_findings",
    "unreadable",
    "unsupported_unions",
    "validate_part",
]
