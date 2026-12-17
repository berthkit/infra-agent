"""YAML files that infra writes (ADR-020; plan Z1.3.10, D1, D3, D4).

One emitter for every YAML file infra writes into a client repository (the expansion of a
blueprint, Z1.3.10e; names.lock.yaml, Z1.3.6b). The input is a validated Pydantic model,
the output bytes. The content is exactly ``model_dump(mode="json", by_alias=True,
exclude_defaults=True)``, the fields of the canonical form, in the order of the model's
fields. The style keeps every value what it is in any YAML reader, 1.1 included (decisions
P2 and P3 of 2026-11-26): text in double quotes, ``null`` written out, whole numbers and
booleans plain, keys of maps from data in double quotes and sorted by code point, block
style, no anchors, tags, directives or ``---``.

The emitter walks the model, not the dump alone: a key is plain only when it is the name
of a field of the model in that place and every YAML reader reads it as that text, so a map
whose key equals a field name still gets quotes. Anything the emitter cannot write
faithfully is an error of infra, never a quiet result: ``TypeError`` for a type outside the
set, ``ValueError`` for a header line, a text over its limit or a value that would not stay
on one line, ``AssertionError`` when the bytes do not read back to the same data in YAML 1.2
and 1.1. Messages are fixed text and never carry a value of the model (invariants 8, 9).
"""

import io
import re
from collections.abc import Mapping, Sequence
from functools import cache
from typing import Any

from pydantic import BaseModel
from ruamel.yaml import YAML
from ruamel.yaml.representer import RoundTripRepresenter
from ruamel.yaml.scalarstring import DoubleQuotedScalarString

# Decision P3 of 2026-11-26.
WIDTH = 4096
# Limits of text in characters (D4). ruamel folds a double-quoted value wider than WIDTH,
# counting its escapes, the longest of which is 6 characters (\ufeff; measured 2026-11-26),
# so 256 characters stay on one line at any depth a model of infra reaches. A key longer than
# 122 characters becomes an explicit key "? ..." (measured), whatever its escapes. The check
# of lines in dump_yaml guarantees one line per value beyond these limits too.
VALUE_MAX = 256
KEY_MAX = 100
# A header line is "#" or "# " and printable ASCII: a YAML 1.1 reader ends a line at U+0085,
# U+2028 and U+2029, which would move the rest of a comment into the data (D3).
_HEADER_LINE = re.compile(r"#(?: [ -~]*)?")
_FIELD_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_]*")

_TYPE = "the model holds a value that the YAML emitter does not write (e.g. a float or a set)"
_TOO_LONG = "the model holds a text or a key longer than the YAML emitter's limit"
_FOLDED = "a value or a key would not stay on one line of the YAML file"
_HEADER = "a header line must be '#' or '# ' followed by printable ASCII"
_DIFFERENT = "the emitted YAML does not read back to the data of the model"


class _Representer(RoundTripRepresenter):
    """Explicit ``null`` and no anchors for a value used twice (plan Z1.3.10, FP2)."""

    def ignore_aliases(self, data: Any) -> bool:
        return True

    def _null(self, data: None) -> Any:
        return self.represent_scalar("tag:yaml.org,2002:null", "null")


# A classmethod: it copies the table into _Representer, so the base class keeps its own.
_Representer.add_representer(type(None), _Representer._null)


def _reader(version: tuple[int, int] | None) -> YAML:
    yaml = YAML(typ="safe", pure=True)
    if version is not None:
        yaml.version = version
    return yaml


# The readers of the self-check: YAML 1.2, and 1.1, which reads "no", "on" and "12:30"
# without quotes as a boolean and a number (condition 12).
_VERSIONS: tuple[tuple[int, int] | None, ...] = (None, (1, 1))


@cache
def _plain_key(key: str) -> bool:
    """Whether a field name may go without quotes: every reader reads it as that text."""
    if not _FIELD_KEY.fullmatch(key):
        return False
    return all(_reader(version).load(f"{key}: 0\n") == {key: 0} for version in _VERSIONS)


def _text(value: str, limit: int) -> str:
    if len(value) > limit:
        raise ValueError(_TOO_LONG)
    quoted: str = DoubleQuotedScalarString(value)
    return quoted


def _key(key: str, field: bool) -> str:
    if field and len(key) <= KEY_MAX and _plain_key(key):
        return key
    return _text(key, KEY_MAX)


def _node(value: Any, data: Any) -> Any:
    """The YAML node of one value: ``value`` from the model, ``data`` its JSON form."""
    if isinstance(value, BaseModel) and isinstance(data, dict):
        out: dict[str, Any] = {}
        for name, info in type(value).model_fields.items():
            key = name if info.serialization_alias is None else info.serialization_alias
            if key in data:
                out[_key(key, field=True)] = _node(getattr(value, name), data[key])
        return out
    if isinstance(data, dict) and isinstance(value, Mapping) and len(value) == len(data):
        # model_dump keeps the order of the map, so its items pair with the JSON form's.
        pairs = sorted(zip(data.items(), value.values(), strict=True), key=lambda p: p[0][0])
        return {_key(key, field=False): _node(item, json) for (key, json), item in pairs}
    if isinstance(data, list) and isinstance(value, (list, tuple)) and len(value) == len(data):
        return [_node(item, json) for item, json in zip(value, data, strict=True)]
    if isinstance(data, str):
        return _text(data, VALUE_MAX)
    if data is None or isinstance(data, (bool, int)):  # never float: 1.0 vs 1 (D1)
        return data
    raise TypeError(_TYPE)


def _lines(node: Any) -> int:
    """The lines of a node in block style: a scalar or an empty collection takes one, a
    non-empty collection under a key one more than its items, and an item shares its line."""
    if isinstance(node, dict) and node:
        return sum(1 + (_lines(v) if _nested(v) else 0) for v in node.values())
    if isinstance(node, list) and node:
        return sum(_lines(v) if _nested(v) else 1 for v in node)
    return 1


def _nested(node: Any) -> bool:
    return isinstance(node, (dict, list)) and bool(node)


def _same(read: Any, expected: Any) -> bool:
    """Equal with equal types: in Python True == 1 and False == 0 (condition 7)."""
    if type(read) is not type(expected):
        return False
    if isinstance(expected, dict):
        return read.keys() == expected.keys() and all(
            _same(read[key], expected[key]) for key in expected
        )
    if isinstance(expected, list):
        return len(read) == len(expected) and all(
            _same(a, b) for a, b in zip(read, expected, strict=True)
        )
    return bool(read == expected)


def dump_yaml(model: BaseModel, *, header: Sequence[str] = ()) -> bytes:
    """The bytes of a YAML file for ``model``: UTF-8 without BOM, LF, one final newline.

    ``header`` is lines of comment, fixed text of infra (D3), written before the data.
    """
    if isinstance(header, str):
        raise ValueError(_HEADER)
    # One pass over header: an iterator checked here would be empty when written below.
    lines = tuple(header)
    if not all(isinstance(line, str) and _HEADER_LINE.fullmatch(line) for line in lines):
        raise ValueError(_HEADER)
    # The reference of the self-check, computed apart from the walk (condition 13).
    expected = model.model_dump(mode="json", by_alias=True, exclude_defaults=True)
    tree = _node(model, model.model_dump(mode="json", by_alias=True, exclude_defaults=True))
    yaml = YAML(typ="rt", pure=True)
    yaml.Representer = _Representer
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.width = WIDTH
    buffer = io.StringIO()
    yaml.dump(tree, buffer)
    body = buffer.getvalue()
    if body.count("\n") != _lines(tree) or not body.endswith("\n"):
        raise ValueError(_FOLDED)
    for version in _VERSIONS:
        try:
            read = _reader(version).load(body)
        except Exception:  # e.g. DuplicateKeyError, whose text quotes keys
            raise AssertionError(_DIFFERENT) from None
        if not _same(read, expected):
            raise AssertionError(_DIFFERENT)
    text = "".join(f"{line}\n" for line in lines) + body
    return text.encode("utf-8")


__all__ = ["KEY_MAX", "VALUE_MAX", "WIDTH", "dump_yaml"]
