"""Any JSON schema of the tool as structured output accepts it (ADR-052).

The keywords that the API refuses move to the description of their node, as text. The result
is a hint for the model and never a check: product code checks the answer with the models of
the specification, not with this schema. Call it once, on the whole schema with its
descriptions: a description replaced afterwards loses the rules. ``default``, ``enum``,
``const``, titles and descriptions go to the model provider as they are, so they must come
from the package of the tool, never from a client repository or from the text of a person.
``title`` stays, although the translator of the second trial of the model removed it.

Each node is checked alone. That a ``$ref`` leads to a definition and that the variants of a
union differ is checked by ``problems`` in tests/structured_output_rules.py.
"""

import copy
from collections.abc import Mapping
from typing import Any

# Keywords by what happens to them; any other keyword is an error. Checked against the
# documentation of structured outputs on 2026-12-17.
KEPT = frozenset(
    {"$defs", "$ref", "additionalProperties", "anyOf", "const", "default", "description"}
    | {"enum", "items", "minItems", "pattern", "properties", "required", "title", "type"}
)
MOVED: dict[str, tuple[type, ...]] = {
    "minLength": (int,),
    "maxLength": (int,),
    "minimum": (int, float),
    "maximum": (int, float),
    "multipleOf": (int, float),
    "uniqueItems": (bool,),
}
REMOVED = frozenset({"discriminator"})
RENAMED = {"oneOf": "anyOf"}

RULES = "Rules checked afterwards: "
_SAYS_ITS_VALUES = frozenset({"type", "properties", "$ref", "anyOf", "oneOf", "const", "enum"})
_TYPES = ("array", "boolean", "integer", "null", "number", "object", "string")
_SHAPES: dict[str, type] = {
    **dict.fromkeys(("$defs", "properties"), Mapping),
    **dict.fromkeys(("anyOf", "enum", "oneOf", "required"), list),
    **dict.fromkeys(("description", "pattern", "title"), str),
}


def structured_output_schema(schema: Mapping[str, Any]) -> dict[str, Any]:
    """A new schema with the keys in the same order, sharing nothing with ``schema``.

    ``ValueError`` when the schema cannot be rewritten without a loss: an unknown keyword, an
    open object or list, a union that would become wider, a value of a wrong type, or rules
    that are already text.
    """
    _check(schema)
    result: dict[str, Any] = {}
    for key, value in schema.items():
        if key in MOVED or key in REMOVED:
            continue
        if key in ("properties", "$defs"):  # names, never keywords
            result[key] = {name: structured_output_schema(child) for name, child in value.items()}
        elif key in ("anyOf", "oneOf"):
            result[RENAMED.get(key, key)] = [structured_output_schema(each) for each in value]
        elif key == "items":
            result[key] = structured_output_schema(value)
        else:
            result[key] = copy.deepcopy(value)
    rules = [_rule(key, schema[key]) for key in MOVED if key in schema]
    if rules:
        before = f"{schema['description']} " if "description" in schema else ""
        result["description"] = f"{before}{RULES}{', '.join(rules)}."
    return result


def _check(node: object) -> None:
    if not isinstance(node, Mapping):
        raise ValueError("a node is an object, not a list or a single value")
    for key, value in node.items():
        if key not in KEPT and key not in MOVED and key not in REMOVED and key not in RENAMED:
            raise ValueError(f"keyword not supported: {key}")
        if key in _SHAPES and not isinstance(value, _SHAPES[key]):
            raise ValueError(f"{key} has a value of a wrong type")
    if node.get("type", "null") not in _TYPES or not _SAYS_ITS_VALUES & node.keys():
        raise ValueError("a node needs one type, a $ref, a union or fixed values")
    is_object = node.get("type") == "object" or "properties" in node
    closed = node.get("additionalProperties") is False
    if not closed and (is_object or "additionalProperties" in node):
        raise ValueError("additionalProperties must be false in every object")
    if node.get("type") == "array" and "items" not in node:
        raise ValueError("an array needs items")
    if "$ref" in node and str(node["$ref"]).rpartition("/")[0] != "#/$defs":
        raise ValueError("$ref must be #/$defs/ and a name")
    by = node.get("discriminator")
    named = isinstance(by, Mapping) and isinstance(by.get("propertyName"), str)
    if "oneOf" in node and ("anyOf" in node or not named):
        raise ValueError("oneOf needs a discriminator with a propertyName and no anyOf beside it")
    if node.keys() & {"anyOf", "oneOf"} and node.keys() & {"type", "properties"}:
        raise ValueError("a union cannot stand beside type or properties")
    least = node.get("minItems", 0)
    if type(least) is not int or least not in (0, 1):
        raise ValueError("minItems must be 0 or 1")
    if RULES in node.get("description", ""):
        raise ValueError("description already has the rules: the schema was rewritten before")


def _rule(key: str, value: object) -> str:
    """The text of the trials. A wrong type would put any text into the description."""
    if not isinstance(value, MOVED[key]) or (isinstance(value, bool) and key != "uniqueItems"):
        raise ValueError(f"{key} has a value of a wrong type")
    return f"{key}: {str(value).lower()}"
