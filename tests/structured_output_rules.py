"""What structured output accepts, written down from the documentation and not from the code.

``problems`` lists the places of a schema that the API refuses or that let a model mix up the
variants of a union; ``lost_rules`` lists the rules that a transformed schema does not name.
"""

import re
from collections.abc import Iterator, Mapping
from typing import Any

# https://platform.claude.com/docs/en/build-with-claude/structured-outputs,
# "JSON Schema limitations", read on 2026-12-17.
ALLOWED = frozenset(
    {"$defs", "$ref", "additionalProperties", "anyOf", "const", "default", "description"}
    | {"enum", "items", "minItems", "pattern", "properties", "required", "title", "type"}
)
RULE_KEYS = ("minLength", "maxLength", "minimum", "maximum", "multipleOf", "uniqueItems")
Node = Mapping[str, Any]


def nodes(node: Node, where: str = "#") -> Iterator[tuple[str, Node]]:
    """Every schema object with its place; a oneOf has the place of the anyOf it becomes."""
    yield where, node
    for key in ("$defs", "properties"):
        for name, child in node.get(key, {}).items():
            yield from nodes(child, f"{where}/{key}/{name}")
    if "items" in node:
        yield from nodes(node["items"], f"{where}/items")
    for index, child in enumerate([*node.get("anyOf", []), *node.get("oneOf", [])]):
        yield from nodes(child, f"{where}/anyOf/{index}")


def problems(schema: Node) -> list[str]:
    """Places that structured output refuses; empty when the schema is fine."""
    defs = schema.get("$defs", {})
    found = [f"#/$defs/{name}: recursive" for name in defs if name in _reached(defs, name)]
    for where, node in nodes(schema):
        found += [f"{where}: keyword {key}" for key in node if key not in ALLOWED]
        if _target(defs, node) is None:
            found.append(f"{where}: $ref outside $defs")
        if "anyOf" in node and ("type" in node or "properties" in node):
            found.append(f"{where}: anyOf beside type or properties")
        if repr(node.get("minItems", 0)) not in ("0", "1"):  # True and 1.0 are equal to 1
            found.append(f"{where}: minItems")
        if not isinstance(node.get("type", ""), str):
            found.append(f"{where}: type is not one name")
        if not node.keys() & {"type", "properties", "$ref", "anyOf", "const", "enum"}:
            found.append(f"{where}: any value")
        if any(isinstance(v, (dict, list)) for v in [*node.get("enum", []), node.get("const")]):
            found.append(f"{where}: enum or const with a compound value")
        if _is_object(node) and node.get("additionalProperties") is not False:
            found.append(f"{where}: open object")
        if node.get("type") == "array" and "items" not in node:
            found.append(f"{where}: array without items")
        found += [f"{where}: {text}" for text in _union(defs, node)]
    return found


def lost_rules(before: Node, after: Node) -> list[str]:
    """Rules of ``before`` that the description of the same node of ``after`` does not name."""
    descriptions = {where: node.get("description", "") for where, node in nodes(after)}
    return [
        f"{where}: {key}"
        for where, node in nodes(before)
        for key in RULE_KEYS
        if key in node
        # To the end of the value: "minimum: 5" is not the rule "minimum: 50".
        and not re.search(
            rf"{key}: {re.escape(str(node[key]).lower())}(, |\.$)", descriptions.get(where, "")
        )
    ]


def _is_object(node: Node) -> bool:
    return node.get("type") == "object" or "properties" in node


def _target(defs: Node, node: Node) -> Node | None:
    """``node`` itself, or the definition at the end of its ``$ref``."""
    for _ in range(len(defs) + 1):
        if "$ref" not in node:
            return node
        prefix, _, name = node["$ref"].rpartition("/")
        if prefix != "#/$defs" or name not in defs:
            return None
        node = defs[name]
    return None


def _reached(defs: Node, name: str) -> set[str]:
    """Names of the definitions that ``name`` refers to, directly or not."""
    found: set[str] = set()
    waiting = [name]
    while waiting:
        for _, node in nodes(defs.get(waiting.pop(), {})):
            target = node.get("$ref", "").rpartition("/")[2]
            if target and target not in found:
                found.add(target)
                waiting.append(target)
    return found


def _union(defs: Node, node: Node) -> list[str]:
    """Two object variants or more: each has a required constant, and the sets differ. The
    type tells the other variants apart."""
    variants = [_target(defs, v) or {} for v in node.get("anyOf", [])]
    types = [v["type"] for v in variants if "type" in v and not _is_object(v)]
    if any(types.count(t) > 1 for t in types):
        return ["variants with the same type"]
    constants = [
        {
            k: c["const"]
            for k, c in v.get("properties", {}).items()
            if "const" in c and k in v.get("required", [])
        }
        for v in variants
        if _is_object(v)
    ]
    if len(constants) < 2:
        return []
    found = [] if all(constants) else ["object variant without a required constant"]
    if any(constants.count(c) > 1 for c in constants):
        found.append("object variants with the same constants")
    return found
