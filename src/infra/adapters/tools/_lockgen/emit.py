"""Deterministic YAML for tools.lock.yaml (ADR-020, plan Z1.1.6b, P3).

The text comes from the model, not from a template: tools and platforms are
sorted here, every value is double-quoted, and the result must parse back to
the same model.
"""

import io
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.scalarstring import DoubleQuotedScalarString

from infra.adapters.tools.lock import PLATFORMS, ToolsLock, parse_lock

HEADER = (
    "# Pinned external tools: versions and sha256 per platform (plan Z1.1.5, ADR-019).\n"
    "# archive.sha256 comes from the publisher's checksum file; binary.sha256 was computed\n"
    "# from that verified archive without running the binary. Values are quoted on purpose:\n"
    "# unquoted 1.10 would be read as the number 1.1.\n"
)


def _quoted(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _quoted(item) for key, item in value.items()}
    return DoubleQuotedScalarString(value)


def _ordered(lock: ToolsLock) -> dict[str, Any]:
    data: dict[str, Any] = lock.model_dump(by_alias=True, exclude_none=True, mode="json")
    tools: dict[str, Any] = {}
    for name in sorted(data["tools"]):
        entry = data["tools"][name]
        if "platforms" in entry:
            entry["platforms"] = {p: entry["platforms"][p] for p in PLATFORMS}
        tools[name] = entry
    data["tools"] = tools
    return data


def dump_lock(lock: ToolsLock) -> bytes:
    """The lockfile bytes for ``lock``: UTF-8, LF, the same for any input order."""
    yaml = YAML(typ="rt", pure=True)
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.width = 4096
    buffer = io.StringIO()
    yaml.dump(_quoted(_ordered(lock)), buffer)
    text = HEADER + buffer.getvalue()
    if parse_lock(text) != lock:  # pragma: no cover - a dumper bug, not an input error
        msg = "the emitted lockfile does not parse back to the same model"
        raise AssertionError(msg)
    return text.encode("utf-8")
