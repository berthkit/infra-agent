"""Deterministic serialization (ADR-020)."""

import json

from pydantic import JsonValue


def dumps_json(value: JsonValue, *, compact: bool = False) -> str:
    """Serialize ``value`` as JSON with sorted keys, UTF-8 text and a trailing newline.

    The default form is indented for ``--json`` output; ``compact=True`` gives a
    single line for JSONL files and canonical forms used in hashes. Infinity and
    NaN raise ValueError because they are not valid JSON.
    """
    if compact:
        text = json.dumps(
            value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        )
    else:
        text = json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
            indent=2,
            separators=(",", ": "),
        )
    return text + "\n"
