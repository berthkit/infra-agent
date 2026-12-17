"""The canonical form of a specification and its spec_hash (plan Z1.3.1, D9; ADR-020).

The canonical form is the validated model as JSON: aliases as keys, keys sorted, no
whitespace between tokens (separators ``,`` and ``:``), text as UTF-8 rather than ``\\u``
escapes, no NaN or Infinity, and one LF at the end, which the hash covers. Fields equal to
their default are left out, whether the file omits them or writes them: a new optional
field in a later version of infra changes the hash of no existing spec.yaml, which would
send every stage back to "rolled out" (ADR-013). Changing the default of an existing field
is therefore an incompatible change of the format (ADR-022).

``spec_hash`` is the SHA-256 of the canonical form's UTF-8 bytes: 64 lowercase hex digits,
without a prefix. Comments, key order, quoting and explicit defaults do not change it; the
order of a list does.
"""

import hashlib

from pydantic import BaseModel, JsonValue

from infra.domain.serialization import dumps_json


def canonical_json(model: BaseModel) -> str:
    """The canonical form of a validated model: one line of JSON and a final LF."""
    data: JsonValue = model.model_dump(mode="json", by_alias=True, exclude_defaults=True)
    return dumps_json(data, compact=True)


def spec_hash(model: BaseModel) -> str:
    """SHA-256 of the canonical form, as 64 lowercase hex digits."""
    return hashlib.sha256(canonical_json(model).encode("utf-8")).hexdigest()


__all__ = ["canonical_json", "spec_hash"]
