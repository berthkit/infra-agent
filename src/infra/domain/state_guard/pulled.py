"""The reader of the output of ``tofu state pull`` (plan Z1.7.2a, D2, D3, D10).

The decrypted state holds every sensitive value of a stage in plain text: outputs,
attributes, ``private`` and ``check_results``. Only three things leave this module: the
``lineage``, the ``serial`` and the addresses of the instances of managed resources, each
address built from parts checked one by one. Every path ends in a value, never in an
exception. A parser error becomes a reason of a closed list outside the ``except`` block, so
the error and its copy of the document die there (invariant 8). Types are checked with
``type(x) is ...``, and no value of the document is converted or formatted, except the
parts of an address after their check.

The protection is this module and not ``hide_input_in_errors`` of the models: Pydantic still
keeps the input in ``errors()`` and ``json()``, so the models get only checked values.

Format: OpenTofu v1.13.12, ``internal/states/statefile/version4.go`` (read 2026-12-21). Only
managed resources count (ADR-013); ``mode = "data"`` is skipped. An instance with a
``deposed`` key is a deposed object, not an address. The input is only the stdout of
``tofu state pull``, which writes the state anew, never the bytes of the object.
"""

import json
import re
from decimal import Decimal
from typing import Any, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from infra.domain.approval.resource import ResourceAddress, is_address
from infra.domain.log.entry import SERIAL_MAX, Lineage
from infra.domain.tenancy.ids import UUID_PATTERN

MODEL_CONFIG: Final = ConfigDict(
    extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
)

type UnreadableReason = Literal["json", "version", "lineage", "serial", "resources", "instances"]

# The parts of an address: the grammar of approvals (approval/resource.py), in explicit ASCII
# ranges and matched whole, so no part can carry a ".", "[", "]" or '"' (D3, W5).
_NAME = r"[a-z_][a-z0-9_-]*"
_INDEX = r'(?:\[(?:0|[1-9][0-9]{0,8})\]|\["[a-z0-9_-]+"\])'
_PART: Final = re.compile(_NAME)
_MODULE: Final = re.compile(rf"module\.{_NAME}{_INDEX}?(?:\.module\.{_NAME}{_INDEX}?)*")
_KEY: Final = re.compile(r"[a-z0-9_-]+")
_INDEX_MAX: Final = 999_999_999
_DEPOSED: Final = re.compile(r"[0-9a-f]{8}")  # states.NewDeposedKey: 8 hex digits

# The keys the reader reads, per level. A key equal to one of them only up to the letter
# case is refused: the parser of OpenTofu matches keys without the case (FW4).
_DOCUMENT_KEYS: Final = frozenset({"version", "serial", "lineage", "resources"})
_RESOURCE_KEYS: Final = frozenset({"module", "mode", "type", "name", "instances"})
_INSTANCE_KEYS: Final = frozenset({"index_key", "status", "deposed"})


class _InvalidJsonError(ValueError):
    """Never leaves this package: ``strict_json`` turns it into ``NOT_JSON``."""


NOT_JSON: Final = object()


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _InvalidJsonError
        result[key] = value
    return result


def _constant(_: str) -> Any:
    raise _InvalidJsonError


def strict_json(data: bytes) -> object:
    """Strict UTF-8 JSON without a BOM, duplicate keys, NaN or Infinity, or ``NOT_JSON``
    (D10, W3); a fraction is a ``Decimal``. It never raises."""
    try:
        text: str | None = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        return NOT_JSON
    try:
        # A fraction becomes a Decimal, never a float: no field takes a fraction (they are
        # refused by type), and a huge exponent gives no ``inf`` (W2: no value is converted).
        value = json.loads(
            text, object_pairs_hook=_object, parse_constant=_constant, parse_float=Decimal
        )
    except ValueError, RecursionError:
        value = NOT_JSON
    return value


class NoState(BaseModel):
    """``tofu state pull`` printed nothing: there is no state under the key."""

    model_config = MODEL_CONFIG


class UnreadableState(BaseModel):
    """Anything but a valid state of version 4; the reason names a field, never a value."""

    model_config = MODEL_CONFIG

    reason: UnreadableReason


class PulledState(BaseModel):
    """What the guard needs from a state; no field can hold a value of the state."""

    model_config = MODEL_CONFIG

    lineage: Lineage
    serial: int = Field(ge=0, le=SERIAL_MAX)
    addresses: tuple[ResourceAddress, ...]
    outside_grammar: int = Field(ge=0)
    deposed: int = Field(ge=0)

    @model_validator(mode="after")
    def _sorted(self) -> Self:
        if list(self.addresses) != sorted(set(self.addresses)):
            msg = "addresses must be sorted and without repetitions"
            raise ValueError(msg)
        return self

    @property
    def empty(self) -> bool:
        """No instance of a managed resource at all (D4)."""
        return not self.addresses and self.outside_grammar == 0 and self.deposed == 0


def _case_twin(document: dict[str, Any], read: frozenset[str]) -> bool:
    return any(key not in read and key.casefold() in read for key in document)


def _suffix(instance: dict[str, Any]) -> str | Literal[False] | None:
    """The key of an instance in an address; None outside the grammar, False unreadable."""
    if "index_key" not in instance:
        return ""
    key = instance["index_key"]
    if type(key) is int:
        return f"[{key}]" if 0 <= key <= _INDEX_MAX else None
    if type(key) is str:
        return f'["{key}"]' if _KEY.fullmatch(key) else None
    return False


def _deposed(instance: dict[str, Any]) -> bool | None:
    """Whether the instance is a deposed object; None for a malformed key."""
    key = instance.get("deposed", "")
    if type(key) is not str or not (key == "" or _DEPOSED.fullmatch(key)):
        return None
    return key != ""


class _Count:
    def __init__(self) -> None:
        self.addresses: set[str] = set()
        self.outside = 0
        self.deposed = 0


def _resource(resource: object, count: _Count) -> UnreadableReason | None:
    if type(resource) is not dict or _case_twin(resource, _RESOURCE_KEYS):
        return "resources"
    mode = resource.get("mode")
    if type(mode) is str and mode == "data":
        return None
    module, kind, name = resource.get("module", ""), resource.get("type"), resource.get("name")
    if mode != "managed" or type(module) is not str or type(kind) is not str:
        return "resources"
    if type(name) is not str:
        return "resources"
    if "module" in resource and not _MODULE.fullmatch(module):
        prefix = None
    else:
        prefix = f"{module}." if module else ""
    parts = prefix is not None and _PART.fullmatch(kind) and _PART.fullmatch(name)
    instances = resource.get("instances")
    if type(instances) is not list:
        return "instances"
    for instance in instances:
        if type(instance) is not dict or _case_twin(instance, _INSTANCE_KEYS):
            return "instances"
        status, deposed, suffix = instance.get("status", ""), _deposed(instance), _suffix(instance)
        if type(status) is not str or status not in {"", "tainted"} or deposed is None:
            return "instances"
        if suffix is False:
            return "instances"
        if deposed:
            count.deposed += 1
            continue
        address = f"{prefix}{kind}.{name}{suffix}" if parts and suffix is not None else None
        if address is None or not is_address(address):
            count.outside += 1
        elif address in count.addresses:
            return "instances"
        else:
            count.addresses.add(address)
    return None


def read_pulled_state(data: bytes) -> PulledState | NoState | UnreadableState:
    """The stdout of ``tofu state pull`` with exit code 0, as a value (D2); never raises."""
    if data == b"":
        return NoState()
    document = strict_json(data)
    if type(document) is not dict or _case_twin(document, _DOCUMENT_KEYS):
        return UnreadableState(reason="json")
    version, lineage = document.get("version"), document.get("lineage")
    serial, resources = document.get("serial"), document.get("resources")
    if type(version) is not int or version != 4:
        return UnreadableState(reason="version")
    if type(lineage) is not str or not UUID_PATTERN.fullmatch(lineage):
        return UnreadableState(reason="lineage")
    if type(serial) is not int or not 0 <= serial <= SERIAL_MAX:
        return UnreadableState(reason="serial")
    if type(resources) is not list:
        return UnreadableState(reason="resources")
    count = _Count()
    for resource in resources:
        reason = _resource(resource, count)
        if reason is not None:
            return UnreadableState(reason=reason)
    return PulledState(
        lineage=lineage,
        serial=serial,
        addresses=tuple(sorted(count.addresses)),
        outside_grammar=count.outside,
        deposed=count.deposed,
    )
