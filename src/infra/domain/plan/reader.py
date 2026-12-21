"""The strict reader of ``plan.json``, untrusted data (plan Z1.8.1, D1-D5, D11, D13).

``read_plan`` gives the changes without values or one blocking finding, and raises for no
input. Checks, the first block wins: (1) the size; (2) UTF-8 without a byte order mark, the
depth without recursion, and JSON without repeated keys, NaN, infinite numbers or lone
surrogates, so it reads as Go reads it; (3) an object; (4) ``format_version``
(``PLAN-FORMAT-002``); (5) ``terraform_version`` equal to the version of the lock
(``PLAN-TOFU-001``: consistency against an honest mistake, not authenticity, which is the
binding to ``plan.bin`` of the callers); (6) the keys and types of OpenTofu 1.13.12 and
``errored`` false; (7) each change: keys, types and grammar, its pair (mode, actions) in
the tables (``PLAN-ACTION-001``), and its (address, deposed key) once. Anything else is
``PLAN-FORMAT-001``. A finding holds no value of the file: only the type and place of an
error, with keys of the models, and the address escaped like approvals show it.
"""

import hashlib
import json
import math
import re
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from infra.domain.plan.actions import planned_action
from infra.domain.plan.changes import (
    FORMAT_VERSION,
    ActionCounts,
    ActionReason,
    Deposed,
    Label,
    PlanAddress,
    PlanChanges,
    PlannedChange,
    ProviderName,
)
from infra.domain.results import Finding, Location, sanitize_text

PLAN_FORMAT: Final = "PLAN-FORMAT-001"
PLAN_FORMAT_VERSION: Final = "PLAN-FORMAT-002"
PLAN_TOFU: Final = "PLAN-TOFU-001"
PLAN_ACTION: Final = "PLAN-ACTION-001"
SOURCE: Final = "plan"
# The largest plan.json read; a caller reads at most MAX_PLAN_BYTES + 1 bytes. A resource of
# a provider with its values, configuration and prior state takes a few KiB (5000 buckets
# with policies: 5.9 MiB), terraform_data about 1 KiB (21 KiB for the 20 of the contract
# test). Parsing takes up to about 28 times the bytes in memory (32 MiB of empty containers:
# about 0.9 GiB, reviews of Z1.8.1), so plans of providers larger than this need a measured
# new limit, not a larger runner.
MAX_PLAN_BYTES: Final = 32 * 1024 * 1024
# The deepest nesting of objects and arrays, the document itself the first level. The plan
# of the contract test has 11 levels; values of deep blocks and modules add some. Far below
# the recursion of the parser (5000 levels pass on Windows), and checked before it.
MAX_DEPTH: Final = 128
# An address in a finding is cut like approvals cut it (infra.domain.approval.resource).
_SHOWN_ADDRESS: Final = 512
_VERSION: Final = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
# A text, ended by its quote or by the end of the input (after a lone backslash too), or a
# bracket. A text always matches from its quote, an unended one takes the rest, so the scan
# is linear (no search again from each later quote) and never shallower than the parser gets.
_TOKEN: Final = re.compile(r'"(?:[^"\\]|\\.)*+(?:"|\\?\Z)|[\[\]{}]', re.DOTALL)
_ADVICE: Final = "make the plan again with the tofu of tools.lock.yaml (infra tools install)"


class _Raw(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class _Importing(_Raw):
    id: str | None = None
    identity: Any = None


class _Change(_Raw):
    actions: list[str]
    before: Any = None
    after: Any = None
    after_unknown: Any = None
    before_sensitive: Any = None
    after_sensitive: Any = None
    replace_paths: Any = None
    importing: _Importing | None = None
    generated_config: str | None = None
    before_identity: Any = None
    after_identity: Any = None


class _ResourceChange(_Raw):
    address: PlanAddress
    previous_address: PlanAddress | None = None
    module_address: PlanAddress | None = None
    mode: str  # a mode outside the table is PLAN-ACTION-001, not an error of type
    type: Label
    name: Label
    index: int | str | None = None
    provider_name: ProviderName
    deposed: Deposed | None = None
    change: _Change
    action_reason: ActionReason | None = None


class _Plan(_Raw):
    """Every key of OpenTofu 1.13.12 (``jsonplan.Plan``); values are not read."""

    format_version: str
    terraform_version: str
    variables: Any = None
    planned_values: dict[str, Any]
    resource_drift: Any = None
    resource_changes: list[Any] = Field(default_factory=list)  # each a _ResourceChange
    output_changes: Any = None
    prior_state: Any = None
    configuration: Any = None
    relevant_attributes: Any = None
    checks: Any = None
    timestamp: Any = None
    errored: bool


# The keys a finding may name: those of the models, never one of the file.
_KEYS: Final = frozenset(
    name for model in (_Importing, _Change, _ResourceChange, _Plan) for name in model.model_fields
)


class _Blocked(Exception):
    def __init__(self, finding: Finding) -> None:
        self.finding = finding


def _shown(address: str) -> str:
    cut = sanitize_text(address[:_SHOWN_ADDRESS]).encode("ascii", "backslashreplace")
    return cut.decode("ascii") or "(empty address)"


def _block(code: str, message: str, field: str | None = None, address: object = None) -> _Blocked:
    shown = _shown(address) if isinstance(address, str) else None
    location = Location(field=field, address=shown) if field or shown else None
    return _Blocked(
        Finding(source=SOURCE, severity="blocked", code=code, message=message, location=location)
    )


def _format(reason: str, field: str | None = None, address: object = None) -> _Blocked:
    message = f"plan.json is not a plan infra can read ({reason}); {_ADVICE}"
    return _block(PLAN_FORMAT, message, field, address)


def _invalid(error: ValidationError, prefix: str = "", address: object = None) -> _Blocked:
    first = error.errors(include_input=False, include_url=False)[0]
    place = prefix
    for part in first["loc"]:
        if isinstance(part, int):
            place += f"[{part}]"
        else:
            place += ("." if place else "") + (part if part in _KEYS else "(unknown key)")
    return _format(f"{first['type']} at {place or 'the top'}", place or None, address)


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for key, value in pairs:
        if key in found:
            raise ValueError(key)
        found[key] = value
    return found


def _constant(name: str) -> Any:
    raise ValueError(name)


def _float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(text)
    return value


def _too_deep(text: str) -> bool:
    if text.count("[") + text.count("{") < MAX_DEPTH:
        return False
    depth = 0
    for token in _TOKEN.finditer(text):
        char = token.group()
        if char in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                return True
        elif char in "]}":
            depth -= 1
    return False


def _parse(raw: bytes) -> object:
    if len(raw) > MAX_PLAN_BYTES:
        raise _format(f"larger than {MAX_PLAN_BYTES} bytes")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise _format("a byte order mark")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _format("not UTF-8") from None
    if _too_deep(text):
        raise _format(f"nested deeper than {MAX_DEPTH} levels")
    try:
        document = json.loads(
            text, object_pairs_hook=_object, parse_constant=_constant, parse_float=_float
        )
        # A lone surrogate (\ud800) cannot be encoded; Go would replace it silently.
        json.dumps(document, ensure_ascii=False).encode("utf-8")
    except ValueError, RecursionError:
        raise _format(
            "not strict JSON: a syntax error, a repeated key, NaN, an infinite or too long "
            "number, or a lone surrogate"
        ) from None
    return document


def _change(index: int, item: object) -> PlannedChange:
    place = f"resource_changes[{index}]"
    address = item.get("address") if isinstance(item, dict) else None
    try:
        raw = _ResourceChange.model_validate(item)
    except ValidationError as error:
        raise _invalid(error, place, address) from None
    action = planned_action(raw.mode, tuple(raw.change.actions))
    if action is None:
        message = (
            "a change of plan.json has a mode or a list of actions infra does not know; "
            "report the plan as a bug, with the version of tofu"
        )
        raise _block(PLAN_ACTION, message, place, raw.address)
    return PlannedChange(
        address=raw.address,
        previous_address=raw.previous_address,
        module_address=raw.module_address,
        mode="data" if raw.mode == "data" else "managed",
        type=raw.type,
        name=raw.name,
        provider_name=raw.provider_name,
        deposed=raw.deposed,
        action=action,
        action_reason=raw.action_reason,
        importing=raw.change.importing is not None,
    )


def _read(raw: bytes, tofu_version: str) -> PlanChanges:
    digest = hashlib.sha256(raw).hexdigest()
    document = _parse(raw)
    if not isinstance(document, dict):
        raise _format("not an object")
    found = document.get("format_version")
    if not isinstance(found, str) or found != FORMAT_VERSION:
        message = f"plan.json is not in format {FORMAT_VERSION} of tofu {tofu_version}; "
        raise _block(PLAN_FORMAT_VERSION, message + _ADVICE, "format_version")
    found = document.get("terraform_version")
    if not isinstance(found, str) or found != tofu_version:
        message = f"plan.json was not made by tofu {tofu_version} of tools.lock.yaml; "
        raise _block(PLAN_TOFU, message + _ADVICE, "terraform_version")
    try:
        plan = _Plan.model_validate(document)
    except ValidationError as error:
        raise _invalid(error) from None
    if plan.errored:
        raise _format("the plan errored", "errored")
    changes: dict[tuple[str, str], PlannedChange] = {}
    for index, item in enumerate(plan.resource_changes):
        change = _change(index, item)
        if change.key() in changes:
            reason = "a second change of one address and deposed key"
            raise _format(reason, f"resource_changes[{index}]", change.address)
        changes[change.key()] = change
    ordered = tuple(changes[key] for key in sorted(changes))
    return PlanChanges(
        format_version=FORMAT_VERSION,
        terraform_version=tofu_version,
        source_sha256=digest,
        changes=ordered,
        counts=ActionCounts.of(ordered),
    )


def read_plan(raw: bytes, *, tofu_version: str) -> PlanChanges | Finding:
    """The changes of ``raw``, the bytes of ``plan.json``, or one blocking finding.

    ``tofu_version`` is the version of ``tofu`` in ``tools.lock.yaml`` (``load_lock()``),
    never a text of the file; ``ValueError`` when it is not ``X.Y.Z`` (a bug of infra).
    """
    if not isinstance(tofu_version, str) or not _VERSION.fullmatch(tofu_version):
        msg = "tofu_version must be the version X.Y.Z of tools.lock.yaml"
        raise ValueError(msg)
    try:
        return _read(raw, tofu_version)
    except _Blocked as blocked:
        return blocked.finding


__all__ = [
    "MAX_DEPTH",
    "MAX_PLAN_BYTES",
    "PLAN_ACTION",
    "PLAN_FORMAT",
    "PLAN_FORMAT_VERSION",
    "PLAN_TOFU",
    "read_plan",
]
