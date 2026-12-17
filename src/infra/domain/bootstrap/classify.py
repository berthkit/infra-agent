"""The classification of a change of a bootstrap stage's specification against its reference
(plan Z1.3.10b, D4, D5; ADR-033 with its change of 2026-12-01).

The reference is the last confirmed specification of the stage, or the reason there is
none. Writing it (Z1.5.8a) and confirming it against the decision log (Z1.11.7) are other
tasks; this function only decides. Fail-closed: no confirmed reference blocks, whatever the
change; a difference that no row of the table explains counts as a trust field.

Messages are fixed text with the stage; ``location.field`` is a path of project.yaml with
keys of ``environments`` only, never a value from either specification (review r1,
condition 5).
"""

import copy
from dataclasses import dataclass
from typing import Literal

from infra.domain.bootstrap.fields import FIELDS, NEVER_CHANGED, FieldRow
from infra.domain.bootstrap.spec import BootstrapStack
from infra.domain.results import Finding, Location, Severity
from infra.domain.spec.canonical import spec_hash

REFERENCE = "BOOTSTRAP-REFERENCE-001"
TRUST = "BOOTSTRAP-TRUST-001"
TRUST_REMOVED = "BOOTSTRAP-TRUST-002"
CHANGE = "BOOTSTRAP-CHANGE-001"

MissingReason = Literal["absent", "hash-mismatch", "unreadable", "log-unavailable"]


@dataclass(frozen=True)
class ConfirmedReference:
    spec: BootstrapStack


@dataclass(frozen=True)
class MissingReference:
    reason: MissingReason


Reference = ConfirmedReference | MissingReference

_WHY: dict[MissingReason, str] = {
    "absent": "its inputs file is missing",
    "hash-mismatch": "its inputs file does not match the decision log",
    "unreadable": "its inputs file cannot be read",
    "log-unavailable": "the decision log cannot be read",
}
_APPLY = (
    "Generate and apply the package of the stage {stage}; after infra verify, the commands "
    "of other stages run again. infra verify and infra stage hold work despite this block."
)
_TRUST = "A field the roles of the bootstrap trust changed since {stage} was last confirmed. "
_NEVER = (
    "The backend and the project identifier do not change after the bootstrap (ADR-023): "
    "revert this change in project.yaml. Commands of other stages are blocked until then."
)
_UNEXPLAINED = (
    "The specification of {stage} changed outside the fields of project.yaml (e.g. a new "
    "release of infra). "
)
_REMOVED = (
    "A human removed from this list is still trusted by the roles in the cloud until the "
    "package of {stage} is applied (ADR-033). "
)
_CHANGE = (
    "A budget, the owner, a notification route or the list of allowed recipients changed: "
    "{stage} goes back to rolled out, without a block. Apply "
    "its package. The change counts against the last confirmed reference, so a render of "
    "{stage} before that may block (docs/formats/bootstrap.md)."
)

_MISSING = object()
type _Data = dict[str, object]


def _get(data: object, path: list[str]) -> object:
    for step in path:
        if not isinstance(data, dict) or step not in data:
            return _MISSING
        data = data[step]
    return data


def _put(data: _Data, path: list[str], value: object) -> None:
    """Set the value at ``path``, making the sections on the way (a section of the reference
    absent now, e.g. identities.scaleway); ``_MISSING`` removes it."""
    *parents, last = path
    node: _Data = data
    for step in parents:
        child = node.get(step)
        if not isinstance(child, dict):
            if value is _MISSING:
                return
            child = node[step] = {}
        node = child
    if value is _MISSING:
        node.pop(last, None)
    else:
        node[last] = value


def _pruned(data: object) -> object:
    """``data`` without sections left empty by ``_put`` (a section added since the reference,
    e.g. environments.<env>.scaleway): no valid specification has an empty section."""
    if not isinstance(data, dict):
        return data
    kept = {key: _pruned(value) for key, value in data.items()}
    return {key: value for key, value in kept.items() if value != {}}


def _places(row: FieldRow, at: str, envs: list[str]) -> list[tuple[str, list[str]]]:
    """(field in project.yaml, path in the specification) for every common environment. A row
    of a leaf of a list's entries (``<list>[].<leaf>``) is at its list (plan Z1.2.8b, W20)."""
    field, at = row.field.split("[]")[0], at.split("[]")[0]
    if "*" not in at:
        return [(field, at.split("."))]
    return [(field.replace("*", env), at.replace("*", env).split(".")) for env in envs]


def _dump(stack: BootstrapStack) -> _Data:
    return stack.model_dump(mode="json", by_alias=True, exclude_defaults=True)


def _envs(data: _Data) -> set[str]:
    found = _get(data, ["spec", "environments"])
    return set(found) if isinstance(found, dict) else set()


def classify(current: BootstrapStack, reference: Reference) -> tuple[Finding, ...]:
    """The findings of the change of one bootstrap stage; empty when nothing changed.

    ``ValueError`` when the reference is of another stage.
    """
    stage = current.metadata.stage
    where = f"projects/{current.metadata.project}/project.yaml"

    def finding(severity: Severity, code: str, message: str, field: str | None) -> Finding:
        location = Location(path=where, field=field)
        return Finding(
            source="bootstrap",
            severity=severity,
            code=code,
            message=message.format(stage=stage),
            location=location,
        )

    if isinstance(reference, MissingReference):
        why = f"There is no confirmed reference of {{stage}}: {_WHY[reference.reason]}. "
        return (finding("blocked", REFERENCE, why + _APPLY, None),)
    if reference.spec.metadata.stage != stage:
        msg = "the reference is of another stage"
        raise ValueError(msg)
    if spec_hash(current) == spec_hash(reference.spec):
        return ()
    now, then = _dump(current), _dump(reference.spec)
    rest = copy.deepcopy(now)  # now with every row's value of the reference
    common = sorted(_envs(now) & _envs(then))
    found: list[Finding] = []
    unexplained = False
    for row in FIELDS:
        at = row.at(stage)
        if at is None:
            continue
        if row.field == "environments":
            for env in sorted(_envs(now) ^ _envs(then)):
                found.append(finding("blocked", TRUST, _TRUST + _APPLY, f"environments.{env}"))
            continue
        for field, path in _places(row, at, common):
            new, old = _get(now, path), _get(then, path)
            _put(rest, path, old)
            if new == old:
                continue
            # A list next to its absent section (e.g. identities.scaleway removed) is an
            # empty list: a human removed with the section is still trusted (plan Z1.2.8b,
            # W19; ADR-033).
            if isinstance(old, list) and new is _MISSING:
                new = []
            elif isinstance(new, list) and old is _MISSING:
                old = []
            if row.klass == "warning":
                found.append(finding("warning", CHANGE, _CHANGE, field))
            elif isinstance(new, list) and isinstance(old, list):
                added = [item for item in new if item not in old]
                removed = [item for item in old if item not in new]
                unexplained |= not added and not removed  # the same entries in another order
                if added:
                    found.append(finding("blocked", TRUST, _TRUST + _APPLY, field))
                if removed:
                    found.append(finding("blocked", TRUST_REMOVED, _REMOVED + _APPLY, field))
            else:
                text = _NEVER if row.field in NEVER_CHANGED else _TRUST + _APPLY
                found.append(finding("blocked", TRUST, text, field))
    # Environments added or removed are explained by their row; the rest must be equal.
    for data, other in ((rest, then), (then, rest)):
        for env in _envs(data) - _envs(other):
            _put(data, ["spec", "environments", env], _MISSING)
    if unexplained or _pruned(rest) != _pruned(then) or not found:
        found.append(finding("blocked", TRUST, _UNEXPLAINED + _APPLY, None))
    return tuple(sorted(dict.fromkeys(found), key=Finding.sort_key))


__all__ = [
    "CHANGE",
    "REFERENCE",
    "TRUST",
    "TRUST_REMOVED",
    "ConfirmedReference",
    "MissingReason",
    "MissingReference",
    "Reference",
    "classify",
]
