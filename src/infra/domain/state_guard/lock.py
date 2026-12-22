"""The reader of an existing ``<key>.tflock`` object (ADR-004; plan Z1.7.2a, D7, W6, FW2).

Every object is a lock, whatever it holds: a file that is too large, not JSON or without the
fields still gives a ``StateLock``, only with fields ``None`` (the message says "not shown").
Of the ``LockInfo`` of OpenTofu only ``Operation``, ``Who`` and ``Created`` are kept, and only
in a closed shape of printable ASCII, so the file cannot put an instruction or a foreign
letter into a message (invariant 9). The shape is stricter than ``sanitize_text``, which
lets any printable text through. ``Who`` is ``user@host`` (``statemgr.NewLockInfo``), personal
data under ADR-004: it is out of ``repr``, and no log entry may carry it.

Source: OpenTofu v1.13.12, ``internal/states/statemgr/locker.go`` (``LockInfo``,
``NewLockInfo``), ``internal/backend/operationtype_string.go`` and the reasons of
``Locker.Lock`` in ``internal/command`` (read 2026-12-21).
"""

import re
from typing import Annotated, Final

from pydantic import AfterValidator, BaseModel, Field

from infra.domain.digests import matching
from infra.domain.state_guard.pulled import MODEL_CONFIG, strict_json

MAX_LOCK_BYTES: Final = 4096
_OPERATIONS: Final = frozenset(
    {
        "OperationTypeApply",
        "OperationTypeInvalid",
        "OperationTypePlan",
        "OperationTypeRefresh",
        "backend from plan",
        "migration destination state",
        "migration source state",
        "state-mv",
        "state-push",
        "state-replace-provider",
        "state-rm",
        "taint",
        "untaint",
        "workspace-new",
    }
)
# user@host; a Windows user is DOMAIN\user.
_WHO: Final = re.compile(r"[A-Za-z0-9._\\$-]{1,64}@[A-Za-z0-9.-]{1,64}")
_CREATED: Final = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?"
    r"(?:Z|[+-][0-9]{2}:[0-9]{2})"
)


def _check_operation(value: str) -> str:
    if value not in _OPERATIONS:
        msg = "must be an operation of OpenTofu"
        raise ValueError(msg)
    return value


class StateLock(BaseModel):
    """The fields of a lock for the message of ``GUARD-STATE-003``; ``None`` when not shown."""

    model_config = MODEL_CONFIG

    operation: Annotated[str, AfterValidator(_check_operation)] | None
    who: Annotated[str, matching(_WHO, "user@host")] | None = Field(repr=False)
    created: Annotated[str, matching(_CREATED, "a time of RFC 3339")] | None


def _kept(value: object, pattern: re.Pattern[str]) -> str | None:
    return value if type(value) is str and pattern.fullmatch(value) else None


def read_lock(data: bytes) -> StateLock:
    """The ``.tflock`` object as a lock (D7); never raises."""
    document = strict_json(data) if len(data) <= MAX_LOCK_BYTES else None
    if type(document) is not dict:
        return StateLock(operation=None, who=None, created=None)
    operation = document.get("Operation")
    return StateLock(
        operation=operation if type(operation) is str and operation in _OPERATIONS else None,
        who=_kept(document.get("Who"), _WHO),
        created=_kept(document.get("Created"), _CREATED),
    )
