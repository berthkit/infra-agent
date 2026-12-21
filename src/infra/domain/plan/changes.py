"""The changes of a read plan, without any value of an attribute (plan Z1.8.1, D4).

``before``, ``after`` and the state hold secrets in plain text (a variable with
``sensitive = true`` is in ``after``), so these types carry only addresses, types, the
action and its reason. Every text they carry has a grammar without control, format or
surrogate characters, so a report, ``--json`` or a summary can show it (C1, C8).

``source_sha256`` names the bytes ``read_plan`` was given. It is an identifier for a report
and a log, not a proof that the bytes passed the reader: any code in the process can build
a ``PlanChanges``.
"""

from collections.abc import Iterable
from itertools import pairwise
from typing import Annotated, Final, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, NonNegativeInt, model_validator

from infra.domain.plan.actions import PlanAction, PlanMode
from infra.domain.results import sanitize_text

FORMAT_VERSION: Final = "1.2"
# The longest address, previous address or module address. The render gives labels of at
# most 20 characters and modules nest at most one level (approvals take 512); a key of
# for_each may be longer, so twice that, still far below the size of any report.
MAX_PLAN_ADDRESS: Final = 1024


def _printable(value: str) -> str:
    if sanitize_text(value) != value:
        msg = "must not hold control, format or surrogate characters"
        raise ValueError(msg)
    return value


PlanAddress = Annotated[
    str, Field(min_length=1, max_length=MAX_PLAN_ADDRESS), AfterValidator(_printable)
]
# The grammar of review r1, C8: what OpenTofu writes, and nothing a terminal would act on.
Label = Annotated[str, Field(pattern=r"^[A-Za-z_][A-Za-z0-9_-]*$", max_length=256)]
Deposed = Annotated[str, Field(pattern=r"^[0-9a-f]{8}$")]
ActionReason = Annotated[str, Field(pattern=r"^[a-z_]{1,64}$")]
ProviderName = Annotated[str, Field(pattern=r"^[\x21-\x7e]{1,256}$")]
Version = Annotated[str, Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class _Frozen(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class PlannedChange(_Frozen):
    """One entry of ``resource_changes``: the current object of an address, or one of its
    deposed objects (``deposed``)."""

    address: PlanAddress
    previous_address: PlanAddress | None
    module_address: PlanAddress | None
    mode: PlanMode
    type: Label
    name: Label
    provider_name: ProviderName
    deposed: Deposed | None
    action: PlanAction
    action_reason: ActionReason | None
    importing: bool

    @model_validator(mode="after")
    def _reads(self) -> Self:
        if (self.mode == "data") != (self.action == "read"):
            msg = "a data source only reads, and a managed resource never reads"
            raise ValueError(msg)
        return self

    def key(self) -> tuple[str, str]:
        """The order and the identity of a change: its address, then its deposed key."""
        return (self.address, self.deposed or "")


class ActionCounts(_Frozen):
    """The number of changes of each action, and of imports apart from the action."""

    no_op: NonNegativeInt
    create: NonNegativeInt
    read: NonNegativeInt
    update: NonNegativeInt
    delete: NonNegativeInt
    delete_create: NonNegativeInt
    create_delete: NonNegativeInt
    forget: NonNegativeInt
    forget_create: NonNegativeInt
    imports: NonNegativeInt

    @property
    def replace(self) -> int:
        """Both orders of a replacement."""
        return self.delete_create + self.create_delete

    @classmethod
    def of(cls, changes: Iterable[PlannedChange]) -> Self:
        counts = dict.fromkeys(cls.model_fields, 0)
        for change in changes:
            counts[change.action.replace("-", "_")] += 1
            counts["imports"] += change.importing
        return cls(**counts)


class PlanChanges(_Frozen):
    """What ``read_plan`` gives for a plan it accepts."""

    format_version: Literal["1.2"]
    terraform_version: Version
    source_sha256: Sha256
    changes: tuple[PlannedChange, ...]
    counts: ActionCounts

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        keys = [change.key() for change in self.changes]
        if any(a >= b for a, b in pairwise(keys)):
            msg = "changes must be sorted by address and deposed key, without repeats"
            raise ValueError(msg)
        if self.counts != ActionCounts.of(self.changes):
            msg = "counts must agree with the changes"
            raise ValueError(msg)
        return self


__all__ = [
    "FORMAT_VERSION",
    "MAX_PLAN_ADDRESS",
    "ActionCounts",
    "PlanChanges",
    "PlannedChange",
]
