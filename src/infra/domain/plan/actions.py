"""The closed tables of the actions and modes of a change in ``plan.json`` (plan Z1.8.1, D1).

OpenTofu 1.13.12 writes ``change.actions`` as one of nine lists (``actionString`` in
``internal/command/jsonplan/plan.go``) and writes an action it does not know as its bare
name, without an error, while ``format_version`` stays ``1.2``: it did when ``forget``
came in 1.7.0 and ``forget``, ``create`` in 1.12.0. So a list, a mode or a pair of them
outside these tables is a block (``PLAN-ACTION-001``), never a counter "other"; a bump of
``tofu`` that adds an action fails the contract test in its own pull request.

A data source has only ``read``: every reason of a read gives ``["read"]`` and the delete
of a data source is not written. A managed resource never reads. ``ephemeral`` resources
are written to ``resource_changes`` but are outside the table until their decision.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final, Literal, get_args

PlanAction = Literal[
    "no-op",
    "create",
    "read",
    "update",
    "delete",
    "delete-create",
    "create-delete",
    "forget",
    "forget-create",
]
PLAN_ACTION_NAMES: Final[tuple[PlanAction, ...]] = get_args(PlanAction)

# The whole list change.actions, in its order, and the one action it is; nothing else.
PLAN_ACTIONS: Final[Mapping[tuple[str, ...], PlanAction]] = MappingProxyType(
    {
        ("no-op",): "no-op",
        ("create",): "create",
        ("read",): "read",
        ("update",): "update",
        ("delete",): "delete",
        ("delete", "create"): "delete-create",
        ("create", "delete"): "create-delete",
        ("forget",): "forget",
        ("forget", "create"): "forget-create",
    }
)

PlanMode = Literal["managed", "data"]
PLAN_MODES: Final[tuple[PlanMode, ...]] = get_args(PlanMode)

# The allowed pairs (mode, list), written out positively (C17): a mode outside the table
# never passes with a known list.
ALLOWED_PAIRS: Final[frozenset[tuple[str, tuple[str, ...]]]] = frozenset(
    {("data", ("read",))}
    | {("managed", actions) for actions in PLAN_ACTIONS if actions != ("read",)}
)


def planned_action(mode: str, actions: tuple[str, ...]) -> PlanAction | None:
    """The action of a change of ``mode`` with the list ``actions``; None outside the table."""
    if (mode, actions) not in ALLOWED_PAIRS:
        return None
    return PLAN_ACTIONS[actions]


__all__ = [
    "ALLOWED_PAIRS",
    "PLAN_ACTIONS",
    "PLAN_ACTION_NAMES",
    "PLAN_MODES",
    "PlanAction",
    "PlanMode",
    "planned_action",
]
