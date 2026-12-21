"""Reading ``plan.json``: a strict gate of its format and the changes without values (plan
Z1.8.1). The rules on the changes are policies of Rego; this package only reads and counts.
"""

from infra.domain.plan.actions import PLAN_ACTIONS, PlanAction, PlanMode
from infra.domain.plan.changes import ActionCounts, PlanChanges, PlannedChange
from infra.domain.plan.reader import (
    MAX_DEPTH,
    MAX_PLAN_BYTES,
    PLAN_ACTION,
    PLAN_FORMAT,
    PLAN_FORMAT_VERSION,
    PLAN_TOFU,
    read_plan,
)

__all__ = [
    "MAX_DEPTH",
    "MAX_PLAN_BYTES",
    "PLAN_ACTION",
    "PLAN_ACTIONS",
    "PLAN_FORMAT",
    "PLAN_FORMAT_VERSION",
    "PLAN_TOFU",
    "ActionCounts",
    "PlanAction",
    "PlanChanges",
    "PlanMode",
    "PlannedChange",
    "read_plan",
]
