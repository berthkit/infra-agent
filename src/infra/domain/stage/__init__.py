"""A stage of a project: its statuses and their transitions (ADR-013) and the key of its
state (ADR-001)."""

from infra.domain.stage.state_key import stage_problem, state_key
from infra.domain.stage.status import STATUSES, Status
from infra.domain.stage.transitions import (
    COMMANDS,
    HISTORY_RULES,
    TRANSITION_PAIRS,
    TRANSITIONS,
    Command,
    Edge,
    Moved,
    Outcome,
    Refused,
    StageFacts,
    Stayed,
    Step,
    condition_holds,
    current_status,
    decide,
    execution_proved,
    history_problem,
    stage_kind,
)

__all__ = [
    "COMMANDS",
    "HISTORY_RULES",
    "STATUSES",
    "TRANSITIONS",
    "TRANSITION_PAIRS",
    "Command",
    "Edge",
    "Moved",
    "Outcome",
    "Refused",
    "StageFacts",
    "Status",
    "Stayed",
    "Step",
    "condition_holds",
    "current_status",
    "decide",
    "execution_proved",
    "history_problem",
    "stage_kind",
    "stage_problem",
    "state_key",
]
