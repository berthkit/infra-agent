"""A stage of a project: its statuses (ADR-013) and the key of its state (ADR-001)."""

from infra.domain.stage.state_key import stage_problem, state_key
from infra.domain.stage.status import STATUSES, Status

__all__ = ["STATUSES", "Status", "stage_problem", "state_key"]
