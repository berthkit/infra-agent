"""The key of a stage's state in the project's backend (ADR-001, ADR-002, ADR-006).

One source for the rule (plan Z1.11.7a, D18): the decision log checks the field
``state_key`` of its entries against it, and the render of the backend block (Z1.5.3)
imports it instead of keeping a second copy.
"""

from infra.domain.bootstrap.spec import BOOTSTRAP
from infra.domain.tenancy.ids import ID_MIN, STAGE_MAX, env_problem, id_problem

BOOTSTRAP_STATE_SEGMENT = "_bootstrap"


def stage_problem(project: str, environment: str | None, stage: str) -> str | None:
    """Why the three do not name a stage, or None; the reason never repeats a value.

    ``environment`` is None exactly for the stage ``bootstrap`` of the project level.
    """
    checks = (
        ("project", id_problem(project)),
        ("environment", None if environment is None else env_problem(environment)),
        ("stage", id_problem(stage, ID_MIN, STAGE_MAX)),
    )
    for name, problem in checks:
        if problem is not None:
            return f"{name} {problem}"
    if (environment is None) != (stage == BOOTSTRAP):
        return "the environment must be absent for the stage bootstrap and present otherwise"
    return None


def state_key(project: str, environment: str | None, stage: str) -> str:
    """``<project>/_bootstrap.tfstate`` or ``<project>/<environment>/<stage>.tfstate``.

    Raises ValueError for input that names no stage: a bug in the caller, never a key.
    """
    problem = stage_problem(project, environment, stage)
    if problem is not None:
        raise ValueError(problem)
    if environment is None:
        return f"{project}/{BOOTSTRAP_STATE_SEGMENT}.tfstate"
    return f"{project}/{environment}/{stage}.tfstate"
