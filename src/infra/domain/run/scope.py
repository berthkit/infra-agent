"""The scope of a run report: the client, project, environment and stage of the call (plan
Z1.8.3e, D4; invariant 5).

All reports of a user lie in one ``~/.infra/runs``, so a report of client A could be used in
the repository of client B. Every consumer of a report (the approval from a report, the
package, the approvals of a project) checks its scope before it reads anything else:
``report.client`` must be the client of the repository, and the project, environment and
stage must be those of the call when the directory or the flags give them. The directory of
the report's stage must also exist in this repository, spelled as its identifier
(``stage_dir_finding``; the adapter decides it).

``RUN-CONTEXT-001`` is a block (exit code 2). Its message names the level that differs in
fixed text and carries no value of the report: no client, project, environment, stage,
address or hash (A4, W1). No I/O.
"""

from typing import Final

from infra.domain.results import Finding
from infra.domain.run.report import SOURCE, RunReport

RUN_CONTEXT: Final = "RUN-CONTEXT-001"
_WHAT_TO_DO: Final = (
    "Run the command in the repository and directory the plan was made for (for another "
    "stage, change to its directory), or plan again."
)


def _finding(message: str) -> Finding:
    return Finding(source=SOURCE, severity="blocked", code=RUN_CONTEXT, message=message)


def _another(level: str) -> Finding:
    return _finding(
        f"The report of the run belongs to another {level} than this repository and "
        f"directory. {_WHAT_TO_DO}"
    )


def scope_finding(
    report: RunReport,
    *,
    client: str,
    project: str | None,
    environment: str | None,
    stage: str | None,
) -> Finding | None:
    """``RUN-CONTEXT-001`` for the first level of ``report`` that differs from the call, or
    None. ``client`` is always compared; the other levels when the call gives them (the
    directory or the flags). In the directory of the project's ``bootstrap`` stage the call
    gives the stage and no environment, so a report of an environment differs in its stage."""
    if report.client != client:
        return _another("client")
    if project is not None and report.project != project:
        return _another("project")
    if environment is not None and report.environment != environment:
        return _another("environment")
    if stage is not None and report.stage != stage:
        return _another("stage")
    return None


def stage_dir_finding() -> Finding:
    """``RUN-CONTEXT-001`` when the directory of the report's stage is not in this repository
    or one of its levels is spelled in other letter case than the identifier."""
    return _finding(
        "The directory of the stage of the run report does not exist in this repository, or "
        "a directory on its path is spelled in other letter case than the identifier. "
        + _WHAT_TO_DO
    )
