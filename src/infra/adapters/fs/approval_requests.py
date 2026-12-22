"""``RequestFiles`` on the local file system (plan Z1.8.3e, A1, A2, W7, W10).

The path is put together only from identifiers (``stage_problem``): any other argument is a
stage that is not in this repository, so nothing outside ``projects/`` is ever listed or
read. Existence and spelling come from ``levels``, shared with ``infra validate``: a level
listed under exactly its name exists, a level spelled otherwise is no stage (None) on every
system, and the file is read only after that through ``read_text`` (the path guard, UTF-8,
1 MiB). The file itself spelled otherwise (``Approvals.yaml``) is ``CONTEXT-PATH-001``, the
same on every system, instead of a file read on one system and missing on another.
"""

from pathlib import PurePosixPath
from typing import Final

from infra.adapters.fs.environment import SPELLING, levels
from infra.adapters.fs.files import read_text
from infra.adapters.fs.paths import RepoRoot, inside
from infra.domain.approval.requests import REQUESTS_FILE
from infra.domain.context import BOOTSTRAP, ENVS, PROJECTS, STAGES
from infra.domain.results import Failed, Finding
from infra.domain.stage.state_key import stage_problem
from infra.ports.approval_requests import StageRequests

_FILE_SPELLED: Final = (
    "The file of the requests for approval is spelled on disk in other letter case than "
    f"{REQUESTS_FILE}, so no system reads it as the file of the stage. Rename the file to "
    f"{REQUESTS_FILE}."
)


class LocalRequestFiles:
    """``approvals.yaml`` of the stages of the client repository at ``root``."""

    def __init__(self, root: RepoRoot) -> None:
        self._root = root

    def read(self, project: str, environment: str | None, stage: str) -> StageRequests | None:
        if stage_problem(project, environment, stage) is not None:
            return None  # not identifiers: never a path (W10)
        if environment is None:
            directory = PurePosixPath(PROJECTS, project, BOOTSTRAP)
        else:
            directory = PurePosixPath(PROJECTS, project, ENVS, environment, STAGES, stage)
        rel = directory / REQUESTS_FILE
        inside(self._root, rel)  # a link or a junction on the path: INPUT-PATH-001
        missing = levels(self._root, rel, _FILE_SPELLED)
        if isinstance(missing, Finding):
            if missing.code != SPELLING:
                raise Failed(missing)  # a level that cannot be listed: INPUT-READ-001
            if missing.location is None or missing.location.path != rel.as_posix():
                return None  # a directory spelled otherwise (A2)
            raise Failed(missing)
        if missing and missing[0] != rel:
            return None  # a level of the stage's directory does not exist
        text = None if missing else read_text(self._root, rel)
        return StageRequests(shown=rel.as_posix(), text=text)
