"""``EnvironmentFiles`` on the local file system (plan Z1.3.10c, D2, D7, D8; R1-R4, R9).

The listing of ``stages/`` and of the levels above it is ``environment.list_stages``, shared
with ``infra validate`` (plan Z1.3.9, D2): the spelling on disk and the kind of each entry,
without following links; a level spelled otherwise is ``CONTEXT-PATH-001``, never a second
directory.

Writing is all or nothing: the missing levels, then every directory of a stage, then each
spec.yaml through ``create_new`` (a temporary file and ``link``, never over a name). After
any exception, an interruption included, everything this call created is removed in the
reverse order, each entry only when it is still the one this call created: the same
identity (``st_dev``, ``st_ino``) as when it was created and, for a file, the same bytes,
because ext4 gives a file created right after another was removed the freed inode number
(impl-rv r1, 1). Files go with ``unlink``, directories with ``rmdir``, never recursively.
Each entry is on the list before the call that creates it (impl-rv r1, 2). What cannot be
removed is listed, one ``BLUEPRINT-CLEANUP-001`` each. A killed process (``SIGKILL``, power
loss) leaves directories behind; the next call reports them as entries without spec.yaml.
"""

import os
import stat
from collections.abc import Sequence
from pathlib import PurePosixPath
from typing import Final

from infra.adapters.fs.environment import RENAME, SPEC_FILE, levels, list_stages
from infra.adapters.fs.files import open_regular, read_text
from infra.adapters.fs.paths import RepoRoot, is_link
from infra.adapters.fs.repo_files import (
    TEMP_SUFFIX,
    UNKNOWN,
    Created,
    Made,
    create_new,
    identity,
    make_dir,
)
from infra.domain.blueprints.command import stage_taken
from infra.domain.blueprints.params import SOURCE
from infra.domain.repo_paths import parts_problem
from infra.domain.results import Failed, Finding, Location
from infra.domain.spec.layout import StageListing

WRITE: Final = "BLUEPRINT-WRITE-001"
CLEANUP: Final = "BLUEPRINT-CLEANUP-001"
_REMOVED = (
    "everything this command created was removed, except the entries of BLUEPRINT-CLEANUP-001"
)
_IO = (
    "A directory or file could not be written ({}); "
    + _REMOVED
    + ". Check the permissions and the free space, then run the command again."
)
_STOPPED = "The command was interrupted while writing; " + _REMOVED + ". Run the command again."
_TEMP = (
    "The temporary file of a write could not be removed; "
    + _REMOVED
    + ". Check the permissions, then run the command again."
)
_LEFT = (
    "This entry was created by the command and could not be removed after the error: "
    "remove it, then run the command again."
)
_CHANGED = (
    "The command created an entry at this path, but the entry there now is not the one it "
    "created, or it could not be checked, so it was kept: inspect it, remove it if it is not "
    "yours, then run the command again."
)
_SPELLED = RENAME.removesuffix(".") + ", or give --project and --env as spelled on disk."


def _finding(code: str, message: str, rel: PurePosixPath) -> Finding:
    location = Location(path=rel.as_posix()) if parts_problem(rel) is None else None
    return Finding(source=SOURCE, severity="error", code=code, message=message, location=location)


def _write_failure(rel: PurePosixPath, exc: OSError) -> Failed:
    return Failed(_finding(WRITE, _IO.format(type(exc).__name__), rel))


def _ours(made: Made, info: os.stat_result) -> bool:
    """Whether the entry at ``made.path`` is still the one this call created."""
    if is_link(info) or made.identity == UNKNOWN or identity(info) != made.identity:
        return False
    if made.data is None:
        return stat.S_ISDIR(info.st_mode)
    # The inode number alone does not tell a file swapped in at the name (impl-rv r1, 1).
    try:
        with open_regular(made.path) as handle:
            same = identity(os.fstat(handle.fileno())) == made.identity
            return same and handle.read(len(made.data) + 1) == made.data
    except OSError:
        return False


class LocalEnvironmentFiles:
    """``projects/<project>/envs/<environment>/`` of the client repository at ``root``."""

    def __init__(
        self, root: RepoRoot, project: str, environment: str, *, spelled: str = _SPELLED
    ) -> None:
        self._root = root
        self._stages = PurePosixPath("projects", project, "envs", environment, "stages")
        self._spelled = spelled  # the message of a level spelled otherwise (plan Z1.3.9, R2-3)

    def entries(self) -> StageListing:
        return list_stages(self._root, self._stages, self._spelled)

    def read(self, stage: str) -> str:
        return read_text(self._root, self._stages / stage / SPEC_FILE)

    def create(self, files: Sequence[tuple[str, bytes]]) -> tuple[PurePosixPath, ...]:
        created: Created = []
        at = self._stages
        try:
            missing = levels(self._root, self._stages, self._spelled)
            if isinstance(missing, Finding):
                raise Failed(missing)
            for at in (*missing, *(self._stages / stage for stage, _ in files)):
                make_dir(self._root, at, created)
            for stage, data in files:
                at = self._stages / stage / SPEC_FILE
                if not create_new(self._root, at, data, _write_failure, created):
                    raise _write_failure(at, FileExistsError())
                if any(TEMP_SUFFIX in made.rel.name for made in created):
                    raise Failed(_finding(WRITE, _TEMP, at))
        except BaseException as exc:
            left = self._clean(created)
            cause = self._cause(exc, at)
            if cause is None and not left:
                raise
            raise Failed(
                *(cause or (_finding(WRITE, _IO.format(type(exc).__name__), at),)), *left
            ) from None
        return tuple(made.rel for made in created)

    def _cause(self, exc: BaseException, at: PurePosixPath) -> tuple[Finding, ...] | None:
        if isinstance(exc, Failed):
            return exc.findings
        if isinstance(exc, FileExistsError) and at.parent == self._stages:
            return (stage_taken(None, at.as_posix(), existing=False),)  # a race (R1)
        if isinstance(exc, KeyboardInterrupt):
            return (_finding(WRITE, _STOPPED, at),)
        if isinstance(exc, OSError):
            return (_finding(WRITE, _IO.format(type(exc).__name__), at),)
        return None

    @staticmethod
    def _clean(created: Created) -> list[Finding]:
        """Remove what this call created, newest first; one finding per entry left, in
        that order: an entry that is no longer this call's is kept and named as such."""
        left: list[Finding] = []
        for made in reversed(created):
            try:
                info = made.path.lstat()
            except FileNotFoundError:
                continue
            except OSError:
                left.append(_finding(CLEANUP, _CHANGED, made.rel))
                continue
            if not _ours(made, info):
                left.append(_finding(CLEANUP, _CHANGED, made.rel))
                continue
            try:
                if made.data is None:
                    made.path.rmdir()
                else:
                    made.path.unlink()
            except OSError:
                left.append(_finding(CLEANUP, _LEFT, made.rel))
        return left
