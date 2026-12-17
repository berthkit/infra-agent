"""The path guard for the client repository (plan Z1.2.2, D5; audit 2026-11-14, D3).

Every read and write of the tool in a client repository goes through ``inside``: the
root is resolved once, and below it no component may be a symbolic link, a junction or
another reparse point. Links above the root are fine (``/var`` is a link on macOS).

``check_opened`` runs after a file is opened: the handle must be the file the path
names now, and the components are checked again. That narrows the window between the
check and the open; it cannot close it on Windows, which has no ``openat`` or
``O_NOFOLLOW`` (plan Z1.2.2, U2, "Granice gwarancji").
"""

import os
import stat
from pathlib import Path, PurePosixPath
from typing import Final

from infra.domain.repo_paths import parts_problem
from infra.domain.results import Failed, Finding, Location
from infra.domain.tenancy.check import CLIENT_FILE
from infra.domain.yaml_input import SOURCE

PATH_CODE: Final = "INPUT-PATH-001"
_KEY: Final = object()


class RepoRoot:
    """The resolved root of a client repository; made only by ``RepoRoot.resolve``."""

    __slots__ = ("_path",)

    def __init__(self, path: Path, key: object) -> None:
        if key is not _KEY:
            msg = "use RepoRoot.resolve"
            raise TypeError(msg)
        self._path = path

    @classmethod
    def resolve(cls, path: Path) -> RepoRoot:
        """Resolve ``path`` once; raises ``OSError`` when it is not an existing directory."""
        resolved = path.resolve(strict=True)
        if not resolved.is_dir():
            raise NotADirectoryError(str(path))
        return cls(resolved, _KEY)

    @property
    def path(self) -> Path:
        return self._path


LINK_ADVICE: Final = (
    " Replace the link with a regular file or directory, then run the command again."
)
HARD_LINK_ADVICE: Final = (
    " Save the file as a new copy (copy it under a new name and rename it back), then run"
    " the command again."
)
NAME_ADVICE: Final = " Rename the file or directory, then run the command again."
CHECK_ADVICE: Final = " Check the permissions of the path, then run the command again."


def path_failure(message: str, rel: PurePosixPath | None, advice: str = LINK_ADVICE) -> Failed:
    """``INPUT-PATH-001``; the path only when it is canonical, so the finding stays valid."""
    shown = rel if rel is not None and parts_problem(rel) is None else None
    location = Location(path=shown.as_posix()) if shown is not None else None
    return Failed(
        Finding(
            source=SOURCE,
            severity="error",
            code=PATH_CODE,
            message=message + advice,
            location=location,
        )
    )


def is_link(info: os.stat_result) -> bool:
    """A symbolic link, a junction or any other reparse point (Windows)."""
    reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    return stat.S_ISLNK(info.st_mode) or bool(reparse)


def inside(root: RepoRoot, rel: PurePosixPath) -> Path:
    """The path of ``rel`` below ``root``; raises ``Failed`` with ``INPUT-PATH-001``.

    Components that do not exist yet are fine: the caller creates or opens them.
    """
    problem = parts_problem(rel)
    if problem is not None:
        raise path_failure(
            f"The path is not allowed in the repository: {problem}.", None, NAME_ADVICE
        )
    current = root.path
    for index, part in enumerate(rel.parts, 1):
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            break
        except OSError:
            raise path_failure("The path cannot be checked.", rel, CHECK_ADVICE) from None
        if is_link(info):
            prefix = PurePosixPath(*rel.parts[:index])
            raise path_failure("The path goes through a link or a junction.", prefix)
    return root.path.joinpath(*rel.parts)


def check_opened(
    root: RepoRoot, rel: PurePosixPath, path: Path, fileno: int, *, single_link: bool
) -> None:
    """After ``open``: the handle is the file at ``path`` and the components still hold.

    ``single_link`` rejects a file with more than one hard link (reads; plan Z1.2.2, U2).
    """
    opened = os.fstat(fileno)
    try:
        named = path.lstat()
    except OSError:
        raise path_failure("The file changed while it was being opened.", rel) from None
    if (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino) or is_link(named):
        raise path_failure("The file changed while it was being opened.", rel)
    if single_link and opened.st_nlink > 1:
        raise path_failure("The file is a hard link.", rel, HARD_LINK_ADVICE)
    inside(root, rel)


def client_level_above(path: Path) -> int | None:
    """How many levels above ``path`` the nearest client.yaml is, or None (INIT-NESTED-001,
    CONTEXT-NESTED-001). Only existence is checked; the file is never read."""
    for level, parent in enumerate(path.parents, 1):
        if os.path.lexists(parent / CLIENT_FILE.name):
            return level
    return None
