"""Find the client repository of one call (plan Z1.2.3, D1, D2, U1, U2, U14).

The start is the *logical* working directory: on Windows ``getcwd`` keeps junctions, on
POSIX ``$PWD`` keeps symbolic links when it names the same directory as ``getcwd``. The
root is the first directory with client.yaml walking up from the start, without resolving
links, or ``--repo``. Then:

- client.yaml above the root, on the logical or on the resolved path, is
  ``CONTEXT-NESTED-001``: a link to another repository's root would otherwise make that
  repository the root (U1);
- every directory between the root and the start must be listed under exactly that name
  in its parent, or ``CONTEXT-PATH-001``: other letter case and 8.3 short names would
  otherwise hide the fixed segments ``projects``, ``envs``, ``stages`` (U2);
- links and junctions below the root are ``INPUT-PATH-001`` (path guard, Z1.2.2).

Without ``$PWD`` (MCP, IDE, ``subprocess``) a link below the root is invisible on POSIX;
``--client`` and ``--repo`` protect such callers (plan, "Ryzyka").
"""

import os
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path, PurePosixPath
from typing import Final

from infra.adapters.fs.decision_queue import LocalDecisionQueue
from infra.adapters.fs.environment import RENAME, levels, list_environments
from infra.adapters.fs.files import read_bytes
from infra.adapters.fs.generated_files import replace_generated
from infra.adapters.fs.paths import RepoRoot, client_level_above, inside
from infra.adapters.fs.stages import LocalEnvironmentFiles
from infra.adapters.fs.tenancy import load_tenancy_with, read_client
from infra.domain.naming import LOCK_PATH
from infra.domain.render.modules import MODULES_PATH
from infra.domain.results import Failed, Finding
from infra.domain.spec.layout import EnvironmentListing
from infra.domain.tenancy.check import CLIENT_FILE, FileCheck, Tenancy, client_of
from infra.domain.tenancy.models import Client
from infra.domain.yaml_input import MAX_BYTES, READ, finding

SOURCE: Final = "context"
REPO: Final = "CONTEXT-REPO-001"
NESTED: Final = "CONTEXT-NESTED-001"
CWD: Final = "CONTEXT-CWD-001"
PATH: Final = "CONTEXT-PATH-001"
_SPELLED: Final = (
    "A directory on the way to {file}, or the file, is spelled on disk in "
    "other letter case than infra writes it. Rename it as in location.path."
)

Lister = Callable[[Path], Iterable[str]]


def _fail(code: str, message: str) -> Failed:
    return Failed(Finding(source=SOURCE, severity="error", code=code, message=message))


def _unreadable(rel: PurePosixPath, message: str) -> Failed:
    return Failed(finding(READ, message, rel.as_posix()))


def logical_cwd(environ: Mapping[str, str], *, windows: bool = os.name == "nt") -> Path:
    """The working directory as the user reached it (D1)."""
    try:
        physical = str(Path.cwd())
    except FileNotFoundError:
        raise _fail(
            CWD, "The current directory does not exist; change to an existing one."
        ) from None
    if windows:
        return Path(physical)
    pwd = environ.get("PWD", "")
    if pwd.startswith("/") and not ({".", ".."} & set(pwd.split("/"))):
        try:
            if Path(pwd).samefile(physical):
                return Path(pwd)
        except OSError:
            pass
    return Path(physical)


def _has_client_file(directory: Path) -> bool:
    return os.path.lexists(directory / CLIENT_FILE.name)


def _root_from(start: Path, explicit: Path | None) -> Path:
    if explicit is not None:
        if ".." in explicit.parts:
            raise _fail(REPO, "--repo must not contain '..'; give the repository root.")
        root = explicit if explicit.is_absolute() else start / explicit
        if not _has_client_file(root):
            raise _fail(REPO, "--repo has no client.yaml; give the client repository root.")
        return root
    for directory in (start, *start.parents):
        if _has_client_file(directory):
            return directory
    raise _fail(
        REPO,
        "No client.yaml in the current directory or above it. Change to a client "
        "repository, or give its root with --repo.",
    )


def _nested_level(logical_root: Path, resolved_root: Path) -> int | None:
    for level, parent in enumerate(logical_root.parents, 1):
        if _has_client_file(parent):
            return level
    return client_level_above(resolved_root)


def _listing(directory: Path) -> Iterable[str]:
    with os.scandir(directory) as entries:
        return [entry.name for entry in entries]


def literal_parts(root: Path, parts: tuple[str, ...], listing: Lister = _listing) -> None:
    """Each part is listed under exactly that name in its parent (U2); raises ``Failed``."""
    current = root
    for part in parts:
        try:
            names = set(listing(current))
        except OSError:
            names = set()
        if part not in names:
            raise _fail(
                PATH,
                "A directory on the way from the repository root is not spelled as on "
                "disk (letter case or a short 8.3 name). Change to it with the names as "
                "they are on disk.",
            )
        current = current / part


class LocalRepoContext:
    """``RepoContext`` for one repository: client.yaml is read and checked once (U9)."""

    def __init__(self, root: RepoRoot, parts: tuple[str, ...]) -> None:
        self._root = root
        self._parts = parts
        self._client: FileCheck[Client] | None = None

    def rel_parts(self) -> tuple[str, ...]:
        return self._parts

    def _client_check(self) -> FileCheck[Client]:
        if self._client is None:
            self._client = read_client(self._root)
        return self._client

    def client(self) -> Client:
        return client_of(self._client_check())

    def tenancy(self, project_id: str) -> Tenancy:
        return load_tenancy_with(self._root, project_id, self._client_check())

    def environment_files(self, project: str, environment: str) -> LocalEnvironmentFiles:
        """The files of one environment of this repository (plan Z1.3.10c); the port
        ``RepoContext`` stays as it is."""
        return LocalEnvironmentFiles(self._root, project, environment)

    def environments(self, project: str) -> EnvironmentListing:
        """The directories of ``projects/<project>/envs/`` (plan Z1.3.9, D2)."""
        return list_environments(self._root, project)

    def environment_reader(self, project: str, environment: str) -> LocalEnvironmentFiles:
        """The files of one environment for ``infra validate``: a level spelled otherwise
        gets the advice to rename it, never a flag (plan Z1.3.9, R2-3)."""
        return LocalEnvironmentFiles(self._root, project, environment, spelled=RENAME)

    def decision_queue(self, client: str, project: str) -> LocalDecisionQueue:
        """The decision log queue of one project of this repository (plan Z1.11.7d)."""
        return LocalDecisionQueue(self._root, client, project)

    def names_lock(self, stage: PurePosixPath) -> bytes | None:
        """The port ``NamesLockFiles`` (plan Z1.11.7h, D6)."""
        return self._generated(stage, LOCK_PATH)

    def stage_modules(self, stage: PurePosixPath) -> bytes | None:
        """The port ``StageModulesFiles`` (plan Z1.5.1b, D3)."""
        return self._generated(stage, MODULES_PATH)

    def _generated(self, stage: PurePosixPath, file: str) -> bytes | None:
        rel = stage / file
        data = read_bytes(self._root, rel, MAX_BYTES, _unreadable)
        spelled = levels(self._root, rel, _SPELLED.format(file=file))
        if isinstance(spelled, Finding):
            raise Failed(spelled)
        return data

    def replace_generated(
        self, directory: PurePosixPath, files: Mapping[str, bytes], lock_before: bytes | None
    ) -> None:
        """The port ``GeneratedFiles`` (plan Z1.5.9c, D2)."""
        replace_generated(self._root, directory, files, lock_before)


def discover(start: Path, explicit: Path | None, listing: Lister = _listing) -> LocalRepoContext:
    """The repository of one call (D2); raises ``Failed``."""
    logical_root = _root_from(start, explicit)
    try:
        root = RepoRoot.resolve(logical_root)
    except OSError:
        raise _fail(REPO, "The client repository root cannot be opened.") from None
    level = _nested_level(logical_root, root.path)
    if level is not None:
        raise _fail(
            NESTED,
            f"The directory {level} level(s) above the repository root has client.yaml: "
            "a client repository cannot contain another one. Remove the stray client.yaml, "
            "or the link that leads into another repository.",
        )
    parts: tuple[str, ...] = ()
    # With --repo too, a start inside that repository gives its levels, so a flag that
    # contradicts the directory is an error there as well (implementation review U1, D4).
    if start != logical_root and start.is_relative_to(logical_root):
        parts = start.relative_to(logical_root).parts
        literal_parts(logical_root, parts, listing)
        inside(root, PurePosixPath(*parts))
    elif explicit is not None:
        parts = _parts_under_explicit_root(start, root, listing)
    return LocalRepoContext(root, parts)


def _parts_under_explicit_root(start: Path, root: RepoRoot, listing: Lister) -> tuple[str, ...]:
    """--repo spelled differently from the start (a junction, a link, an 8.3 name):
    membership is decided on resolved paths, so the directory still gives its levels and a
    contradicting flag stays an error (implementation review r2, U6)."""
    try:
        resolved = start.resolve(strict=True)
    except OSError:
        return ()
    if resolved == root.path or not resolved.is_relative_to(root.path):
        return ()
    parts = resolved.relative_to(root.path).parts
    literal_parts(root.path, parts, listing)
    inside(root, PurePosixPath(*parts))
    return parts
