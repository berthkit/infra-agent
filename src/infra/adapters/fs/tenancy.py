"""Read client.yaml and project.yaml from the client repository (plan Z1.2.1; Z1.1b.1).

The file system side of ``infra.domain.tenancy.check``: read each file, then let the
domain check its text. Findings of both files are reported at once, in one ``Failed``.
"""

import os
from pathlib import PurePosixPath

from pydantic import BaseModel

from infra.adapters.fs.files import read_text
from infra.adapters.fs.paths import RepoRoot, inside
from infra.domain.results import Failed, Finding
from infra.domain.tenancy.check import (
    CLIENT_FILE,
    ID,
    FileCheck,
    Tenancy,
    check_accounts,
    check_client,
    check_project,
    check_project_id,
    check_text,
    client_of,
    project_file,
    project_of,
    tenancy_of,
    unreadable,
)
from infra.domain.tenancy.models import Client, Project
from infra.domain.yaml_input import READ, finding


def _read_check[M: BaseModel](root: RepoRoot, rel: PurePosixPath, model: type[M]) -> FileCheck[M]:
    try:
        text = read_text(root, rel)
    except Failed as exc:
        return unreadable(exc)
    return check_text(text, rel.as_posix(), model)


def _project(root: RepoRoot, project_id: str) -> FileCheck[Project]:
    return check_project(_read_check(root, project_file(project_id), Project), project_id)


def load_client(root: RepoRoot) -> Client:
    return client_of(read_client(root))


def load_project(root: RepoRoot, project_id: str) -> Project:
    check_project_id(project_id)
    return project_of(_project(root, project_id))


def read_client(root: RepoRoot) -> FileCheck[Client]:
    """The check of client.yaml with its own rules, to be reused by ``load_tenancy_with``
    (plan Z1.2.3, U9; plan Z1.2.8b, D14)."""
    return check_client(_read_check(root, CLIENT_FILE, Client))


PROJECTS = PurePosixPath("projects")


def list_projects(root: RepoRoot) -> tuple[tuple[str, ...], list[Finding]]:
    """The project ids of the repository: directories under projects/ with project.yaml.

    Sorted, so findings do not depend on the order directories were created (plan Z1.2.4,
    U11). Entries that are not directories are skipped before their name is checked, so a
    stray file cannot block every project. Every directory goes through the path guard: a
    link or a name outside the rules is ``INPUT-PATH-001`` (A-D2). Findings are collected,
    not raised, so they travel with the other findings of the command (plan Z1.2.4, D19).
    """
    directory = inside(root, PROJECTS)
    try:
        with os.scandir(directory) as entries:
            listed = sorted((entry.name, _is_directory(entry)) for entry in entries)
    except FileNotFoundError, NotADirectoryError:
        return (), []
    except OSError as exc:
        message = f"The directory cannot be read ({type(exc).__name__})."
        return (), [finding(READ, message, PROJECTS.as_posix())]
    found: list[str] = []
    problems: list[Finding] = []
    for name, is_directory in listed:
        if not is_directory:
            continue
        try:
            inside(root, PROJECTS / name)
            if os.path.lexists(inside(root, project_file(name))):
                found.append(name)
        except Failed as exc:
            problems.extend(exc.findings)
    return tuple(found), problems


def _is_directory(entry: os.DirEntry[str]) -> bool:
    """A directory, also through a link (the path guard then refuses the link)."""
    try:
        return entry.is_dir()
    except OSError:
        return False


def _same_directory(root: RepoRoot, project_id: str, other: str) -> bool:
    """``other`` names the loaded project's own directory under another spelling (letter
    case on Windows and macOS): compared by file identity, not by name (D19)."""
    try:
        own = inside(root, PROJECTS / project_id)
        return own.samefile(inside(root, PROJECTS / other))
    except Failed, OSError:
        return False


_SPELLING = (
    "The project directory's name differs from the project identifier in letter case; "
    "rename the directory to the identifier."
)


def _with_other_projects(
    root: RepoRoot, project_id: str, check: FileCheck[Project]
) -> FileCheck[Project]:
    """ADR-036 and the exclusive Scaleway organization against every other project; a broken
    other project.yaml reports its own findings instead of hiding a collision (fail-closed,
    A-D2)."""
    others: dict[str, frozenset[str]] = {}
    organizations: dict[str, frozenset[str]] = {}
    names, foreign = list_projects(root)
    for other in names:
        if other == project_id:
            continue
        if _same_directory(root, project_id, other):
            foreign.append(finding(ID, _SPELLING, project_file(other).as_posix()))
            continue
        model, findings, _ = _project(root, other)
        foreign.extend(findings)
        if model is not None:
            others[other] = frozenset(model.aws_accounts())
            organizations[other] = model.scaleway_organizations()
    project, findings, parsed = check_accounts(check, others, organizations)
    return project, [*findings, *foreign], parsed


def load_tenancy_with(root: RepoRoot, project_id: str, client: FileCheck[Client]) -> Tenancy:
    """``load_tenancy`` with an already read client.yaml; raises ``Failed``."""
    check_project_id(project_id)
    project = _with_other_projects(root, project_id, _project(root, project_id))
    return tenancy_of(client, project, project_id)


def load_tenancy(root: RepoRoot, project_id: str) -> Tenancy:
    """client.yaml and projects/<project_id>/project.yaml, both checked; raises ``Failed``."""
    return load_tenancy_with(root, project_id, read_client(root))


__all__ = [
    "list_projects",
    "load_client",
    "load_project",
    "load_tenancy",
    "load_tenancy_with",
    "read_client",
]
