"""The environments of one project and the stages of one environment on disk (plan Z1.3.9,
D2; conditions 4, 6, 8, 14, 15).

``list_environments`` lists ``projects/<project>/envs/`` the way ``list_projects`` lists
``projects/``: directories only, spelled as on disk, sorted, without following links (a link
is ``INPUT-PATH-001``), a file skipped before its name is checked. ``list_stages`` lists
``stages/`` with the kind of each entry (plan Z1.3.10c, D7); whether a stage has spec.yaml
comes from the listing of its directory, never from ``lexists``, so ``Spec.yaml`` is the same
finding on every system. ``levels`` decides the
levels down to a directory: each must be listed under exactly its name in its parent, a level
spelled otherwise is ``CONTEXT-PATH-001`` at the path of that level, never a second
directory; an unreadable level is ``INPUT-READ-001`` at its parent.

Every finding of a listing names its place (condition 4): the expected directory (a path
from identifiers), the directory read, or the parent of an entry whose name breaks the
rules of paths, never that name. This module imports neither ``stages.py`` nor
``infra.domain.blueprints`` (contract ``stage-listing-without-blueprints``).
"""

import os
import stat
from pathlib import PurePosixPath
from typing import Final

from infra.adapters.fs.paths import (
    CHECK_ADVICE,
    LINK_ADVICE,
    NAME_ADVICE,
    PATH_CODE,
    RepoRoot,
    inside,
    is_link,
)
from infra.domain.context import ENVS, PROJECTS, STAGES
from infra.domain.repo_paths import parts_problem, segment_problem
from infra.domain.results import Finding, Location
from infra.domain.spec.layout import EnvironmentListing, StageEntry, StageListing
from infra.domain.spec.rules import place_rule
from infra.domain.yaml_input import READ, SOURCE

SPELLING: Final = "CONTEXT-PATH-001"  # the code of discovery.literal_parts (plan Z1.2.3, U2)
SPEC_FILE: Final = "spec.yaml"
_LINK: Final = "The path goes through a link or a junction." + LINK_ADVICE
_UNCHECKED: Final = "The path cannot be checked." + CHECK_ADVICE
# Condition 14: the advice of the file alone, the same in every command.
SPEC_SPELLED: Final = (
    "The file of the stage is spelled on disk in other letter case than spec.yaml, so no "
    "system reads it as the stage's file. Rename the file to spec.yaml."
)
_Entry = tuple[str, bool, bool]  # name, directory, usable
# The advice of infra validate (plan Z1.3.9, R2-3): the whole project is checked, so a flag
# spelled as on disk would not help; the directory takes the identifier.
RENAME: Final = (
    "A directory of the environment (projects, the project, envs, the environment or stages) "
    "is spelled on disk in other letter case than the identifier. Rename the directory to "
    "the identifier."
)


def location(rel: PurePosixPath) -> Location | None:
    """``rel`` as a place, when it is canonical; otherwise no place, never a broken one."""
    return Location(path=rel.as_posix()) if parts_problem(rel) is None else None


def read_finding(rel: PurePosixPath, exc: OSError) -> Finding:
    """``INPUT-READ-001`` for a directory that cannot be listed, at that directory."""
    message = f"The directory cannot be read ({type(exc).__name__})."
    return Finding(
        source=SOURCE, severity="error", code=READ, message=message, location=location(rel)
    )


def name_finding(parent: PurePosixPath, problem: str) -> Finding:
    """``INPUT-PATH-001`` for an entry whose name breaks the rules, at its parent."""
    message = f"The path is not allowed in the repository: {problem}." + NAME_ADVICE
    return Finding(
        source=SOURCE, severity="error", code=PATH_CODE, message=message, location=location(parent)
    )


def levels(
    root: RepoRoot, target: PurePosixPath, spelled: str
) -> tuple[PurePosixPath, ...] | Finding:
    """The levels down to ``target`` that do not exist yet, or the finding of a level that is
    spelled otherwise on disk (``spelled`` is its message) or cannot be listed. Compared
    with the listing, so the same on every system."""
    parts = target.parts
    for index, part in enumerate(parts):
        parent = PurePosixPath(*parts[:index])
        try:
            with os.scandir(root.path.joinpath(*parent.parts)) as entries:
                names = [entry.name for entry in entries]
        except FileNotFoundError, NotADirectoryError:
            names = []
        except OSError as exc:  # unreadable is not missing: fail before any write
            return read_finding(parent, exc)  # the root itself has no place
        if part in names:
            continue
        if any(name.casefold() == part.casefold() for name in names):
            place = location(PurePosixPath(*parts[: index + 1]))
            return Finding(
                source="context", severity="error", code=SPELLING, message=spelled, location=place
            )
        return tuple(PurePosixPath(*parts[: end + 1]) for end in range(index, len(parts)))
    return ()


def _path_finding(message: str, parent: PurePosixPath, name: str) -> Finding:
    """``INPUT-PATH-001`` at the entry, or at its parent when the name breaks the rules."""
    rel = parent / name if segment_problem(name) is None else parent
    return Finding(
        source=SOURCE, severity="error", code=PATH_CODE, message=message, location=location(rel)
    )


def _listing(root: RepoRoot, parent: PurePosixPath) -> tuple[list[_Entry], list[Finding]]:
    """Each entry of ``parent``, sorted: its name, whether it is a directory (a link is not)
    and whether that directory may be used (its name keeps the rules); the findings of links,
    of entries that cannot be checked and of directories with a name outside the rules.
    Raises ``OSError`` when ``parent`` cannot be listed and ``Failed`` from the path guard."""
    directory = inside(root, parent)
    with os.scandir(directory) as found:
        listed = sorted(entry.name for entry in found)
    entries: list[_Entry] = []
    problems: list[Finding] = []
    for name in listed:
        try:
            info = (directory / name).lstat()
        except OSError:
            problems.append(_path_finding(_UNCHECKED, parent, name))
            continue
        if is_link(info):
            problems.append(_path_finding(_LINK, parent, name))
        is_dir = not is_link(info) and stat.S_ISDIR(info.st_mode)
        problem = segment_problem(name) if is_dir else None
        if problem is not None:
            problems.append(name_finding(parent, problem))
        entries.append((name, is_dir, is_dir and problem is None))
    return entries, problems


def _strays(root: RepoRoot, project: PurePosixPath) -> list[Finding]:
    """``place_rule`` for each entry named spec.yaml, letter case aside, in the tree of the
    project outside ``envs/<e>/stages/<s>/`` (the listings check those); ``INPUT-READ-001``
    for a directory that cannot be listed. Links are never followed, nothing is read
    (implementation review r1, note 1, A)."""
    found: list[Finding] = []
    todo = [PurePosixPath()]
    while todo:
        rel = todo.pop()
        try:
            with os.scandir(root.path.joinpath(*project.parts, *rel.parts)) as listed:
                entries = [(entry.name, entry.stat(follow_symlinks=False)) for entry in listed]
        except OSError as exc:
            found.append(read_finding(project / rel, exc))
            continue
        for name, info in sorted(entries):
            parts = (rel / name).parts
            staged = len(parts) == 5 and parts[0] == ENVS and parts[2] == STAGES
            if name.casefold() == SPEC_FILE and not staged:
                spot = project / rel / name
                while parts_problem(spot) is not None:  # a name outside the rules: its parent
                    spot = spot.parent
                found.extend(place_rule(spot.as_posix()))
            if stat.S_ISDIR(info.st_mode) and not is_link(info):
                todo.append(rel / name)
    return found


def list_environments(root: RepoRoot, project: str) -> EnvironmentListing:
    """The directories of ``projects/<project>/envs/``; no ``envs/`` is an empty listing.
    The findings take in each spec.yaml of the project outside a stage (``_strays``)."""
    envs = PurePosixPath(PROJECTS, project, ENVS)
    strays = tuple(_strays(root, envs.parent))
    missing = levels(root, envs, RENAME)
    if isinstance(missing, Finding):
        return EnvironmentListing((), (missing, *strays))
    if missing:
        return EnvironmentListing((), strays)
    try:
        entries, problems = _listing(root, envs)
    except OSError as exc:
        return EnvironmentListing((), tuple(dict.fromkeys((read_finding(envs, exc), *strays))))
    names = tuple(name for name, _, usable in entries if usable)
    return EnvironmentListing(names, (*problems, *strays))


def _spec_of(root: RepoRoot, stage: PurePosixPath) -> tuple[bool, list[Finding]]:
    """Whether the stage's directory lists spec.yaml, decided by the listing and so the same
    on every system (condition 15); an entry equal to it apart from letter case is
    ``CONTEXT-PATH-001`` at that entry (condition 14), an unreadable directory
    ``INPUT-READ-001`` at the stage."""
    try:
        with os.scandir(inside(root, stage)) as found:
            names = [entry.name for entry in found]
    except OSError as exc:
        return False, [read_finding(stage, exc)]
    others = sorted(n for n in names if n != SPEC_FILE and n.casefold() == SPEC_FILE)
    return SPEC_FILE in names, [
        Finding(
            source="context",
            severity="error",
            code=SPELLING,
            message=SPEC_SPELLED,
            location=location(stage / name) or location(stage),
        )
        for name in others
    ]


def list_stages(root: RepoRoot, stages: PurePosixPath, spelled: str) -> StageListing:
    """The entries of ``stages`` (``projects/<p>/envs/<e>/stages``) with their spelling on
    disk; no ``stages/`` (or no level above it) is an empty listing; ``spelled`` is the
    message of a level above it spelled otherwise."""
    missing = levels(root, stages, spelled)
    if isinstance(missing, Finding):
        return StageListing((), (missing,))
    if missing:
        return StageListing(())
    try:
        listed, problems = _listing(root, stages)
    except OSError as exc:
        return StageListing((), (read_finding(stages, exc),))
    entries: list[StageEntry] = []
    for name, is_dir, usable in listed:
        has_spec = False
        if usable:
            has_spec, found = _spec_of(root, stages / name)
            problems.extend(found)
        entries.append(StageEntry(name, is_dir, has_spec))
    return StageListing(tuple(entries), tuple(problems))


__all__ = [
    "RENAME",
    "SPEC_FILE",
    "SPELLING",
    "levels",
    "list_environments",
    "list_stages",
    "location",
    "read_finding",
]
