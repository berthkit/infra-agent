"""Rules between the stages of one environment (plan Z1.3.3, D5-D8).

The caller gives every ``stages/<stage>/spec.yaml`` of one environment, each checked by
``check_stack_text`` (the adapter of Z1.3.9 lists them with their spelling on disk,
without ``bootstrap*``). A stage exists when its file is given (D6); a stage's identity is
the directory in its path, never its ``metadata.stage`` (review r1, condition 4), and
names are compared as written.

``environment_rules`` adds what one file cannot decide: entries of ``dependsOn`` that name
no stage (``SPEC-DEPENDS-002``), cycles in ``dependsOn`` (``SPEC-DEPENDS-003``) and the
target of each ``stage.…`` reference, and networks of different stages whose blocks
overlap (``SPEC-NETWORK-001``, plan Z1.3.5, D8). ``name_findings`` adds equal names of
resources between stages (``SPEC-NAME-001``, plan Z1.3.6, D6), and ``project_names`` the same
between the environments of one project (plan Z1.3.9b). A reference that a rule of one file
rejected is not looked at again, so a reference gives one finding at most (condition 6). A
file without a model gives no edges and no findings of its own here; a reference to it
gives ``SPEC-REF-005``.

Findings come in canonical order (``Finding.sort_key``), whatever the order of the files
(condition 7). Messages and errors carry no value from the files (invariants 8 and 9).
"""

import datetime as dt
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType

from infra.domain import human_file
from infra.domain.catalog.models import Catalogs
from infra.domain.human_file import FileCheck, Locate, Validated, raise_findings
from infra.domain.naming import ResourceName
from infra.domain.results import Finding
from infra.domain.spec.check import SPEC, stack_findings
from infra.domain.spec.frozen import StageLock, StageNames, frozen_pairs
from infra.domain.spec.models import Stack
from infra.domain.spec.names import (
    Owner,
    collision_finding,
    collision_owners,
    lock_collision_finding,
    stack_names,
    stage_entries,
)
from infra.domain.spec.platform import require_date
from infra.domain.spec.rules import (
    DEPENDS_CYCLE,
    DEPENDS_MISSING,
    NETWORK,
    OVERLAP_MESSAGE,
    REF_UNCHECKED,
    SOURCE,
    StageDirs,
    network_blocks,
    own_stages,
    ref_place_problem,
    ref_source_problem,
    ref_target_problem,
    stack_refs,
    stage_dirs,
)
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.ids import RESERVED_PREFIX

_MISSING = (
    "No stage of this name in this environment (no stages/<stage>/spec.yaml): create the "
    "stage or remove this entry. Names are compared as spelled on disk."
)
_CYCLE = (
    "This entry is part of a cycle in dependsOn: stages are applied in the order of "
    "dependsOn, so a cycle has none. Remove one entry of the cycle."
)
_UNCHECKED = (
    "The spec.yaml of the referenced stage does not validate: fix that stage first, then "
    "this reference is checked."
)


@dataclass(frozen=True)
class StageFile:
    """One checked spec.yaml: its POSIX path relative to the root of the client
    repository, as spelled on disk, and the result of ``check_stack_text``."""

    shown: str
    check: FileCheck[Stack]


@dataclass(frozen=True)
class _Stage:
    name: str  # the stage's directory
    stack: Stack | None
    locate: Locate | None
    own: frozenset[str]


def _stage(file: StageFile) -> tuple[StageDirs, _Stage]:
    """The place of one file and its stage; ``ValueError`` for a bug of the caller."""
    dirs = stage_dirs(file.shown)
    if dirs is None:
        msg = "a file outside the layout of a stage's spec.yaml"
        raise ValueError(msg)
    stack, _, parsed = file.check
    if parsed is not None and parsed.path != file.shown:
        msg = "the check belongs to another file"
        raise ValueError(msg)
    if stack is None or parsed is None:
        return dirs, _Stage(dirs.stage, None, None, frozenset({dirs.stage}))
    locate = human_file.locator(parsed, SPEC)
    return dirs, _Stage(dirs.stage, stack, locate, own_stages(stack, file.shown))


def _stages(files: Sequence[StageFile]) -> dict[str, _Stage]:
    """The stages by their directory; ``ValueError`` for a bug of the caller."""
    stages: dict[str, _Stage] = {}
    places: set[tuple[str, str]] = set()
    for file in files:
        dirs, stage = _stage(file)
        places.add((dirs.project, dirs.environment))
        if len(places) > 1:
            msg = "the files belong to more than one project or environment"
            raise ValueError(msg)
        if dirs.stage in stages:
            msg = "two files of one stage"
            raise ValueError(msg)
        stages[dirs.stage] = stage
    return stages


def _depends(stage: _Stage) -> list[tuple[int, str]]:
    """The entries of dependsOn that are edges to other stages: SPEC-DEPENDS-001 owns the
    entries naming the stage itself or a bootstrap stage (condition 5)."""
    if stage.stack is None:
        return []
    return [
        (index, name)
        for index, name in enumerate(stage.stack.spec.depends_on)
        if name not in stage.own and not name.startswith(RESERVED_PREFIX)
    ]


def _strong_components(graph: Mapping[str, Sequence[str]]) -> dict[str, int]:
    """Tarjan's strongly connected components, without recursion (condition 8): a chain of
    dependsOn longer than Python's recursion limit is data, not a crash."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    component: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    count = 0
    for root in sorted(graph):
        if root in index:
            continue
        index[root] = low[root] = len(index)
        stack.append(root)
        on_stack.add(root)
        work = [(root, iter(graph[root]))]
        while work:
            node, children = work[-1]
            for child in children:
                if child not in index:
                    index[child] = low[child] = len(index)
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, iter(graph[child])))
                    break
                if child in on_stack:
                    low[node] = min(low[node], index[child])
            else:
                work.pop()
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[node])
                if low[node] == index[node]:
                    while True:
                        member = stack.pop()
                        on_stack.discard(member)
                        component[member] = count
                        if member == node:
                            break
                    count += 1
    return component


def _finding(code: str, message: str, locate: Locate, path: tuple[str | int, ...]) -> Finding:
    return Finding(
        source=SOURCE, severity="error", code=code, message=message, location=locate(path)
    )


def _depends_findings(stages: Mapping[str, _Stage]) -> list[Finding]:
    graph = {
        name: [target for _, target in _depends(stage) if target in stages]
        for name, stage in stages.items()
    }
    component = _strong_components(graph)
    sizes: dict[int, int] = {}
    for number in component.values():
        sizes[number] = sizes.get(number, 0) + 1
    found: list[Finding] = []
    for name, stage in stages.items():
        if stage.locate is None:
            continue
        for index, target in _depends(stage):
            path = ("spec", "dependsOn", index)
            if target not in stages:
                found.append(_finding(DEPENDS_MISSING, _MISSING, stage.locate, path))
            elif component[target] == component[name] and sizes[component[name]] > 1:
                found.append(_finding(DEPENDS_CYCLE, _CYCLE, stage.locate, path))
    return found


def _ref_findings(stages: Mapping[str, _Stage]) -> list[Finding]:
    found: list[Finding] = []
    for stage in stages.values():
        stack, locate = stage.stack, stage.locate
        if stack is None or locate is None:
            continue
        for ref in stack_refs(stack):
            target = ref.target
            if target.source != "stage" or target.stage is None:
                continue  # component.… is a rule of one file; project.… has no field yet
            if ref_source_problem(ref, stack, stage.own) is not None:
                continue  # a rule of one file reported it
            source = stages.get(target.stage)
            if source is None:
                continue  # SPEC-DEPENDS-002 at its entry of dependsOn
            if source.stack is None:
                found.append(_finding(REF_UNCHECKED, _UNCHECKED, locate, ref.path))
                continue
            problem = ref_target_problem(ref, source.stack) or ref_place_problem(
                ref, stack, source.stack
            )
            if problem is not None:
                found.append(_finding(*problem, locate, ref.path))
    return found


def _network_findings(stages: Mapping[str, _Stage]) -> list[Finding]:
    """SPEC-NETWORK-001 between stages (plan Z1.3.5, D8): a finding at each network whose
    block overlaps a network of another stage of the environment, whatever its platform or
    region; pairs within one stage are ``file_rules``'. A stage without a model takes no
    part."""
    blocks = [
        (name, stage.locate, path, block)
        for name, stage in stages.items()
        if stage.stack is not None and stage.locate is not None
        for path, block in network_blocks(stage.stack)
    ]
    return [
        _finding(NETWORK, OVERLAP_MESSAGE, locate, path)
        for name, locate, path, block in blocks
        if any(other != name and block.overlaps(theirs) for other, _, _, theirs in blocks)
    ]


def environment_rules(files: Sequence[StageFile]) -> list[Finding]:
    """The rules between the stages of one environment, in canonical order.

    ``ValueError`` when the caller mixes projects or environments, gives a file outside a
    stage's layout or two files of one stage. The names of resources are not here: they
    need client.yaml, project.yaml and the catalogues, so ``name_findings`` gives them, and
    ``stacks_in`` calls both (plan Z1.3.6, D6).
    """
    stages = _stages(files)
    found = {*_depends_findings(stages), *_ref_findings(stages), *_network_findings(stages)}
    return sorted(found, key=Finding.sort_key)


@dataclass(frozen=True)
class ProjectNames:
    """The result of ``project_names``: ``SPEC-NAME-001`` at every component and entry of a
    lock of a collision, the blocks of the locks (``NAMES-LOCK-001``, plan Z1.3.9c, D3) and
    the paths of the files with a component without a name, which took no part."""

    findings: tuple[Finding, ...]
    blocked: tuple[Finding, ...]
    unnamed: tuple[str, ...]


def project_names(
    files: Sequence[StageFile],
    tenancy: Tenancy,
    catalogs: Catalogs,
    *,
    locks: Sequence[StageLock] = (),
    within: Collection[str] | None = None,
) -> ProjectNames:
    """The names of the stages of any environments of one project compared together, in the
    scope of each name (plan Z1.3.9b): the owner of a name is its file, so one stage and
    component in two environments are two owners. With ``locks``, the frozen names of each
    stage too, also without its spec.yaml (plan Z1.3.9c, ``frozen``): an owner of a lock
    gets ``SPEC-NAME-001`` at its entry. ``within``: only collisions with one of these files
    or locks. A file without a model or without a place of names takes no part
    (``names.name_place``). ``ValueError`` for a bug of the caller, as in ``_stages`` and
    ``frozen_pairs``, for a tenancy of another project, as in ``stack_findings``, and for a
    place in ``within`` that is no file given, which would pass as "no collision"."""
    entries: list[tuple[Owner, ResourceName]] = []
    locates: dict[str, Locate] = {}
    given: set[str] = set()
    unnamed: list[str] = []
    described: dict[tuple[str, str], StageNames] = {}
    for file in files:
        dirs, stage = _stage(file)
        if dirs.project_dir != tenancy.project_dir:
            msg = "the tenancy belongs to another project than the spec.yaml"
            raise ValueError(msg)
        if file.shown in given:
            msg = "two files of one stage"
            raise ValueError(msg)
        given.add(file.shown)
        if stage.stack is None or stage.locate is None:
            unnamed.append(file.shown)
            continue
        locates[file.shown] = stage.locate
        named, _ = stack_names(stage.stack, tenancy, catalogs, dirs)
        entries.extend(stage_entries(file.shown, stage.stack, named))
        components = stage.stack.spec.components
        described[dirs.environment, dirs.stage] = {
            (components[index].name, name.kind): name for index, name in named
        }
        if len({index for index, _ in named}) < len(stage.stack.spec.components):
            unnamed.append(file.shown)
    frozen = frozen_pairs(locks, tenancy, catalogs, described)
    entries.extend(frozen.entries)
    given.update(found.path for found in locks)
    if not given.issuperset(within or ()):
        msg = "within names a file that is not given"
        raise ValueError(msg)
    found = {
        collision_finding(locates[shown], index)
        if (shown, index) not in frozen.fields
        else lock_collision_finding(shown, *frozen.fields[shown, index])
        for shown, index, _ in collision_owners(entries, within)
    }
    return ProjectNames(
        tuple(sorted(found, key=Finding.sort_key)),
        tuple(sorted(set(frozen.blocked), key=Finding.sort_key)),
        tuple(sorted(unnamed)),
    )


def name_findings(
    files: Sequence[StageFile], tenancy: Tenancy, catalogs: Catalogs
) -> list[Finding]:
    """SPEC-NAME-001 over every stage of one environment together (plan Z1.3.6, D6), in
    canonical order: a collision within a stage gives the finding of ``stack_findings`` once
    more, equal to it."""
    return list(project_names(files, tenancy, catalogs).findings)


def stacks_in(
    files: Sequence[StageFile], tenancy: Tenancy, catalogs: Catalogs, *, today: dt.date
) -> Validated[Mapping[str, Stack]]:
    """The stacks of one environment by stage, within their client, project and platforms,
    with the warnings of every file and between them; raises ``Failed`` with every finding
    when one is an error (plan Z1.3.5, D3). ``today`` as in ``stack_findings``."""
    require_date(today)
    findings = [
        finding
        for file in files
        for finding in stack_findings(file.check, tenancy, catalogs, today=today)
    ]
    findings.extend(environment_rules(files))
    findings.extend(name_findings(files, tenancy, catalogs))
    warnings = raise_findings(findings)
    stacks: dict[str, Stack] = {}
    for name, stage in sorted(_stages(files).items()):
        if stage.stack is None:  # no error means every model validated
            msg = "a file without errors must have validated"
            raise RuntimeError(msg)
        stacks[name] = stage.stack
    return Validated(MappingProxyType(stacks), warnings)


__all__ = [
    "ProjectNames",
    "StageFile",
    "environment_rules",
    "name_findings",
    "project_names",
    "stacks_in",
]
