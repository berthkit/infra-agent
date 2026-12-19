"""A checked stage as calls of modules (plan Z1.5.2a, D4-D7, D11; ADR-021, ADR-045).

The checks run in a fixed order and each one ends the mapping, so a stage never gives a part
of a result: the platform, its rules of tags, the types and ``dependsOn``
(``RENDER-SUPPORT-001``, all at once; plan Z1.5.3a, D6), the frozen
names (``NAMES-LOCK-001``), collisions in the stage (``SPEC-NAME-001``), names of another
component (``NAMES-LOCK-001``), then the values against the contract of the module.

``generated/names.lock.yaml`` is untrusted, and a name in it decides which resource a module
manages: a problem of the lock stops the render and never gives a computed name instead.
Only names within the stage are compared here; names of other stages come with Z1.5.2b.

What the validation of spec.yaml excludes (no component, a repeated identifier, no place of
names, a ``NameProblem``) is a bug of the caller: ``ValueError`` without a value, never a
silent result.
"""

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final

from pydantic import JsonValue

from infra.domain.catalog.models import NAME_KINDS, Catalog, Catalogs, ModuleSupport, NameKind
from infra.domain.human_file import Locate
from infra.domain.naming import (
    LOCK_PLACE,
    FrozenName,
    LockProblem,
    LogicalName,
    NameProblem,
    NamesLock,
    Placement,
    ResourceName,
    frozen_names,
    lock_finding,
    lock_place_problem,
    resource_name,
)
from infra.domain.naming.names import RESTORE_LOCK
from infra.domain.render.calls import InputField, ModuleCall, StageMapping, contract_values
from infra.domain.render.hcl import component_variable
from infra.domain.render.mapping.aws.bucket import BUCKET_INPUTS, bucket_inputs
from infra.domain.results import Blocked, Failed, Finding
from infra.domain.spec.models import Stack
from infra.domain.spec.names import Members, collision_finding, collision_owners, name_place
from infra.domain.spec.rules import StageDirs
from infra.domain.tenancy.check import Tenancy
from infra.domain.yaml_input import DataPath

__all__ = [
    "MAPPINGS",
    "NO_PACKAGE",
    "SOURCE",
    "UNSUPPORTED",
    "ComponentMapping",
    "stage_mapping",
]

SOURCE: Final = "render"
UNSUPPORTED: Final = "RENDER-SUPPORT-001"
_ADVICE: Final = (
    " Nothing of the stage is rendered. The specification is valid: keep it and render the "
    "stage with a later version of infra{other}. See docs/codes.md."
)
_PLATFORM: Final = "This version of infra cannot render the platform of this stage."
_TYPE: Final = "This version of infra cannot render this type of component on this platform."
_MOVE: Final = ", or move the component to another stage if it was never applied"
_TAGS: Final = (
    "This version of infra has no rules of tags for the platform of this stage, and it never "
    "renders a stage without its tags infra:*."
)
_DEPENDS: Final = "This version of infra cannot render a stage that reads other stages."
# Raised by infra.domain.render.stack: the lock of modules lies in the package of infra
# (ADR-005), so a later version is the advice here too (plan Z1.5.3a, D5).
NO_PACKAGE: Final = (
    "This version of infra has no package of the module of this type of component."
    + _ADVICE.format(other="")
)
_NAMESPACE: Final = LockProblem(
    LOCK_PLACE,
    "A bucket in generated/names.lock.yaml is outside the account-regional namespace, the only "
    "one infra gives to buckets, so another account could take its name." + RESTORE_LOCK,
)
_OTHER_COMPONENT: Final = LockProblem(
    LOCK_PLACE,
    "A name in generated/names.lock.yaml is the name infra gives to another component of this "
    "stage, so the module of this component would manage the resource of the other one."
    + RESTORE_LOCK,
)


@dataclass(frozen=True)
class ComponentMapping:
    """The contract of the module and the values of one type of component on one platform."""

    contract: Mapping[str, InputField]
    # Any: the key of MAPPINGS says which model of a component it takes.
    values: Callable[[Any, Mapping[NameKind, ResourceName]], dict[str, JsonValue]]


# By platform and type. A pair that is not here blocks the stage (invariant 6).
MAPPINGS: Final[Mapping[tuple[str, str], ComponentMapping]] = MappingProxyType(
    {("aws", "bucket"): ComponentMapping(BUCKET_INPUTS, bucket_inputs)}
)


@dataclass(frozen=True)
class _Named:
    """The name of one kind of the component at ``index``."""

    index: int
    component: str
    name: ResourceName


def _unsupported(stack: Stack, catalogs: Catalogs, locate: Locate) -> Iterator[Finding]:
    places: list[tuple[DataPath, str]] = []
    platform = stack.spec.cloud
    if platform not in {known for known, _ in MAPPINGS}:
        places.append((("spec", "cloud"), _PLATFORM + _ADVICE.format(other="")))
    elif catalogs[platform].tags is None:  # never a stage without its tags (deferral 513)
        places.append((("spec", "cloud"), _TAGS + _ADVICE.format(other="")))
    else:
        for index, component in enumerate(stack.spec.components):
            if (platform, component.type) not in MAPPINGS:
                at: DataPath = ("spec", "components", index, "type")
                places.append((at, _TYPE + _ADVICE.format(other=_MOVE)))
    if stack.spec.depends_on:  # remote_state.tf comes with Z1.5.4a
        places.append((("spec", "dependsOn"), _DEPENDS + _ADVICE.format(other="")))
    for place, message in places:
        yield Finding(
            source=SOURCE,
            severity="blocked",
            code=UNSUPPORTED,
            message=message,
            location=locate(place),
        )


def _kinds(catalog: Catalog, component_type: str) -> list[NameKind]:
    if catalog.naming is None:
        msg = "the catalogue has no rules of names"
        raise ValueError(msg)
    return sorted(catalog.naming.components[component_type], key=NAME_KINDS.index)


def _computed(
    stack: Stack, members: Members, placement: Placement, catalog: Catalog
) -> list[_Named]:
    """Every name of the stage by the rules of today, without the lock."""
    named: list[_Named] = []
    for index, component in enumerate(stack.spec.components):
        logical = LogicalName(*members, component.name)
        for kind in _kinds(catalog, component.type):
            name = resource_name(logical, kind, placement, catalog)
            if isinstance(name, NameProblem):
                msg = "a stage with a problem of names must not reach the mapping"
                raise ValueError(msg)
            named.append(_Named(index, component.name, name))
    return named


def _lock_blocked(
    problems: list[tuple[_Named, LockProblem]], environment: str, lock_path: str
) -> Blocked:
    return Blocked(
        *(
            lock_finding(problem, lock_path, entry=(environment, item.component, item.name.kind))
            for item, problem in problems
        )
    )


def _with_frozen(
    computed: list[_Named],
    lock: NamesLock,
    lock_path: str,
    members: Members,
    placement: Placement,
    catalog: Catalog,
) -> list[_Named]:
    """``computed`` with the frozen names in place of the computed ones; ``Blocked`` with
    every frozen name that does not fit its place. An entry of a kind or a component the
    stage does not have stays unused (D8)."""
    client, project, environment = members
    foreign = lock_place_problem(lock, client, project)
    if foreign is not None:  # the whole lock: another client or project
        raise Blocked(lock_finding(foreign, lock_path))
    space = catalog.naming.bucket_namespace if catalog.naming is not None else None
    named: list[_Named] = []
    problems: list[tuple[_Named, LockProblem]] = []
    for item in computed:
        entries: Mapping[NameKind, FrozenName] | LockProblem = frozen_names(
            lock, client=client, project=project, environment=environment, component=item.component
        )
        if isinstance(entries, LockProblem):  # excluded above; frozen_names checks it again
            raise Blocked(lock_finding(entries, lock_path))
        entry = entries.get(item.name.kind)
        if entry is None:
            named.append(item)
            continue
        logical = LogicalName(*members, item.component)
        name = resource_name(logical, entry.kind, placement, catalog, frozen=entry)
        if isinstance(name, NameProblem):
            msg = "a frozen name with a problem of names must not reach the mapping"
            raise ValueError(msg)
        if isinstance(name, LockProblem):
            problems.append((item, name))
        elif space is not None and name.namespace not in (None, space.default):
            problems.append((item, _NAMESPACE))
        else:
            named.append(_Named(item.index, item.component, name))
    if problems:
        raise _lock_blocked(problems, environment, lock_path)
    return named


def _of_another(item: _Named, computed: list[_Named]) -> bool:
    """Whether ``item`` has the name computed for another component, in the scope of
    ``collisions``."""
    return any(
        other.index != item.index
        and (other.name.scope, other.name.name) == (item.name.scope, item.name.name)
        for other in computed
    )


def _module(catalog: Catalog, component_type: str) -> str:
    supported = catalog.components[component_type].supported
    if not isinstance(supported, ModuleSupport):
        msg = "a component without a module in the catalogue must not reach the mapping"
        raise ValueError(msg)
    return supported.module


def stage_mapping(
    stack: Stack,
    tenancy: Tenancy,
    catalogs: Catalogs,
    dirs: StageDirs,
    *,
    lock: NamesLock | None,
    lock_path: str,
    locate: Locate,
) -> StageMapping:
    """The calls of modules of a stage, their inputs and its names, sorted by component.

    ``stack`` comes from ``stack_in`` for the same ``tenancy`` and ``dirs``, ``locate`` from
    ``human_file.locator``. ``lock`` is the result of ``read_names_lock`` for the file at
    ``lock_path``, and None means that there is no file, never one that cannot be read.

    Raises ``Blocked`` for a platform, its tags, a type or ``dependsOn`` this version cannot
    render and for a frozen name that does not belong to its entry, ``Failed`` for equal
    names in the stage.
    """
    unsupported = tuple(_unsupported(stack, catalogs, locate))
    if unsupported:
        raise Blocked(*unsupported)
    components = stack.spec.components
    if not components or len({component.name for component in components}) != len(components):
        msg = "a stage must have components, with different identifiers"
        raise ValueError(msg)
    place = name_place(stack, tenancy, dirs)
    if place is None:
        msg = "the stage does not belong to this project and place"
        raise ValueError(msg)
    members, placement = place
    catalog = catalogs[placement.platform]
    named = computed = _computed(stack, members, placement, catalog)
    if lock is not None:
        named = _with_frozen(computed, lock, lock_path, members, placement, catalog)
    owners = collision_owners(((dirs.stage, n.index, n.component), n.name) for n in named)
    if owners:
        raise Failed(*(collision_finding(locate, index) for _, index, _ in owners))
    # After the collisions: a new component without an entry gets their advice (D13).
    taken = [(item, _OTHER_COMPONENT) for item in named if _of_another(item, computed)]
    if taken:
        raise _lock_blocked(taken, dirs.environment, lock_path)
    calls: list[ModuleCall] = []
    inputs: dict[str, dict[str, JsonValue]] = {}
    names: list[tuple[str, str, ResourceName]] = []
    for component in sorted(components, key=lambda item: item.name):
        mapping = MAPPINGS[placement.platform, component.type]
        own = [item.name for item in named if item.component == component.name]
        variable = component_variable(component.name)
        values = mapping.values(component, {name.kind: name for name in own})
        calls.append(
            ModuleCall(
                component.name,
                variable,
                _module(catalog, component.type),
                tuple((name, mapping.contract[name]) for name in sorted(mapping.contract)),
            )
        )
        inputs[variable] = contract_values(mapping.contract, values)
        names.extend((dirs.environment, component.name, name) for name in own)
    return StageMapping(tuple(calls), inputs, tuple(names))
