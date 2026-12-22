"""Frozen names of the stages of a project in the comparison of names (plan Z1.3.9c, D2-D4,
D8; ADR-021, point 3).

Each ``generated/names.lock.yaml`` of a stage, with or without spec.yaml, gives pairs for
``collision_owners``, owned by ``(path of the lock, position of the entry, component)``. An
entry lies where the spec.yaml of its stage says only when that file computes a name of the
entry's component and kind with a namespace of the same form (D2, S1). Any other entry lies
in each platform of its environment in project.yaml that has its kind, when one fits its
namespace, in the account of that section, the region not known: never narrower. No such
platform, and a lock that infra never writes there (another client or project, a key other
than the environment of its directory, an environment outside project.yaml), is
``NAMES-LOCK-001`` (D3). An entry whose name a computed pair of the stage carries adds none:
its own component's (D4), or another component's with its own, other frozen name (D8, a
swapped lock, which the render blocks). Messages are fixed text (invariants 8 and 9).
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from infra.domain.catalog.models import Catalog, Catalogs, NameKind
from infra.domain.naming import (
    LOCK_PATH,
    LOCK_PLACE,
    LockedName,
    LockProblem,
    NamesLock,
    ResourceName,
    lock_finding,
    lock_place_problem,
    name_scope,
)
from infra.domain.naming.names import RESTORE_LOCK, Namespace
from infra.domain.results import Finding
from infra.domain.spec.names import Owner, platform_account
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.models import Environment

__all__ = ["FrozenPairs", "StageLock", "StageNames", "frozen_pairs"]

_UNDECLARED: Final = LockProblem(
    LOCK_PLACE,
    "generated/names.lock.yaml lies in the directory of an environment that project.yaml does "
    "not have, and infra never writes a lock there." + RESTORE_LOCK,
)
_OTHER_KEY: Final = LockProblem(
    LOCK_PLACE,
    "generated/names.lock.yaml has names under another environment than the directory of its "
    "stage, or under the project level, and infra never writes them there." + RESTORE_LOCK,
)
_NO_PLATFORM: Final = LockProblem(
    LOCK_PLACE,
    "A name in generated/names.lock.yaml has a kind or a namespace that no platform of the "
    "environment of its stage in project.yaml names, so infra cannot tell where the resource "
    "is." + RESTORE_LOCK,
)

# The names a stage's spec.yaml computes, by component and kind (``stack_names``).
type StageNames = Mapping[tuple[str, NameKind], ResourceName]


@dataclass(frozen=True)
class StageLock:
    """The lock of one stage, read without findings; ``path`` is
    ``projects/<p>/envs/<environment>/stages/<stage>/generated/names.lock.yaml``."""

    environment: str
    stage: str
    path: str
    lock: NamesLock


@dataclass(frozen=True)
class FrozenPairs:
    """The pairs, the entry of each owner ``(path, position)`` as (environment of the
    directory, component, kind), and the blocks."""

    entries: list[tuple[Owner, ResourceName]] = field(default_factory=list)
    fields: dict[tuple[str, int], tuple[str, str, NameKind]] = field(default_factory=dict)
    blocked: list[Finding] = field(default_factory=list)


def _fits(kind: NameKind, namespace: Namespace | None, catalog: Catalog) -> bool:
    """A bucket of a platform with namespaces of buckets has one, any other name none."""
    naming = catalog.naming
    space = naming.bucket_namespace if naming is not None and kind == "bucket" else None
    return (space is None) == (namespace is None)


def _wider(
    kind: NameKind, namespace: Namespace | None, environment: Environment, catalogs: Catalogs
) -> list[tuple[str, ...]]:
    """Each platform with rules for ``kind`` if one fits the namespace (R2-1), else none."""
    scopes: list[tuple[tuple[str, ...], bool]] = []
    for platform, catalog in sorted(catalogs.items()):
        account = platform_account(environment, platform)
        scope = name_scope(kind, platform, account, None, catalog) if account else None
        if scope is not None:
            scopes.append((scope, _fits(kind, namespace, catalog)))
    return [scope for scope, _ in scopes] if any(fit for _, fit in scopes) else []


def _carried(
    stage: StageNames,
    own: Mapping[str, Mapping[NameKind, LockedName]],
    component: str,
    named: ResourceName,
) -> bool:
    """D4 and D8 (conditions 3 and 19 (1), R2-2, R2-5): only pairs the stage computes."""
    for (other, kind), computed in stage.items():
        if kind != named.kind or (computed.scope, computed.name) != (named.scope, named.name):
            continue
        entry = own.get(other, {}).get(kind)
        if other == component or (entry is not None and entry.name != computed.name):
            return True
    return False


def _add(
    pairs: FrozenPairs,
    found: StageLock,
    environment: Environment,
    stage: StageNames,
    catalogs: Catalogs,
) -> None:
    names = found.lock.names
    if any(key != found.environment for key in names):
        pairs.blocked.append(lock_finding(_OTHER_KEY, found.path))
    listed = [
        (env, component, kind, locked)
        for env, components in sorted(names.items())
        for component, kinds in sorted(components.items())
        for kind, locked in sorted(kinds.items())
    ]
    for position, (env, component, kind, locked) in enumerate(listed):
        if env != found.environment:
            continue
        entry = (found.environment, component, kind)
        computed = stage.get((component, kind))  # D2: a component and a kind of spec.yaml
        if computed is not None and (computed.namespace is None) == (locked.namespace is None):
            named = ResourceName(kind, locked.name, False, locked.namespace, computed.scope)
            if _carried(stage, names[env], component, named):
                continue
            scopes = [computed.scope]
        else:
            scopes = _wider(kind, locked.namespace, environment, catalogs)
            if not scopes:
                pairs.blocked.append(lock_finding(_NO_PLATFORM, found.path, entry=entry))
                continue
        pairs.fields[found.path, position] = entry
        for scope in scopes:
            named = ResourceName(kind, locked.name, False, locked.namespace, scope)
            pairs.entries.append(((found.path, position, component), named))


def frozen_pairs(
    locks: Sequence[StageLock],
    tenancy: Tenancy,
    catalogs: Catalogs,
    described: Mapping[tuple[str, str], StageNames],
) -> FrozenPairs:
    """The pairs of every lock of the project of ``tenancy``, with the names of each stage's
    spec.yaml by (environment, stage). ``ValueError`` for a bug of the caller: a lock whose
    path is not the one of its stage in this project, two locks of one stage. A value of a
    file never raises (D3)."""
    pairs = FrozenPairs()
    client, project = tenancy.client.metadata.id, tenancy.project.metadata.id
    seen: set[tuple[str, str]] = set()
    for found in locks:
        directory = f"{tenancy.project_dir}/envs/{found.environment}/stages/{found.stage}"
        if found.path != f"{directory}/{LOCK_PATH}" or (found.environment, found.stage) in seen:
            msg = "a lock outside the layout of a stage of this project, or two of one stage"
            raise ValueError(msg)
        seen.add((found.environment, found.stage))
        problem = lock_place_problem(found.lock, client, project)
        environment = tenancy.project.environments.get(found.environment)
        if problem is not None or environment is None:
            pairs.blocked.append(lock_finding(problem or _UNDECLARED, found.path))
            continue
        stage = described.get((found.environment, found.stage), {})
        _add(pairs, found, environment, stage, catalogs)
    return pairs
