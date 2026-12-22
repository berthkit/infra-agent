"""Rules of the names of resources in spec.yaml (plan Z1.3.6, D5, D6, D12, step 6).

The names come from ``infra.domain.naming`` (ADR-021). Here they meet the file:

- ``SPEC-NAME-002``: a ``NameProblem`` of a component (a platform without rules of names,
  a region without the account-regional namespace of buckets or with an unknown support, a
  reserved prefix or suffix), at ``spec.cloud``, ``spec.region`` or the component's name;
- ``SPEC-NAME-001``: equal final names in one scope (``collisions``), at every component of
  a group that has an owner of another pair (stage, component identifier). A group of
  repeats of one identifier in one stage stays with ``SPEC-COMPONENT-001`` (plan Z1.3.6,
  D5).

The members of a logical name come from client.yaml, project.yaml and the directory of the
environment; the account from the environment's section of the stage's platform in
project.yaml. A file whose place or metadata disagree with them (``SPEC-CONTEXT-001``,
``SPEC-CONTEXT-002``) or whose environment has no section of the stage's platform
(``SPEC-CONTEXT-003``, plan Z1.2.8b, D13) gives no findings of names (``name_place``; plan
Z1.3.6, condition 7), nor does a platform without a catalogue (``SPEC-CATALOG-001``), nor
a component of a type the catalogue has planned (``SPEC-CATALOG-001`` at its type; plan
Z1.3.4c, D6). A component with a problem takes no part in collisions until it is fixed: its
file has an error already.

The rule of a stage is ``name_rule`` (``stack_findings``); the rule of an environment is
``environment.name_findings`` (``stacks_in``; plan Z1.3.6, D6), and over every environment
of the project in ``infra validate`` and ``infra blueprint expand`` (plan Z1.3.9b). They give
equal findings for one collision, which ``raise_findings`` merges. Messages hold fixed text
and the catalogue's data only (invariants 8 and 9).
"""

from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Final

from infra.domain.catalog.models import NAME_KINDS, Catalog, Catalogs, PlannedSupport
from infra.domain.human_file import Locate
from infra.domain.naming import (
    LogicalName,
    NameProblem,
    Placement,
    ResourceName,
    collisions,
    component_names,
)
from infra.domain.results import Finding, Location
from infra.domain.spec.models import Stack
from infra.domain.spec.rules import SOURCE, StageDirs
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.ids import id_problem
from infra.domain.tenancy.models import Environment
from infra.domain.yaml_input import DataPath

NAME_COLLISION: Final = "SPEC-NAME-001"
NAME_PROBLEM: Final = "SPEC-NAME-002"
# One text for the rule of a stage and of an environment (D4, D6; review r1, condition 3).
COLLISION_MESSAGE: Final = (
    "A name of a resource of this component equals a name of a resource of another "
    "component on the same platform and in the same account or project, also after "
    "shortening. The other component may be in this stage, in another stage of this "
    "environment or in another environment of the project: a name joins the identifiers "
    "with hyphens, so environment a-b with component c and environment a with component b-c "
    "give one name (docs/formats/spec.md, Resource names). Choose another identifier for the "
    "new component; never change the identifier of an existing one, because its resources "
    "would be replaced (ADR-021)."
)
# At an entry of generated/names.lock.yaml (plan Z1.3.9c, D4): fixed text, no name or key.
LOCK_COLLISION_MESSAGE: Final = (
    "The resource of this name exists already: generated/names.lock.yaml froze it. Another "
    "component, computed or frozen, in this or another stage or environment of the project, "
    "has the same name on the same platform and in the same account or project, and two "
    "stages cannot manage one resource. Give a new component another identifier. When both "
    "names are frozen, or a component moved between stages, restore the file from the "
    "history of the repository, or treat the move as a migration (ADR-038). See "
    "docs/formats/names-lock.md."
)
_NO_BRANCH: Final = "a platform without the account of its section in the environment"

type Members = tuple[str, str, str]  # client, project, environment
# The place of the stage, the component's index and identifier. The place is one text for each
# stage compared: its directory within one stage, the path of its file across environments.
type Owner = tuple[str, int, str]
type Named = tuple[list[tuple[int, ResourceName]], list[tuple[DataPath, NameProblem]]]

_WHERE: Final[Mapping[str, DataPath]] = {"cloud": ("spec", "cloud"), "region": ("spec", "region")}


def platform_account(environment: Environment, platform: str) -> str | None:
    """The account of the stage's platform in its environment, or None without that section
    (``SPEC-CONTEXT-003``, plan Z1.2.8b, D13): the AWS account, or the EU provider's project,
    which owns its resources (plan Z1.2.8c, D3). It sets the scope of collisions only and is
    in no message (invariant 8). A platform without a branch here is a bug of infra, never
    a silent pass (plan Z1.3.6, D2)."""
    if platform == "aws":
        return None if environment.aws is None else environment.aws.account
    if platform == "scaleway":
        return None if environment.scaleway is None else environment.scaleway.project_id
    raise RuntimeError(_NO_BRANCH)


def name_place(
    stack: Stack, tenancy: Tenancy, dirs: StageDirs | None
) -> tuple[Members, Placement] | None:
    """The members of the stage's logical names and its placement, or None for a file with
    ``SPEC-CONTEXT-001``, ``SPEC-CONTEXT-002`` or ``SPEC-CONTEXT-003``: outside the layout,
    metadata that differ from the directories or from client.yaml, an environment outside
    project.yaml or without the section of the stage's platform."""
    client, written = tenancy.client.metadata.id, stack.metadata
    if dirs is None or written.client != client:
        return None
    if (written.project, written.environment, written.stage) != (
        dirs.project,
        dirs.environment,
        dirs.stage,
    ):
        return None
    environment = tenancy.project.environments.get(dirs.environment)
    if environment is None:
        return None
    members = (client, tenancy.project.metadata.id, dirs.environment)
    platform = stack.spec.cloud
    account = platform_account(environment, platform)
    if account is None:
        return None
    return members, Placement(platform, account, stack.spec.region)


def stage_names(stack: Stack, members: Members, placement: Placement, catalog: Catalog) -> Named:
    """The names of every component with its index, and the problems with their place. A
    component of a planned type has none (plan Z1.3.4c, D6): its stage has
    ``SPEC-CATALOG-001`` already, and its kinds of names may be missing in the catalogue."""
    names: list[tuple[int, ResourceName]] = []
    problems: list[tuple[DataPath, NameProblem]] = []
    for index, component in enumerate(stack.spec.components):
        entry = catalog.components.get(component.type)
        if entry is not None and isinstance(entry.supported, PlannedSupport):
            continue
        logical = LogicalName(*members, component.name)
        named = component_names(component.type, logical, placement, catalog)
        if isinstance(named, NameProblem):
            where = _WHERE.get(named.where, ("spec", "components", index, "name"))
            problems.append((where, named))
        else:
            names.extend((index, name) for name in named)
    return names, problems


def stack_names(
    stack: Stack, tenancy: Tenancy, catalogs: Catalogs, dirs: StageDirs | None
) -> Named:
    """``stage_names`` of a stage, or nothing for a file without a name place or a platform
    without a catalogue."""
    place = name_place(stack, tenancy, dirs)
    catalog = catalogs.get(stack.spec.cloud)
    if place is None or catalog is None:
        return [], []
    return stage_names(stack, *place, catalog)


def collision_owners(
    entries: Iterable[tuple[Owner, ResourceName]], within: Collection[str] | None = None
) -> list[Owner]:
    """The owners of colliding names whose group has an owner of another pair (stage,
    component identifier), once each, sorted (plan Z1.3.6, D5); with ``within``, only of the
    groups with an owner in one of these stages (plan Z1.3.9b)."""
    owners: set[Owner] = set()
    for group in collisions(entries):
        if within is not None and not any(stage in within for stage, _, _ in group):
            continue
        if len({(stage, name) for stage, _, name in group}) > 1:
            owners.update(group)
    return sorted(owners)


def stage_entries(
    stage: str, stack: Stack, names: Sequence[tuple[int, ResourceName]]
) -> list[tuple[Owner, ResourceName]]:
    """The names of one stage with their owners."""
    components = stack.spec.components
    return [((stage, index, components[index].name), name) for index, name in names]


def collision_finding(locate: Locate, index: int) -> Finding:
    """``SPEC-NAME-001`` at a component: the same finding from a stage and an environment."""
    return Finding(
        source=SOURCE,
        severity="error",
        code=NAME_COLLISION,
        message=COLLISION_MESSAGE,
        location=locate(("spec", "components", index, "name")),
    )


def lock_collision_finding(path: str, environment: str, component: str, kind: str) -> Finding:
    """``SPEC-NAME-001`` at an entry of the lock at ``path`` (plan Z1.3.9c, D4). The
    environment is the directory of the stage, never the key of the file. The component is
    the key of the file, shown on purpose instead of the reader's ``<key>``: it passed the
    pattern of an identifier (``id_problem``), the alphabet of the directories in the paths of
    findings (S3). ``ValueError`` for anything else."""
    if id_problem(environment) or id_problem(component) or kind not in NAME_KINDS:
        msg = "an entry of the lock is identifiers and a kind of name"
        raise ValueError(msg)
    return Finding(
        source=SOURCE,
        severity="error",
        code=NAME_COLLISION,
        message=LOCK_COLLISION_MESSAGE,
        location=Location(path=path, field=f"names.{environment}.{component}.{kind}"),
    )


def name_rule(
    stack: Stack, tenancy: Tenancy, catalogs: Catalogs, dirs: StageDirs | None, locate: Locate
) -> list[Finding]:
    """``SPEC-NAME-002`` and ``SPEC-NAME-001`` within one stage, one finding at a place (D5):
    the problem of the cloud or the region repeats at every component that has it."""
    if dirs is None:
        return []
    names, problems = stack_names(stack, tenancy, catalogs, dirs)
    found = {
        Finding(
            source=SOURCE,
            severity="error",
            code=NAME_PROBLEM,
            message=problem.message,
            location=locate(path),
        )
        for path, problem in problems
    }
    owners = collision_owners(stage_entries(dirs.stage, stack, names))
    found.update(collision_finding(locate, index) for _, index, _ in owners)
    return sorted(found, key=Finding.sort_key)


__all__ = [
    "COLLISION_MESSAGE",
    "LOCK_COLLISION_MESSAGE",
    "NAME_COLLISION",
    "NAME_PROBLEM",
    "Owner",
    "collision_finding",
    "collision_owners",
    "lock_collision_finding",
    "name_place",
    "name_rule",
    "platform_account",
    "stack_names",
    "stage_entries",
    "stage_names",
]
