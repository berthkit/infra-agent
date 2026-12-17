"""The specification of the bootstrap stages, derived from project.yaml (plan Z1.3.10b, D3,
D6, D7; ADR-033, ADR-006).

The bootstrap stages have no spec.yaml: infra derives their specification from client.yaml
and project.yaml. It is a normalised projection of the fields of project.yaml, not the
inputs of modules, so ``spec_hash`` covers every field a module may read. The stage
``bootstrap`` takes the whole project; ``bootstrap-<environment>`` (one per environment in
an account other than the backend's) takes the project's metadata, the backend without its
budget, the lists of humans of AWS and its own environment's AWS section only.

The EU provider (plan Z1.2.8b, D18, D19): ``bootstrap`` takes the sections ``scaleway`` of
the environments and ``identities.scaleway`` without ``application_id``, an output field
(ADR-029 A6); ``bootstrap-<environment>`` never does. A specification with that part has
no package in this version (Z1.4.10), so ``bootstrap_spec``, the one way the layer ``app``
gets a specification, blocks it with ``BOOTSTRAP-PLATFORM-001``;
``bootstrap_projection`` is the projection alone, for the classification and the tests.

Rules of the canonical form (``infra.domain.spec.canonical``): fields equal to their default
are left out, so no field here has a default but the backend's budget, which only
``bootstrap`` has (review r1 of the plan, condition 2), and the sections of the EU
provider, absent from a project without them so that its spec_hash stays (plan Z1.2.8b,
W15), and the sections ``monitoring`` of the project and of the environments, absent from a
project without them for the same reason (plan Z1.3.7, D4). Both kinds of stage take the
project's routes, the list of allowed recipients and their environments' own routes, as
written: the default of an environment without routes is not unfolded here. Lists of humans
are sorted by ``AwsRole.key()`` or ``user_id``, routes by type and address, domains and
addresses by value and components by name, so the order in project.yaml changes nothing.

No I/O: the input is a checked ``Tenancy`` (ADR-028).
"""

from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictBool

from infra.domain.naming.reserved import BOOTSTRAP_COMPONENTS
from infra.domain.results import Blocked, Finding, Location
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.ids import (
    BOOTSTRAP_PREFIX,
    AwsAccountId,
    AwsRegion,
    ClientId,
    EnvId,
    OwnerId,
    ProjectId,
    StageId,
    Uuid,
)
from infra.domain.tenancy.models import (
    AllowedRecipients,
    AwsEnvironment,
    AwsIdentities,
    AwsRole,
    Budget,
    EmailRoute,
    ProjectMonitoring,
    ScalewayEnvironment,
    ScalewayIdentities,
    ScalewayUser,
    UniqueList,
)

API_VERSION = "infra/v0"
KIND = "Bootstrap"
BOOTSTRAP = "bootstrap"
# The components of each kind of bootstrap stage, sorted (ADR-040, ADR-006, ADR-017). Z1.4.2
# and Z1.4.13 add components together with their reservation in BOOTSTRAP_COMPONENTS. The
# decision log has one bucket per project, so only the stage bootstrap has ``log``.
PROJECT_COMPONENTS: tuple[str, ...] = ("log", "state", "trail")
ENVIRONMENT_COMPONENTS: tuple[str, ...] = ("trail",)
IDENTITY_LISTS: tuple[str, ...] = ("plan_assumers", "apply", "bootstrap_admins", "break_glass")
SCALEWAY_LISTS: tuple[str, ...] = ("operators", "apply", "bootstrap_admins")
EU = "scaleway"
PLATFORM = "BOOTSTRAP-PLATFORM-001"

_NOT_A_STAGE = "not a bootstrap stage of this project"
_PLATFORM = (
    "The specification of the stage {stage} holds the part of the EU provider ({places}): a "
    "bootstrap at the EU provider is not supported in this version and comes with Z1.4.10, so "
    "the project has no stage {stage} until then. To get the project's AWS bootstrap back, "
    "remove {places} from project.yaml, with an environment that is then left without a cloud."
)


class _BootstrapModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, allow_inf_nan=False)


def _reserved(value: str) -> str:
    if value not in BOOTSTRAP_COMPONENTS:
        msg = "must be a component of the bootstrap stages"
        raise ValueError(msg)
    return value


class BootstrapComponent(_BootstrapModel):
    # An object rather than a name, so fields of a component can join compatibly.
    name: Annotated[str, AfterValidator(_reserved)]


class BootstrapMetadata(_BootstrapModel):
    client: ClientId
    project: ProjectId
    stage: StageId
    owner: OwnerId


class BootstrapBackend(_BootstrapModel):
    type: Literal["s3"]
    account: AwsAccountId
    region: AwsRegion
    # Only the stage bootstrap reads the backend's budget (plan D7); absent elsewhere.
    budget: Budget | None = None


class BootstrapEnvironmentMonitoring(_BootstrapModel):
    routes: UniqueList[EmailRoute]


class BootstrapEnvironment(_BootstrapModel):
    production: StrictBool
    # null for an environment of the EU provider alone, which only bootstrap holds.
    aws: AwsEnvironment | None
    # Only bootstrap holds it, and only for an environment that has it (plan Z1.2.8b, D18).
    scaleway: ScalewayEnvironment | None = None
    budget: Budget
    # Only for an environment with routes of its own (plan Z1.3.7, D4).
    monitoring: BootstrapEnvironmentMonitoring | None = None


class BootstrapMonitoring(_BootstrapModel):
    """The project's section monitoring: the list of allowed recipients and routes, sorted."""

    allowed_recipients: AllowedRecipients | None = None
    routes: UniqueList[EmailRoute]


class BootstrapAwsIdentities(_BootstrapModel):
    plan_assumers: UniqueList[AwsRole]
    apply: UniqueList[AwsRole]
    bootstrap_admins: UniqueList[AwsRole]
    break_glass: UniqueList[AwsRole]


class BootstrapScalewayIdentities(_BootstrapModel):
    """identities.scaleway without application_id (ADR-029 A6), lists sorted by user_id."""

    organization_id: Uuid
    operators: UniqueList[ScalewayUser]
    apply: UniqueList[ScalewayUser]
    bootstrap_admins: UniqueList[ScalewayUser]


class BootstrapIdentities(_BootstrapModel):
    # None (written as null) only on a path without the project rules, which require it.
    aws: BootstrapAwsIdentities | None
    # Only bootstrap holds it, and only for a project that has it (plan Z1.2.8b, D18).
    scaleway: BootstrapScalewayIdentities | None = None


class BootstrapSpec(_BootstrapModel):
    backend: BootstrapBackend
    environments: Annotated[dict[EnvId, BootstrapEnvironment], Field(min_length=1)]
    identities: BootstrapIdentities
    components: tuple[BootstrapComponent, ...]
    # Only for a project with the section (plan Z1.3.7, D4), so the others keep spec_hash.
    monitoring: BootstrapMonitoring | None = None


class BootstrapStack(_BootstrapModel):
    """The specification of one bootstrap stage (kind Bootstrap)."""

    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["Bootstrap"]
    metadata: BootstrapMetadata
    spec: BootstrapSpec


def bootstrap_stages(tenancy: Tenancy) -> tuple[str, ...]:
    """``bootstrap`` and ``bootstrap-<environment>`` for every AWS environment in an account
    other than the backend's (ADR-006, ADR-036), sorted, so ``bootstrap`` comes first. An
    environment of the EU provider alone has no stage of its own: its part belongs to
    ``bootstrap`` (plan Z1.2.8b, D18; ADR-029 A6)."""
    project = tenancy.project
    others = [
        env
        for env, environment in project.environments.items()
        if environment.aws is not None and environment.aws.account != project.backend.account
    ]
    return (BOOTSTRAP, *sorted(BOOTSTRAP_PREFIX + env for env in others))


def _sorted_roles(roles: tuple[AwsRole, ...]) -> list[AwsRole]:
    return sorted(roles, key=AwsRole.key)


def _sorted_users(users: tuple[ScalewayUser, ...]) -> list[dict[str, str]]:
    return [{"user_id": user_id} for user_id in sorted(user.user_id for user in users)]


def _identities(
    aws: AwsIdentities | None, scaleway: ScalewayIdentities | None
) -> dict[str, object]:
    found: dict[str, object] = {"aws": None}
    if aws is not None:
        found["aws"] = {name: _sorted_roles(getattr(aws, name)) for name in IDENTITY_LISTS}
    if scaleway is not None:
        lists = {name: _sorted_users(getattr(scaleway, name)) for name in SCALEWAY_LISTS}
        found[EU] = {"organization_id": scaleway.organization_id, **lists}
    return found


def _sorted_routes(routes: tuple[EmailRoute, ...]) -> list[EmailRoute]:
    return sorted(routes, key=lambda route: (route.type, route.address))


def _monitoring(section: ProjectMonitoring) -> dict[str, object]:
    found: dict[str, object] = {"routes": _sorted_routes(section.routes)}
    allowed = section.allowed_recipients
    if allowed is not None:
        found["allowed_recipients"] = {
            "domains": sorted(allowed.domains),
            "addresses": sorted(allowed.addresses),
        }
    return found


def bootstrap_projection(tenancy: Tenancy, stage: str) -> BootstrapStack:
    """The specification of one bootstrap stage of the project, whatever it holds.

    ``ValueError`` for a stage that is not in ``bootstrap_stages``. The layer ``app`` takes
    ``bootstrap_spec``, which blocks the part of the EU provider (plan Z1.2.8b, W16).
    """
    if stage not in bootstrap_stages(tenancy):
        raise ValueError(_NOT_A_STAGE)
    project = tenancy.project
    backend: dict[str, object] = {
        "type": project.backend.type,
        "account": project.backend.account,
        "region": project.backend.region,
    }
    if stage == BOOTSTRAP:
        names = sorted(project.environments)
        backend["budget"] = project.backend.budget
        components = PROJECT_COMPONENTS
    else:
        names = [stage.removeprefix(BOOTSTRAP_PREFIX)]
        components = ENVIRONMENT_COMPONENTS
    environments: dict[str, dict[str, object]] = {}
    for env in names:
        environment = project.environments[env]
        environments[env] = {
            "production": environment.production,
            "aws": environment.aws,
            "budget": environment.budget,
        }
        if stage == BOOTSTRAP and environment.scaleway is not None:
            environments[env][EU] = environment.scaleway
        if environment.monitoring is not None:
            routes = _sorted_routes(environment.monitoring.routes)
            environments[env]["monitoring"] = {"routes": routes}
    eu = project.identities.scaleway if stage == BOOTSTRAP else None
    spec: dict[str, object] = {
        "backend": backend,
        "environments": environments,
        "identities": _identities(project.identities.aws, eu),
        "components": [{"name": name} for name in components],
    }
    if project.monitoring is not None:
        spec["monitoring"] = _monitoring(project.monitoring)
    return BootstrapStack.model_validate(
        {
            "apiVersion": API_VERSION,
            "kind": KIND,
            "metadata": {
                "client": tenancy.client.metadata.id,
                "project": project.metadata.id,
                "stage": stage,
                "owner": project.metadata.owner,
            },
            "spec": spec,
        }
    )


def eu_places(stack: BootstrapStack) -> list[str]:
    """The fields of project.yaml whose part of the EU provider the specification holds:
    keys of environments and field names, never a value (plan Z1.2.8b, W17)."""
    spec = stack.spec
    places = [
        f"environments.{env}.{EU}"
        for env, environment in sorted(spec.environments.items())
        if environment.scaleway is not None
    ]
    if spec.identities.scaleway is not None:
        places.append(f"identities.{EU}")
    return places


def platform_finding(stack: BootstrapStack) -> Finding | None:
    """``BOOTSTRAP-PLATFORM-001`` for a specification with the part of the EU provider, which
    no package of this version applies (plan Z1.2.8b, D19), or None."""
    places = eu_places(stack)
    if not places:
        return None
    stage = stack.metadata.stage
    message = _PLATFORM.format(stage=stage, places=", ".join(places))
    location = Location(path=f"projects/{stack.metadata.project}/project.yaml", field=places[0])
    return Finding(
        source="bootstrap", severity="blocked", code=PLATFORM, message=message, location=location
    )


def bootstrap_spec(tenancy: Tenancy, stage: str) -> BootstrapStack:
    """The specification of one bootstrap stage, for the layer ``app`` (plan Z1.2.8b, W16).

    ``Blocked`` with ``BOOTSTRAP-PLATFORM-001`` instead of a specification that holds the
    part of the EU provider: never a silent skip (plan Z1.3.10b, D9; plan Z1.2.8b, D19).
    ``ValueError`` for a stage that is not in ``bootstrap_stages``.
    """
    stack = bootstrap_projection(tenancy, stage)
    found = platform_finding(stack)
    if found is not None:
        raise Blocked(found)
    return stack


def _monitoring_sorted(spec: BootstrapSpec) -> bool:
    lists: list[list[tuple[str, ...]]] = [
        [(route.type, route.address) for route in environment.monitoring.routes]
        for environment in spec.environments.values()
        if environment.monitoring is not None
    ]
    if spec.monitoring is not None:
        lists.append([(route.type, route.address) for route in spec.monitoring.routes])
        allowed = spec.monitoring.allowed_recipients
        if allowed is not None:
            lists.extend(
                [[(value,) for value in allowed.domains], [(a,) for a in allowed.addresses]]
            )
    return all(values == sorted(values) for values in lists)


def bootstrap_problems(stack: BootstrapStack) -> list[str]:
    """What makes a specification inconsistent with its stage, as fixed text: for the test
    of this module and the future reading of the inputs file (Z1.5.8a). Empty when the
    specification is one ``bootstrap_spec`` can give."""
    problems: list[str] = []
    stage = stack.metadata.stage
    spec = stack.spec
    names = tuple(component.name for component in spec.components)
    if stage == BOOTSTRAP:
        if names != PROJECT_COMPONENTS:
            problems.append("the components are not those of the stage bootstrap")
        if spec.backend.budget is None:
            problems.append("the stage bootstrap needs the backend's budget")
    elif stage.startswith(BOOTSTRAP_PREFIX):
        env = stage.removeprefix(BOOTSTRAP_PREFIX)
        if names != ENVIRONMENT_COMPONENTS:
            problems.append("the components are not those of an environment's bootstrap stage")
        if spec.backend.budget is not None:
            problems.append("an environment's bootstrap stage has no backend budget")
        if set(spec.environments) != {env}:
            problems.append("an environment's bootstrap stage holds its own environment only")
        else:
            aws = spec.environments[env].aws
            if aws is None:
                problems.append("an environment's bootstrap stage needs its section aws")
            elif aws.account == spec.backend.account:
                problems.append("an environment in the backend's account has no bootstrap stage")
    else:
        problems.append("the stage is not a bootstrap stage")
    aws_lists = spec.identities.aws
    eu_lists = spec.identities.scaleway
    if (
        aws_lists is not None
        and any(
            list(getattr(aws_lists, name)) != _sorted_roles(getattr(aws_lists, name))
            for name in IDENTITY_LISTS
        )
    ) or (
        eu_lists is not None
        and any(
            [user.user_id for user in getattr(eu_lists, name)]
            != sorted(user.user_id for user in getattr(eu_lists, name))
            for name in SCALEWAY_LISTS
        )
    ):
        problems.append("the lists of humans are not sorted")
    if not _monitoring_sorted(spec):
        problems.append("the routes or the allowed recipients are not sorted")
    # W16: a future strict reading of the inputs file (Z1.5.8a) refuses the part too.
    if eu_places(stack):
        problems.append("the specification holds the part of the EU provider (Z1.4.10)")
    return problems


__all__ = [
    "API_VERSION",
    "BOOTSTRAP",
    "ENVIRONMENT_COMPONENTS",
    "EU",
    "IDENTITY_LISTS",
    "KIND",
    "PLATFORM",
    "PROJECT_COMPONENTS",
    "SCALEWAY_LISTS",
    "BootstrapAwsIdentities",
    "BootstrapBackend",
    "BootstrapComponent",
    "BootstrapEnvironment",
    "BootstrapEnvironmentMonitoring",
    "BootstrapIdentities",
    "BootstrapMetadata",
    "BootstrapMonitoring",
    "BootstrapScalewayIdentities",
    "BootstrapSpec",
    "BootstrapStack",
    "bootstrap_problems",
    "bootstrap_projection",
    "bootstrap_spec",
    "bootstrap_stages",
    "eu_places",
    "platform_finding",
]
