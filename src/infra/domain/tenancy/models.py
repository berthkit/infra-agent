"""client.yaml and project.yaml (plan Z1.2.1, P1-P4).

The models hold shape and types only. Rules between fields and between the two files
live in ``rules.py`` (plan P8): a model validator would report only the first broken
rule and would not run at all after a field error (review r1 of the plan, U3).

Models are lax (review r1, U2): lists from YAML fill ``tuple`` fields, and a number in a
text field still fails with ``string_type``. Booleans are strict, so ``"yes"`` and ``1``
are not ``true`` (research F17).
"""

from typing import Annotated, Literal, Self, TypeVar

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    model_validator,
)

from infra.domain.tenancy.ids import (
    AgencyId,
    AwsAccountId,
    AwsRegion,
    ClientId,
    EmailAddress,
    EmailDomain,
    EnvId,
    IamRoleName,
    OwnerId,
    PermissionSetName,
    ProjectId,
    ScalewayRegion,
    SourceCidr,
    StartUrl,
    Uuid,
)

API_VERSION = "infra/v0"
# Sections of platforms outside this version (ADR-027, ADR-031). They are not fields, so
# extra="forbid" rejects them; check.py gives them their own message (plan Z1.2.8a, D2).
SUSPENDED_SECTIONS = frozenset({"gcp", "azure", "cloudflare"})


def _unique[T](values: tuple[T, ...]) -> tuple[T, ...]:
    if len(set(values)) != len(values):
        msg = "must not contain the same entry twice"
        raise ValueError(msg)
    return values


def _non_empty[T](values: tuple[T, ...]) -> tuple[T, ...]:
    # A validator rather than min_length: min_length also fires when an item is invalid.
    if not values:
        msg = "must not be empty"
        raise ValueError(msg)
    return values


# Old-style generic aliases: a PEP 695 ``type`` alias becomes a named $defs entry with an
# unreadable name in the JSON schema, while these are inlined.
_T = TypeVar("_T")
UniqueList = Annotated[tuple[_T, ...], AfterValidator(_unique)]
NonEmptyList = Annotated[tuple[_T, ...], AfterValidator(_non_empty), AfterValidator(_unique)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# --- client.yaml -----------------------------------------------------------------------


class SsoLogin(_Model):
    """Login through IAM Identity Center; the profile name stays on the operator's machine."""

    method: Literal["sso"]
    start_url: StartUrl
    region: AwsRegion


class LocalLogin(_Model):
    """Login through the operator's own AWS configuration (e.g. IAM users with MFA)."""

    method: Literal["local"]


AwsLogin = Annotated[SsoLogin | LocalLogin, Field(discriminator="method")]


class AwsClient(_Model):
    accounts: NonEmptyList[AwsAccountId]
    regions: NonEmptyList[AwsRegion]
    login: AwsLogin


class ScalewayOrganization(_Model):
    """An organization of the client and its projects that infra may use."""

    organization_id: Uuid
    projects: NonEmptyList[Uuid]


class ProfileLogin(_Model):
    """Login through a profile of the Scaleway configuration on the operator's machine."""

    method: Literal["profile"]


# A union of one, like the backend: another method can join as a variant (plan Z1.2.8b, D11).
ScalewayLogin = Annotated[ProfileLogin, Field(discriminator="method")]


class ScalewayClient(_Model):
    organizations: NonEmptyList[ScalewayOrganization]
    regions: NonEmptyList[ScalewayRegion]
    login: ScalewayLogin
    source_cidrs: NonEmptyList[SourceCidr] | None = Field(
        default=None,
        description=(
            "Networks of the operators' machines for aws:SourceIp; absent means "
            "no limit. A private network cuts everyone off. The check is syntactic only: it "
            "does not judge whether the networks limit anything (e.g. two /1 networks)."
        ),
    )


class Clouds(_Model):
    # Optional with the rule below: a client of the EU provider alone is valid here, and the
    # scope rules ask for aws for the S3 backend (plan Z1.2.8b; ADR-029 A6).
    aws: AwsClient | None = None
    scaleway: ScalewayClient | None = None

    @model_validator(mode="after")
    def _at_least_one(self) -> Self:
        if not self.aws and not self.scaleway:
            msg = "must name at least one cloud"
            raise ValueError(msg)
        return self


class ClientMetadata(_Model):
    id: ClientId
    agency: AgencyId | None = None


class Client(_Model):
    """client.yaml: what the client allows."""

    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["Client"]
    metadata: ClientMetadata
    clouds: Clouds


# --- project.yaml ----------------------------------------------------------------------


# The limit of the format, not of a cloud: a whole number that JSON and int64 hold exactly
# (plan Z1.3.10b, D2, assumption 3).
BUDGET_MAX = 1_000_000_000


class Budget(_Model):
    """A monthly budget: a whole amount and its currency, both required.

    No defaults: the canonical form leaves out fields equal to their default, and an amount
    is part of the bootstrap's spec_hash. StrictInt, so ``500.0``, ``"500"`` and ``true``
    are not amounts.
    """

    amount: Annotated[StrictInt, Field(ge=1, le=BUDGET_MAX)] = Field(
        description="Monthly limit as a whole number in the currency below, e.g. 300."
    )
    # The currency of cost estimates (ADR-037): the only value in this version. EUR for the
    # EU provider's environments joins as a new value, a compatible change.
    currency: Literal["USD"] = Field(
        description="The currency of cost estimates; USD in this version."
    )


class S3Backend(_Model):
    type: Literal["s3"]
    account: AwsAccountId
    region: AwsRegion
    budget: Budget = Field(
        description="Monthly budget of the backend's account itself (state, key, log)."
    )


# A union of one: an unknown type gives one finding at backend.type, and the EU backend
# can join as a variant (plan Z1.2.8a, D3).
Backend = Annotated[S3Backend, Field(discriminator="type")]


class AwsEnvironment(_Model):
    account: AwsAccountId
    region: AwsRegion


class ScalewayEnvironment(_Model):
    project_id: Uuid
    region: ScalewayRegion


class EmailRoute(_Model):
    """A notification route to one e-mail address."""

    type: Literal["email"]
    address: EmailAddress


# A union of one, like the backend: the routes of chat channels join as variants (ADR-046,
# Z1.3.7b; plan Z1.3.7, D8).
Route = Annotated[EmailRoute, Field(discriminator="type")]


class AllowedRecipients(_Model):
    """Who may receive notifications: an address is allowed when it is in
    ``addresses`` or its domain is in ``domains``, compared exactly, without subdomains."""

    domains: UniqueList[EmailDomain] = Field(
        default=(), description="Domains whose addresses are allowed; no subdomains."
    )
    addresses: UniqueList[EmailAddress] = Field(
        default=(), description="Single addresses outside those domains."
    )

    @model_validator(mode="after")
    def _at_least_one(self) -> Self:
        if not self.domains and not self.addresses:
            msg = "must list at least one domain or address"
            raise ValueError(msg)
        return self


class ProjectMonitoring(_Model):
    allowed_recipients: AllowedRecipients | None = Field(
        default=None,
        description=(
            "The list of allowed recipients; without it, every route is an error. "
            "The only place for e-mail addresses in the files (metadata.owner is none)."
        ),
    )
    routes: NonEmptyList[Route] = Field(
        description=(
            "Routes of the project: the topic of the backend's region and the default of "
            "every environment without routes of its own."
        )
    )


class EnvironmentMonitoring(_Model):
    routes: NonEmptyList[Route] = Field(
        description=(
            "Routes of this environment; they replace the project's routes here. Only for an "
            "environment with the section aws."
        )
    )


class Environment(_Model):
    production: StrictBool
    aws: AwsEnvironment | None = None
    scaleway: ScalewayEnvironment | None = None
    budget: Budget = Field(description="Monthly budget of the environment.")
    monitoring: EnvironmentMonitoring | None = None

    @model_validator(mode="after")
    def _at_least_one(self) -> Self:
        if not self.aws and not self.scaleway:
            msg = "must name at least one cloud"
            raise ValueError(msg)
        return self


class AwsRole(_Model):
    """A human's AWS role: a permission set or an IAM role, in an account."""

    account: AwsAccountId
    permission_set: PermissionSetName | None = None
    role: IamRoleName | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> Self:
        if (self.permission_set is None) == (self.role is None):
            msg = "must have exactly one of permission_set and role"
            raise ValueError(msg)
        return self

    def key(self) -> tuple[str, str, str]:
        """(account, kind, name): entries are compared by equality, never by pattern."""
        if self.permission_set is not None:
            return (self.account, "permission_set", self.permission_set)
        return (self.account, "role", self.role or "")


class AwsIdentities(_Model):
    plan_assumers: UniqueList[AwsRole] = ()
    apply: UniqueList[AwsRole] = ()
    bootstrap_admins: UniqueList[AwsRole] = ()
    break_glass: UniqueList[AwsRole] = ()


class ScalewayUser(_Model):
    """A human at the EU provider: an IAM user of the organization."""

    user_id: Uuid


class ScalewayOperator(_Model):
    user_id: Uuid
    application_id: Uuid | None = Field(
        default=None,
        description=(
            "Output field: the IAM application of the operator's plan key, written after the "
            "apply of the bootstrap; outside the bootstrap's spec_hash."
        ),
    )


class ScalewayIdentities(_Model):
    """Who may plan, apply and bootstrap at the EU provider."""

    organization_id: Uuid
    operators: UniqueList[ScalewayOperator] = ()
    apply: UniqueList[ScalewayUser] = ()
    bootstrap_admins: UniqueList[ScalewayUser] = ()


class Identities(_Model):
    aws: AwsIdentities | None = None
    scaleway: ScalewayIdentities | None = None


class ProjectMetadata(_Model):
    id: ProjectId
    owner: OwnerId = Field(
        description=(
            "Identifier of the team or role that owns the project (tag infra:owner of the "
            "bootstrap's resources); lowercase letters, digits and '-', never an e-mail address."
        )
    )


class Project(_Model):
    """project.yaml: what one project uses."""

    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["Project"]
    metadata: ProjectMetadata
    backend: Backend
    # The key's schema pattern turns additionalProperties into patternProperties, which
    # would let any other key through in the schema; closed again here (plan Z1.3.1, D7).
    environments: Annotated[
        dict[EnvId, Environment],
        Field(min_length=1, json_schema_extra={"additionalProperties": False}),
    ]
    identities: Identities = Identities()
    monitoring: ProjectMonitoring | None = None

    def routes_of(self, env: str) -> tuple[EmailRoute, ...]:
        """The routes of an environment: its own, which replace the project's, else the
        project's, else none (plan Z1.3.7, D12). ``KeyError`` for an unknown environment.

        Nothing here knows of topics: an environment without the section aws gets the
        project's routes too, though it has no topic in this version (Z1.9.2 chooses the
        environments with a topic).
        """
        own = self.environments[env].monitoring
        if own is not None:
            return own.routes
        return () if self.monitoring is None else self.monitoring.routes

    def aws_accounts(self) -> set[str]:
        """The AWS accounts the project uses: the S3 backend and every AWS environment."""
        accounts = {env.aws.account for env in self.environments.values() if env.aws}
        accounts.add(self.backend.account)
        return accounts

    def scaleway_organizations(self) -> frozenset[str]:
        """The project's Scaleway organization, if it names one (plan Z1.2.8b, D2)."""
        scaleway = self.identities.scaleway
        return frozenset() if scaleway is None else frozenset({scaleway.organization_id})


# Every field name of the two formats: a path segment with one of these names can go into
# a finding (plan P7, review r1, U1).
def _field_names(*models: type[BaseModel]) -> frozenset[str]:
    names: set[str] = set()
    for model in models:
        for name, info in model.model_fields.items():
            names.add(info.alias or name)
    return frozenset(names)


FIELD_NAMES = _field_names(
    SsoLogin,
    LocalLogin,
    AwsClient,
    ScalewayOrganization,
    ProfileLogin,
    ScalewayClient,
    Clouds,
    ClientMetadata,
    Client,
    Budget,
    S3Backend,
    AwsEnvironment,
    ScalewayEnvironment,
    EmailRoute,
    AllowedRecipients,
    ProjectMonitoring,
    EnvironmentMonitoring,
    Environment,
    AwsRole,
    AwsIdentities,
    ScalewayUser,
    ScalewayOperator,
    ScalewayIdentities,
    Identities,
    ProjectMetadata,
    Project,
)
