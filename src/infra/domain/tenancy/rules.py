"""Rules between fields and between client.yaml and project.yaml (plan Z1.2.1, P8).

Every rule runs on validated models and returns all its findings, so one run shows every
broken rule (review r1 of the plan, U3). Client rules need client.yaml only, project
rules project.yaml only; scope rules need both files.
"""

from collections.abc import Iterable, Mapping

from infra.domain.human_file import Locate
from infra.domain.results import Finding, Location
from infra.domain.tenancy.ids import aws_partition
from infra.domain.tenancy.models import (
    AwsRole,
    Client,
    EmailRoute,
    Project,
    ScalewayIdentities,
)
from infra.domain.yaml_input import DataPath

IDENTITY_MISSING = "TENANCY-IDENTITY-001"
IDENTITY_ACCOUNT = "TENANCY-IDENTITY-002"
ROLE = "TENANCY-ROLE-001"
SCOPE = "TENANCY-SCOPE-001"
ID = "TENANCY-ID-001"
PARTITION = "TENANCY-PARTITION-001"
ACCOUNT_SHARED = "TENANCY-ACCOUNT-001"
ACCOUNT_ENVIRONMENTS = "TENANCY-ACCOUNT-002"
# The EU provider, Scaleway (plan Z1.2.8b, D2-D5, D12).
ORGANIZATION = "TENANCY-ORGANIZATION-001"
DEFAULT_PROJECT = "TENANCY-ORGANIZATION-002"
ORGANIZATION_SHARED = "TENANCY-ORGANIZATION-003"
EU_ENVIRONMENTS = "TENANCY-ENVIRONMENT-001"
IDENTITY_UNUSED = "TENANCY-IDENTITY-003"
USER_APPLY = "TENANCY-USER-001"
USER_ADMIN = "TENANCY-USER-002"
USER_TWICE = "TENANCY-USER-003"
_DEFAULT_PROJECT = (
    "This Scaleway project is the default project of an organization: its identifier equals "
    "the organization's. Create a project of its own for the stages of infra "
    "(docs/formats/client.md); why: the entry default-project-unchecked of the differences "
    "of Scaleway (docs/catalog.md)."
)
_SCALEWAY_LISTS = ("operators", "apply", "bootstrap_admins")
# Notification routes (plan Z1.3.7, D6, D10; ADR-008, ADR-045). Fixed text: an address or a
# domain never reaches a finding (F29).
RECIPIENT = "TENANCY-RECIPIENT-001"
ROUTES = "TENANCY-ROUTES-001"
NO_ROUTES_ENTRY = "no-monitoring-routes"
_NOT_ALLOWED = (
    "This address is neither in monitoring.allowed_recipients.addresses nor in a domain of "
    "monitoring.allowed_recipients.domains; add the address or its domain there (ADR-045). "
    "A domain allows no subdomains."
)
_NO_LIST = (
    "The project has no list of allowed recipients (ADR-045): add "
    "monitoring.allowed_recipients to the project's section monitoring, which also needs the "
    "project's routes (docs/formats/project.md)."
)
_NO_ROUTES = (
    "An environment without the section aws has no notification topic in this version, so "
    "it takes no routes of its own: remove its section monitoring. Why: the entry "
    f"{NO_ROUTES_ENTRY} of the differences of Scaleway (docs/catalog.md)."
)


def _finding(code: str, message: str, location: Location) -> Finding:
    return Finding(
        source="tenancy", severity="error", code=code, message=message, location=location
    )


def _roles(project: Project) -> Iterable[tuple[str, int, AwsRole]]:
    aws = project.identities.aws
    if aws is None:
        return
    for name in ("plan_assumers", "apply", "bootstrap_admins", "break_glass"):
        for index, role in enumerate(getattr(aws, name)):
            yield name, index, role


def identity_rules(project: Project, locate: Locate) -> list[Finding]:
    """ADR-006, ADR-016: who may assume infra-plan, apply, bootstrap and break glass.

    Every project has its S3 backend in AWS, so every list is required (plan Z1.2.8a, D9).
    """
    aws = project.identities.aws
    if aws is None:
        message = (
            "The project's state backend is in AWS, so identities.aws must list the humans' roles."
        )
        return [_finding(IDENTITY_MISSING, message, locate(("identities",)))]
    found: list[Finding] = []
    for name in ("plan_assumers", "apply", "bootstrap_admins", "break_glass"):
        if not getattr(aws, name):
            message = f"identities.aws.{name} must list at least one role."
            found.append(_finding(IDENTITY_MISSING, message, locate(("identities", "aws", name))))
    assumers = {role.key() for role in aws.plan_assumers}
    for name in ("apply", "bootstrap_admins"):
        for index, role in enumerate(getattr(aws, name)):
            if role.key() not in assumers:
                # infra guard writes the log through infra-plan (ADR-016; ADR-006:119,143).
                message = (
                    f"This role in {name} is not in plan_assumers; infra guard writes the "
                    "decision log through infra-plan, so add it there."
                )
                found.append(_finding(ROLE, message, locate(("identities", "aws", name, index))))
    accounts = project.aws_accounts()
    for name, index, role in _roles(project):
        if role.account not in accounts:
            message = (
                "The role's account is neither the S3 backend nor an AWS environment "
                "of the project."
            )
            path: DataPath = ("identities", "aws", name, index, "account")
            found.append(_finding(IDENTITY_ACCOUNT, message, locate(path)))
    return found


def partition_rule(project: Project, locate: Locate) -> list[Finding]:
    """An AWS account lives in one partition, so all its regions in the project must too
    (implementation review r1)."""
    places: list[tuple[str, str, DataPath]] = [
        (project.backend.account, project.backend.region, ("backend", "region"))
    ]
    for name, env in project.environments.items():
        if env.aws:
            places.append(
                (env.aws.account, env.aws.region, ("environments", name, "aws", "region"))
            )
    first: dict[str, str | None] = {}
    found: list[Finding] = []
    for account, region, path in places:
        partition = aws_partition(region)
        if first.setdefault(account, partition) != partition:
            message = (
                "This region is in another AWS partition than the account's other regions in "
                "this project; an account belongs to one partition."
            )
            found.append(_finding(PARTITION, message, locate(path)))
    return found


def id_rule(project: Project, project_id: str, locate: Locate) -> list[Finding]:
    if project.metadata.id == project_id:
        return []
    message = "metadata.id must equal the name of the project's directory."
    return [_finding(ID, message, locate(("metadata", "id")))]


def _account_places(project: Project) -> list[tuple[str, DataPath]]:
    """Every AWS account of the project with the field that names it."""
    places: list[tuple[str, DataPath]] = [(project.backend.account, ("backend", "account"))]
    for name, env in project.environments.items():
        if env.aws:
            places.append((env.aws.account, ("environments", name, "aws", "account")))
    return places


def environment_account_rule(project: Project, locate: Locate) -> list[Finding]:
    """ADR-036: an account other than the backend's belongs to at most one environment."""
    by_account: dict[str, list[str]] = {}
    for name, env in project.environments.items():
        if env.aws and env.aws.account != project.backend.account:
            by_account.setdefault(env.aws.account, []).append(name)
    found: list[Finding] = []
    message = (
        "Two environments of the project use the same AWS account, which is not the backend "
        "account; give each environment an account of its own (ADR-036)."
    )
    for names in by_account.values():
        if len(names) > 1:
            found.extend(
                _finding(
                    ACCOUNT_ENVIRONMENTS, message, locate(("environments", name, "aws", "account"))
                )
                for name in sorted(names)
            )
    return found


def account_rules(
    project: Project, others: Mapping[str, frozenset[str]], locate: Locate
) -> list[Finding]:
    """ADR-036: an AWS account belongs to at most one project of the client repository.

    ``others`` maps the other projects' ids to their accounts. The message names the other
    projects, sorted, never account numbers from their files (plan Z1.2.4, A-D1).
    """
    found: list[Finding] = []
    for account, path in _account_places(project):
        users = sorted(other for other, accounts in others.items() if account in accounts)
        if users:
            message = (
                "This AWS account is also used by project(s) "
                + ", ".join(users)
                + "; an account belongs to one project (ADR-036)."
            )
            found.append(_finding(ACCOUNT_SHARED, message, locate(path)))
    return found


def client_rules(client: Client, locate: Locate) -> list[Finding]:
    """Rules of client.yaml alone (plan Z1.2.8b, D12, D14): an organization in one entry, a
    project in one organization, and no default project of an organization."""
    scaleway = client.clouds.scaleway
    if scaleway is None:
        return []
    organizations = {entry.organization_id for entry in scaleway.organizations}
    seen: set[str] = set()
    owners: dict[str, int] = {}
    found: list[Finding] = []
    for index, entry in enumerate(scaleway.organizations):
        here: DataPath = ("clouds", "scaleway", "organizations", index)
        if entry.organization_id in seen:
            message = (
                "This organization has another entry in clouds.scaleway.organizations; list "
                "each organization once, with all its projects."
            )
            found.append(_finding(ORGANIZATION, message, locate((*here, "organization_id"))))
        seen.add(entry.organization_id)
        for number, project in enumerate(entry.projects):
            at = locate((*here, "projects", number))
            if project in organizations:
                found.append(_finding(DEFAULT_PROJECT, _DEFAULT_PROJECT, at))
            if owners.setdefault(project, index) != index:
                message = (
                    "This project is also listed under another organization; a Scaleway "
                    "project belongs to one organization."
                )
                found.append(_finding(ORGANIZATION, message, at))
    return found


def _user_rules(scaleway: ScalewayIdentities, locate: Locate) -> list[Finding]:
    """ADR-029 A2a, A6: apply within operators, the bootstrap's administrators apart, one
    entry per operator and per application (plan Z1.2.8b, D5)."""
    base: DataPath = ("identities", "scaleway")
    operators = {operator.user_id for operator in scaleway.operators}
    applying = {user.user_id for user in scaleway.apply}
    found: list[Finding] = []
    for index, user in enumerate(scaleway.apply):
        if user.user_id not in operators:
            message = (
                "This user in apply is not in operators; a user who applies also plans, so "
                "add the user to operators (ADR-029 A2a)."
            )
            found.append(_finding(USER_APPLY, message, locate((*base, "apply", index))))
    for index, user in enumerate(scaleway.bootstrap_admins):
        if user.user_id in operators | applying:
            message = (
                "This user of bootstrap_admins is also in operators or apply; the "
                "administrator of the bootstrap is a user of their own (ADR-029 A6)."
            )
            found.append(_finding(USER_ADMIN, message, locate((*base, "bootstrap_admins", index))))
    seen: dict[str, set[str]] = {"user_id": set(), "application_id": set()}
    for index, operator in enumerate(scaleway.operators):
        for name, value in (
            ("user_id", operator.user_id),
            ("application_id", operator.application_id),
        ):
            if value is None:
                continue
            if value in seen[name]:
                message = (
                    f"Another entry of operators has the same {name}; one entry per operator, "
                    "each with an application of its own."
                )
                path: DataPath = (*base, "operators", index, name)
                found.append(_finding(USER_TWICE, message, locate(path)))
            seen[name].add(value)
    return found


def scaleway_rules(project: Project, locate: Locate) -> list[Finding]:
    """The EU provider in project.yaml (plan Z1.2.8b, D3, D5, D12; ADR-029 A1, A2a, A6)."""
    found: list[Finding] = []
    eu = sorted(name for name, env in project.environments.items() if env.scaleway)
    message = (
        "Only one environment of a project may use the EU provider in this version, in the "
        "project's one Scaleway project; give this environment another project of infra."
    )
    found.extend(
        _finding(EU_ENVIRONMENTS, message, locate(("environments", name, "scaleway")))
        for name in eu[1:]
    )
    scaleway = project.identities.scaleway
    if scaleway is None:
        if eu:
            message = (
                "An environment of the project uses the EU provider, so identities.scaleway "
                "must name its organization and list its humans."
            )
            found.append(_finding(IDENTITY_MISSING, message, locate(("identities",))))
        return found
    if not eu:
        message = (
            "identities.scaleway is set, but no environment uses the EU provider; remove the "
            "section or add the environment."
        )
        found.append(_finding(IDENTITY_UNUSED, message, locate(("identities", "scaleway"))))
    for name in _SCALEWAY_LISTS:
        if not getattr(scaleway, name):
            message = f"identities.scaleway.{name} must list at least one user."
            found.append(
                _finding(IDENTITY_MISSING, message, locate(("identities", "scaleway", name)))
            )
    for name in eu:
        section = project.environments[name].scaleway
        if section is not None and section.project_id == scaleway.organization_id:
            path: DataPath = ("environments", name, "scaleway", "project_id")
            found.append(_finding(DEFAULT_PROJECT, _DEFAULT_PROJECT, locate(path)))
    found.extend(_user_rules(scaleway, locate))
    return found


def organization_rules(
    project: Project, others: Mapping[str, frozenset[str]], locate: Locate
) -> list[Finding]:
    """A Scaleway organization belongs to at most one project of the client repository
    (plan Z1.2.8b, D2; ADR-029 C53). ``others`` maps the other projects' ids to their
    organizations; the message names the projects, never an identifier."""
    scaleway = project.identities.scaleway
    if scaleway is None:
        return []
    users = sorted(other for other, found in others.items() if scaleway.organization_id in found)
    if not users:
        return []
    message = (
        "This Scaleway organization is also the organization of project(s) "
        + ", ".join(users)
        + "; an organization belongs to one project of infra (ADR-029)."
    )
    path: DataPath = ("identities", "scaleway", "organization_id")
    return [_finding(ORGANIZATION_SHARED, message, locate(path))]


def _routes(project: Project) -> Iterable[tuple[DataPath, EmailRoute]]:
    """Every route with the path of its address: the project's, then the environments'."""
    if project.monitoring is not None:
        for index, route in enumerate(project.monitoring.routes):
            yield ("monitoring", "routes", index, "address"), route
    for name, env in project.environments.items():
        if env.monitoring is not None:
            for index, route in enumerate(env.monitoring.routes):
                yield ("environments", name, "monitoring", "routes", index, "address"), route


def recipient_rule(project: Project, locate: Locate) -> list[Finding]:
    """ADR-045: every route's address is in the allowed list, exactly or by its domain
    without subdomains (plan Z1.3.7, D3); without a list, no route is allowed."""
    allowed = project.monitoring.allowed_recipients if project.monitoring else None
    found: list[Finding] = []
    for path, route in _routes(project):
        if allowed is None:
            found.append(_finding(RECIPIENT, _NO_LIST, locate(path)))
        elif (
            route.address not in allowed.addresses
            and route.address.rpartition("@")[2] not in allowed.domains
        ):
            found.append(_finding(RECIPIENT, _NOT_ALLOWED, locate(path)))
    return found


def routes_platform_rule(project: Project, locate: Locate) -> list[Finding]:
    """ADR-008: routes of an environment without the section aws, which has no topic (plan
    Z1.3.7, D10). The project's routes stay allowed: they feed the backend's topic."""
    return [
        _finding(ROUTES, _NO_ROUTES, locate(("environments", name, "monitoring")))
        for name, env in project.environments.items()
        if env.monitoring is not None and env.aws is None
    ]


def project_rules(project: Project, project_id: str, locate: Locate) -> list[Finding]:
    return [
        *identity_rules(project, locate),
        *partition_rule(project, locate),
        *environment_account_rule(project, locate),
        *scaleway_rules(project, locate),
        *recipient_rule(project, locate),
        *routes_platform_rule(project, locate),
        *id_rule(project, project_id, locate),
    ]


def _outside(what: str, cloud: str) -> str:
    return f"This {what} is not among the client's allowed {cloud} values in client.yaml."


def scope_rules(client: Client, project: Project, locate: Locate) -> list[Finding]:
    """Accounts and regions of the project lie within client.yaml.

    A client without ``clouds.aws`` (one of the EU provider alone) gets a finding for every
    AWS value instead of an error: the S3 backend is in AWS (plan Z1.2.8a, D9; ADR-029 A6).
    """
    aws = client.clouds.aws
    found: list[Finding] = []

    def check(account: str, region: str, here: DataPath) -> None:
        if aws is None or account not in aws.accounts:
            found.append(_finding(SCOPE, _outside("account", "AWS"), locate((*here, "account"))))
        if aws is None or region not in aws.regions:
            found.append(_finding(SCOPE, _outside("region", "AWS"), locate((*here, "region"))))

    check(project.backend.account, project.backend.region, ("backend",))
    for name, env in project.environments.items():
        if env.aws:
            check(env.aws.account, env.aws.region, ("environments", name, "aws"))
    return [*found, *_scaleway_scope(client, project, locate)]


def _scaleway_scope(client: Client, project: Project, locate: Locate) -> list[Finding]:
    """The organization, the projects and the regions of the EU provider lie within
    client.yaml; an environment's project belongs to the project's organization (plan
    Z1.2.8b, D4, D8). Without ``clouds.scaleway`` every value is outside."""
    scaleway = client.clouds.scaleway
    entries = scaleway.organizations if scaleway else ()
    found: list[Finding] = []
    # The projects of the project's organization; every project of the client while the
    # organization is unknown (its own finding says so). Two entries of one organization are
    # TENANCY-ORGANIZATION-001; their projects count together here.
    allowed = {project_id for entry in entries for project_id in entry.projects}
    message = _outside("project", "Scaleway")
    identities = project.identities.scaleway
    if identities is not None:
        own = [e for e in entries if e.organization_id == identities.organization_id]
        if own:
            allowed = {project_id for entry in own for project_id in entry.projects}
            message = (
                "This Scaleway project is not among the projects of the project's organization "
                "(identities.scaleway.organization_id) in client.yaml."
            )
        else:
            path: DataPath = ("identities", "scaleway", "organization_id")
            found.append(_finding(SCOPE, _outside("organization", "Scaleway"), locate(path)))
    for name, env in project.environments.items():
        if env.scaleway is None:
            continue
        here: DataPath = ("environments", name, "scaleway")
        if env.scaleway.project_id not in allowed:
            found.append(_finding(SCOPE, message, locate((*here, "project_id"))))
        if scaleway is None or env.scaleway.region not in scaleway.regions:
            found.append(_finding(SCOPE, _outside("region", "Scaleway"), locate((*here, "region"))))
    return found
