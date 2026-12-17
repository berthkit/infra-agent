"""The projects of the client's Scaleway organization (plan Z1.2.5b, D2, D8, D12; ADR-029
P13).

An organization belongs to one client, so every project in it is in ``client.yaml``
(``clouds.scaleway.organizations[].projects`` of this organization) or is the default project,
whose ``id`` equals the organization's and which nobody can delete. Another one is
``GUARD-ORG-001``, with their number only: the name and the identifier come from another
party's answer (W-B9). No entry of the organization in ``client.yaml`` allows no project.

Two anchors must be on the complete list, else ``GUARD-API-006``: the default project and the
project of the environment, which the phase before this one read by its identifier. Without
them the key sees only a part of the organization and "nothing foreign" would prove nothing.
They do not prove that the key sees all of it: ``scw_policies`` does, by the permission sets
of the plan application, on assumption 1, not measured yet.
"""

from functools import partial
from typing import Final

from pydantic import Field

from infra.domain.guard.scw_identity import ProjectAnswer, list_request
from infra.domain.guard.scw_lists import (
    LIST_PARTIAL,
    CompleteList,
    ListPage,
    ListQuery,
    list_finding,
)
from infra.domain.guard.scw_profile import IsolatedScwProfile
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy

FOREIGN_PROJECT: Final = "GUARD-ORG-001"


class ProjectsPage(ListPage[ProjectAnswer]):
    projects: tuple[ProjectAnswer, ...] = Field(repr=False)

    def entries(self) -> tuple[tuple[str, ProjectAnswer], ...]:
        return tuple((project.id, project) for project in self.projects)


def projects_query(organization_id: str) -> ListQuery[ProjectAnswer]:
    return ListQuery(
        operation="ListProjects",
        request=partial(list_request, "ListProjects", organization_id),
        page=ProjectsPage,
        belongs=lambda project: project.organization_id == organization_id,
        shorten="Delete the projects nobody uses.",
    )


def _allowed(organization_id: str, tenancy: Tenancy) -> frozenset[str]:
    scaleway = tenancy.client.clouds.scaleway
    entries = () if scaleway is None else scaleway.organizations
    listed = (entry.projects for entry in entries if entry.organization_id == organization_id)
    return frozenset({organization_id}.union(*listed))


def check_projects(
    profile: IsolatedScwProfile, tenancy: Tenancy, projects: CompleteList[ProjectAnswer]
) -> tuple[Finding, ...]:
    """The rule of P13 and the anchors, both findings at once. The organization and the
    project come from ``project.yaml`` through ``profile``, never from an answer."""
    found: list[Finding] = []
    seen = {project.id for project in projects.objects}
    foreign = len(seen - _allowed(profile.organization_id, tenancy))
    if foreign:
        message = (
            f"The Scaleway organization has {foreign} project(s) that are neither its default"
            " project nor in clouds.scaleway.organizations of client.yaml; an organization"
            " belongs to one client (ADR-029 P13). Compare the project list in the Scaleway"
            " console with client.yaml: add a project of this client there, delete any other."
        )
        found.append(list_finding("ListProjects", FOREIGN_PROJECT, message))
    if not {profile.organization_id, profile.project_id} <= seen:
        message = (
            "The list of projects has no default project of the organization or no project of"
            " this environment, so the key of the profile sees only a part of the"
            " organization. The second rule of the plan application's policy must cover the"
            " whole organization (ADR-029 A2a); fix it with the bootstrap."
        )
        found.append(list_finding("ListProjects", LIST_PARTIAL, message))
    return tuple(found)
