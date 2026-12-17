"""The projects of the client's Scaleway organization (plan Z1.2.5b, D2, D8, D12; W-B3, W-B9,
W-B10; ADR-029 P13).

The rules on a complete list, read through ``online_org_projects`` from the stand-in API;
how the pages make a list is in test_scw_lists.py.
"""

import pytest

from infra.app.scw_organization import online_org_projects
from infra.domain.guard.scw_identity import MAX_ORGANIZATION_READS, PAGE_SIZE, ScwResponse
from infra.domain.guard.scw_lists import PartialList, ReadCounter, add_page
from infra.domain.guard.scw_organization import ProjectsPage, projects_query
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from scw_guard_fixtures import (
    ORGANIZATION,
    OTHER_PROJECT,
    PROJECT,
    PROJECT_NAME,
    PROJECTS,
    SECRET_KEY,
    TOOL_PROFILE_OF_PLAN,
    ScwApiStub,
    answer,
    projects_body,
    scw_tenancy,
)

OTHER_ORGANIZATION = "0a000000-0000-4000-8000-000000000002"
FOREIGN = [f"0b000000-0000-4000-8000-{number:012x}" for number in range(16, 7000)]


def check(*pages: ScwResponse, tenancy: Tenancy | None = None) -> tuple[Finding, ...]:
    api, counter = ScwApiStub(projects=pages), ReadCounter()
    found = online_org_projects(api, TOOL_PROFILE_OF_PLAN, tenancy or scw_tenancy(), counter)
    assert len(api.calls) == counter.used == len(pages)
    assert set(api.secrets) == {SECRET_KEY}
    for finding in found:  # W-B9: nothing of an answer, the location included
        text = finding.model_dump_json() + repr(finding)
        assert not [one for one in (PROJECT_NAME, *PROJECTS, *FOREIGN[:3]) if one in text]
        assert finding.location is not None
        assert finding.location.field == "scaleway-api ListProjects"
    return found


def codes(found: tuple[Finding, ...]) -> list[str]:
    return [finding.code for finding in found]


def listed(*entries: tuple[str, tuple[str, ...]]) -> Tenancy:
    """``client.yaml`` with these organizations (model_copy skips the validation)."""
    tenancy = scw_tenancy()
    scaleway = tenancy.client.clouds.scaleway
    assert scaleway is not None
    organizations = tuple(
        scaleway.organizations[0].model_copy(update={"organization_id": one, "projects": projects})
        for one, projects in entries
    )
    clouds = tenancy.client.clouds.model_copy(
        update={"scaleway": scaleway.model_copy(update={"organizations": organizations})}
    )
    client = tenancy.client.model_copy(update={"clouds": clouds})
    return Tenancy(client, tenancy.project, tenancy.project_dir)


@pytest.mark.parametrize(
    "ids",
    [
        pytest.param(PROJECTS, id="every-project-of-client-yaml"),
        pytest.param((ORGANIZATION, PROJECT), id="a-listed-project-not-created-yet"),  # C3
    ],
)
def test_the_default_project_and_those_of_client_yaml_pass(ids: tuple[str, ...]) -> None:
    assert check(answer(projects_body(ids))) == ()


@pytest.mark.parametrize("count", [1, 2])
def test_a_project_outside_client_yaml_blocks_with_the_number_only(count: int) -> None:
    (finding,) = check(answer(projects_body([*PROJECTS, *FOREIGN[:count]])))
    assert (finding.code, finding.severity) == ("GUARD-ORG-001", "blocked")
    assert f"has {count} project(s)" in finding.message
    # W-B10: the advice is client.yaml or deletion, never another organization.
    assert "client.yaml" in finding.message and "delete" in finding.message
    assert "another organization" not in finding.message and "move" not in finding.message


def test_a_foreign_project_on_the_second_page_blocks() -> None:
    first = projects_body(PROJECTS, 4)
    assert codes(check(answer(first), answer(projects_body(FOREIGN[:1], 4)))) == ["GUARD-ORG-001"]


@pytest.mark.parametrize(
    ("tenancy", "count"),
    [
        pytest.param(
            listed((ORGANIZATION, (PROJECT,)), (OTHER_ORGANIZATION, (OTHER_PROJECT,))),
            1,
            id="listed-under-another-organization",
        ),
        pytest.param(listed((OTHER_ORGANIZATION, (PROJECT, OTHER_PROJECT))), 2, id="no-entry"),
    ],
)
def test_only_the_entry_of_this_organization_allows(tenancy: Tenancy, count: int) -> None:
    (finding,) = check(answer(projects_body()), tenancy=tenancy)
    assert finding.code == "GUARD-ORG-001"
    assert f"has {count} project(s)" in finding.message


@pytest.mark.parametrize(
    ("ids", "expected"),
    [
        pytest.param((PROJECT, OTHER_PROJECT), ["GUARD-API-006"], id="no-default-project"),
        pytest.param((ORGANIZATION, OTHER_PROJECT), ["GUARD-API-006"], id="no-environment-project"),
        pytest.param((), ["GUARD-API-006"], id="empty"),
        pytest.param((PROJECT, FOREIGN[0]), ["GUARD-ORG-001", "GUARD-API-006"], id="both"),
    ],
)
def test_a_list_without_an_anchor_is_only_a_part(ids: tuple[str, ...], expected: list[str]) -> None:
    found = check(answer(projects_body(ids)))
    assert codes(found) == expected
    assert found[-1].severity == "blocked"
    assert "only a part of the organization" in found[-1].message


def test_a_project_of_another_organization_is_no_answer_to_the_question() -> None:
    # D12: api-003, not "add it to client.yaml".
    found = check(answer(projects_body(organization=OTHER_ORGANIZATION)))
    assert codes(found) == ["GUARD-API-003"]


def test_the_reads_stop_at_the_limit() -> None:
    # W-B5, W-N1: the 61st request never leaves; the stand-in would have an answer for it.
    total = PAGE_SIZE * MAX_ORGANIZATION_READS + 1
    pages = [
        answer(projects_body(FOREIGN[start : start + PAGE_SIZE], total))
        for start in range(0, total, PAGE_SIZE)
    ]
    api = ScwApiStub(projects=pages)
    found = online_org_projects(api, TOOL_PROFILE_OF_PLAN, scw_tenancy(), ReadCounter())
    assert (len(pages), len(api.calls), codes(found)) == (61, 60, ["GUARD-API-005"])
    assert "Delete the projects nobody uses." in found[0].message


def test_no_value_of_an_answer_is_in_repr() -> None:
    # W-B9: the models, a list that goes on and a complete one.
    body = projects_body([*PROJECTS, FOREIGN[0]])
    query = projects_query(ORGANIZATION)
    shown = [
        ProjectsPage.model_validate_json(body),
        *ProjectsPage.model_validate_json(body).projects,
        add_page(PartialList(), answer(body), query),
        add_page(PartialList(), answer(projects_body(total=9)), query),
    ]
    for value in (PROJECT_NAME, *PROJECTS, FOREIGN[0]):
        assert value not in repr(shown)
