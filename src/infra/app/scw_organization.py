"""The reads of the client's Scaleway organization (plan Z1.2.5b, D2, D6, D7; plan Z1.2.5n,
D6-D8; plan Z1.2.5q; ADR-029 P2, P11, P13, A2a).

``online_org_projects``, ``online_iam_policies`` and ``online_audit_alerts`` are the
``org-projects``, ``iam-policies`` and ``audit-alerts`` phases of ``ScalewayAccountGuard``. They
start only after ``online_key_identity`` found nothing: before that the key could belong to
another organization, and the guard reads nobody else's (invariant 5). Every list of a run
counts its requests to the same ``ReadCounter``.
"""

from collections.abc import Sequence

from infra.domain.guard.scw_alerts import alerts_query, check_alerts
from infra.domain.guard.scw_lists import (
    CompleteList,
    ListQuery,
    PartialList,
    ReadCounter,
    add_page,
)
from infra.domain.guard.scw_organization import check_projects, projects_query
from infra.domain.guard.scw_policies import (
    HeldPolicy,
    RuleAnswer,
    check_policies,
    groups_query,
    held_policies,
    policies_query,
    rules_query,
)
from infra.domain.guard.scw_profile import IsolatedScwProfile
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from infra.ports.scaleway import ScwApi


def read_list[T](
    api: ScwApi, profile: IsolatedScwProfile, counter: ReadCounter, query: ListQuery[T]
) -> CompleteList[T] | Finding:
    """Page after page with the profile's secret until ``add_page`` ends the list or the
    counter is used up; the first finding ends it."""
    read: PartialList[T] = PartialList()
    while True:
        refused = counter.take(query.operation, query.shorten)
        if refused is not None:
            return refused
        step = add_page(read, api.get(query.request(read.next_page), profile.secret_key), query)
        if not isinstance(step, PartialList):
            return step
        read = step


def online_org_projects(
    api: ScwApi, profile: IsolatedScwProfile, tenancy: Tenancy, counter: ReadCounter
) -> tuple[Finding, ...]:
    """The whole list of projects, then the rule of P13 and the anchors."""
    projects = read_list(api, profile, counter, projects_query(profile.organization_id))
    if isinstance(projects, Finding):
        return (projects,)
    return check_projects(profile, tenancy, projects)


def online_iam_policies(
    api: ScwApi,
    profile: IsolatedScwProfile,
    tenancy: Tenancy,
    counter: ReadCounter,
    application_id: str,
) -> tuple[Finding, ...]:
    """The groups, the policies and the rules of the policies that reach someone of
    ``project.yaml``, then the rules of ``scw_policies``. The first finding of a read ends the
    phase: on a part of the policies no rule is judged (W-N13). ``application_id`` is the plan
    application of the key, from the phase before."""
    groups = read_list(api, profile, counter, groups_query(profile.organization_id))
    if isinstance(groups, Finding):
        return (groups,)
    policies = read_list(api, profile, counter, policies_query(profile.organization_id))
    if isinstance(policies, Finding):
        return (policies,)
    held = held_policies(tenancy, groups.objects, policies.objects)
    if isinstance(held, Finding):
        return (held,)
    read: dict[HeldPolicy, Sequence[RuleAnswer]] = {}
    for one in held:
        rules = read_list(api, profile, counter, rules_query(one.policy.id))
        if isinstance(rules, Finding):
            return (rules,)
        read[one] = rules.objects
    return check_policies(profile, tenancy, application_id, read)


def online_audit_alerts(
    api: ScwApi, profile: IsolatedScwProfile, tenancy: Tenancy, counter: ReadCounter
) -> tuple[Finding, ...]:
    """The whole list of the custom alert rules of Audit Trail, then the rule of P11."""
    alerts = read_list(api, profile, counter, alerts_query(profile.organization_id))
    if isinstance(alerts, Finding):
        return (alerts,)
    return check_alerts(tenancy, alerts.objects)
