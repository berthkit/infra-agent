"""The reads of the client's Scaleway organization (plan Z1.2.5b, D2, D6, D7; plan Z1.2.5p,
D5-D7; plan Z1.2.5n, D6-D8; plan Z1.2.5q; ADR-029 P1-P3, P11, P13, A1, A2a).

``online_org_projects``, ``online_iam_keys_users``, ``online_iam_policies`` and
``online_audit_alerts`` are the ``org-projects``, ``iam-keys-users``, ``iam-policies`` and
``audit-alerts`` phases of ``ScalewayAccountGuard``. They start only after
``online_key_identity`` found nothing: before that the key could belong to another organization,
and the guard reads nobody else's (invariant 5). Every request of them counts to the same
``ReadCounter``.
"""

from collections.abc import Sequence

from infra.domain.guard.scw_alerts import alerts_query, check_alerts
from infra.domain.guard.scw_identity import user_request
from infra.domain.guard.scw_keys import (
    SHORTEN_KEYS,
    KeysCheck,
    applications_query,
    check_applications,
    check_keys,
    check_user,
    keys_query,
    no_application,
    people,
)
from infra.domain.guard.scw_lists import (
    CompleteList,
    ListQuery,
    PartialList,
    ReadCounter,
    add_page,
    ends_reads,
)
from infra.domain.guard.scw_organization import check_projects, projects_query
from infra.domain.guard.scw_policies import (
    HeldPolicy,
    Holder,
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
    counter is used up; the first finding ends it. A whole list leaves its ``Date`` in the
    counter."""
    read: PartialList[T] = PartialList()
    while True:
        refused = counter.take(query.operation, query.shorten)
        if refused is not None:
            return refused
        step = add_page(read, api.get(query.request(read.next_page), profile.secret_key), query)
        if isinstance(step, CompleteList):
            counter.last_date_ns = step.date_ns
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


def online_iam_keys_users(
    api: ScwApi,
    profile: IsolatedScwProfile,
    tenancy: Tenancy,
    counter: ReadCounter,
    reader: Holder,
) -> KeysCheck:
    """The keys, the applications and every person of ``project.yaml``. A finding of one read
    leaves the others, unless it ends the reads (D6). ``reader`` holds the key, from the phase
    before."""
    keys = read_list(api, profile, counter, keys_query(profile.organization_id))
    if isinstance(keys, Finding):
        checked = KeysCheck((keys,), None)
    else:
        checked = check_keys(profile, tenancy, reader, keys)
    found = checked.findings
    if ends_reads(found):
        return checked
    listed = read_list(api, profile, counter, applications_query(profile.organization_id))
    if isinstance(listed, Finding):
        found += (listed,)
    else:
        found += check_applications(tenancy, reader, listed)
    for person in people(tenancy):
        if ends_reads(found):
            break
        answer = counter.take("GetUser", SHORTEN_KEYS)
        if answer is None:
            request = user_request(person.identifier)
            found += check_user(
                profile.organization_id, person, api.get(request, profile.secret_key)
            )
        else:
            found += (answer,)
    nobody = no_application(checked.active, listed)
    return KeysCheck(tuple(dict.fromkeys(found)), checked.active, nobody)


def online_iam_policies(
    api: ScwApi,
    profile: IsolatedScwProfile,
    tenancy: Tenancy,
    counter: ReadCounter,
    reader: Holder,
) -> tuple[Finding, ...]:
    """The groups, the policies and the rules of the policies that reach someone of
    ``project.yaml``, then the rules of ``scw_policies``. The first finding of a read ends the
    phase: on a part of the policies no rule is judged (W-N13). ``reader`` holds the key."""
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
    return check_policies(profile, tenancy, reader, read)


def online_audit_alerts(
    api: ScwApi, profile: IsolatedScwProfile, tenancy: Tenancy, counter: ReadCounter
) -> tuple[Finding, ...]:
    """The whole list of the custom alert rules of Audit Trail, then the rule of P11."""
    alerts = read_list(api, profile, counter, alerts_query(profile.organization_id))
    if isinstance(alerts, Finding):
        return (alerts,)
    return check_alerts(tenancy, alerts.objects)
