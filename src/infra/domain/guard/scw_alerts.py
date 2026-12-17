"""The custom alert rules of Audit Trail in the client's organization (plan Z1.2.5q, D1-D9;
ADR-029 P11).

Two alerts must be there before any run, also before the first bootstrap: one on a key issued
by anyone outside the lists of people in ``project.yaml`` (K) and one on every change of the IAM
policies and of the members of groups (P). The owner of the organization creates both in the
console; infra only reads them. ``alert_queries`` renders their queries from ``project.yaml``,
for this check and for the owner's instructions (Z1.4.10), so both have one source.

The rule, for K and P apart: at least one custom alert rule with the expected query is
``enabled``, with one occurrence and a window of ten minutes. No rule with the query is
``GUARD-ALERT-001``, none of them enabled ``-002``, none with the right threshold and window
``-003``. Other alerts of the client change nothing (D4). The query is compared as a text (D5):
a run of spaces, tabs, CR and LF counts as one space, at either end as none, and any other
difference may change the meaning. A missing or ``null`` window is a wrong one, not an answer
outside the model, so another alert of the client without a window blocks nobody.

The check looks for a presence, so it needs no proof that the list is whole: a list cut by
permissions blocks (D8). It sees the rule, not that it fires nor who gets the notification, and
an alert switched off and on between two runs leaves no trace (P11). Both queries look at
operations that succeeded (``status == 200``), so a refused attempt raises no alert.

Only ``ListCustomAlertRules`` is read (D1): a predefined rule has no query, threshold or window.
No value of an answer and no ``user_id`` is in a finding or in ``repr`` (D9).
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import partial
from typing import Final

from infra.domain.guard.scw_identity import ALERT_REGION, HiddenAnswer, alerts_request
from infra.domain.guard.scw_lists import ListPage, ListQuery, list_finding
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.models import ScalewayIdentities

NO_ALERT: Final = "GUARD-ALERT-001"
ALERT_OFF: Final = "GUARD-ALERT-002"
ALERT_LIMITS: Final = "GUARD-ALERT-003"

# The texts of both queries. Once N1 is lifted (part f), a change of one character blocks every
# client until the owner of the organization creates a new alert: it needs a new alert at every
# client and an entry in the release notes (ADR-029 A6).
_KEY_QUERY: Final = 'methodName == "CreateAPIKey" && status == 200'
_NOT_BY: Final = ' && principalId != "{}"'
POLICY_METHODS: Final = (  # ADR-029 P11, in its order
    "CreatePolicy",
    "UpdatePolicy",
    "SetRules",
    "ClonePolicy",
    "DeletePolicy",
    "AddGroupMember",
    "AddGroupMembers",
    "SetGroupMembers",
)
_POLICY_QUERY: Final = f'methodName.matches("^({"|".join(POLICY_METHODS)})$") && status == 200'

OCCURRENCES: Final = 1
WINDOW: Final = "600s"  # the shortest the console takes
_BLANKS: Final = re.compile(r"[ \t\r\n]+")


@dataclass(frozen=True)
class AlertQueries:
    """The query on new API keys (K) and the one on IAM policies and groups (P); never in
    ``repr``, because K names the people."""

    keys: str = field(repr=False)
    policies: str = field(repr=False)


def alert_queries(identities: ScalewayIdentities | None) -> AlertQueries:
    """Both queries, the same for any order of the people and for any ``application_id``.
    Without a person K has no exception, so it only fires more often."""
    people: set[str] = set()
    if identities is not None:
        lists = (identities.operators, identities.apply, identities.bootstrap_admins)
        people = {person.user_id for each in lists for person in each}
    exceptions = "".join(_NOT_BY.format(user_id) for user_id in sorted(people))
    return AlertQueries(_KEY_QUERY + exceptions, _POLICY_QUERY)


class AlertRuleAnswer(HiddenAnswer):
    id: str
    region: str
    status: str  # an unknown one is "not enabled", never an answer outside the model
    query: str
    occurrences: int
    evaluation_window: str | None = None


class AlertRulesPage(ListPage[AlertRuleAnswer]):
    custom_alert_rules: tuple[AlertRuleAnswer, ...] | None  # null is an empty list

    def entries(self) -> tuple[tuple[str, AlertRuleAnswer], ...]:
        return tuple((rule.id, rule) for rule in self.custom_alert_rules or ())


def alerts_query(organization_id: str) -> ListQuery[AlertRuleAnswer]:
    return ListQuery(
        operation="ListCustomAlertRules",
        request=partial(alerts_request, organization_id),
        page=AlertRulesPage,
        belongs=lambda rule: rule.region == ALERT_REGION,  # a rule does not name its organization
        # The lists read before this one take the requests, not the alerts.
        shorten="Delete the projects, the IAM groups and the IAM policies nobody uses.",
    )


def _folded(query: str) -> str:
    return _BLANKS.sub(" ", query).strip(" ")


def _limits(rule: AlertRuleAnswer) -> bool:
    return rule.occurrences == OCCURRENCES and rule.evaluation_window == WINDOW


def _check(alert: str, stale: str, rules: Sequence[AlertRuleAnswer]) -> list[Finding]:
    """The findings on the rules with the expected query of one alert."""
    place = f"in the Scaleway console (Audit Trail, region {ALERT_REGION})"
    create = (
        f"The owner of the organization creates a new one {place} with the query infra renders"
        " from project.yaml, 1 occurrence and a window of 10 minutes, and deletes the old one"
    )
    codes: dict[str, str] = {}
    enabled = [rule for rule in rules if rule.status == "enabled"]
    if not rules:
        codes[NO_ALERT] = (
            f"Audit Trail has no custom alert on {alert} with the query this project needs"
            f" (ADR-029 P11). {create}.{stale}"
        )
    elif not any(map(_limits, enabled)):
        if not enabled:
            codes[ALERT_OFF] = (
                f"The custom alert of Audit Trail on {alert} is not enabled (ADR-029 P11). The"
                f" owner of the organization enables it {place}; just after that, run the command"
                " again."
            )
        good = any(map(_limits, rules))  # none of them enabled here
        if enabled or not good:
            off = " One with the right ones is there, not enabled: enabling it is enough."
            codes[ALERT_LIMITS] = (
                f"The custom alert of Audit Trail on {alert} has another number of occurrences"
                f" than 1 or another window than 10 minutes (ADR-029 P11). {create}: an alert"
                f" cannot be edited.{off if good else ''}"
            )
    return [list_finding("ListCustomAlertRules", code, text) for code, text in codes.items()]


def check_alerts(tenancy: Tenancy, rules: Sequence[AlertRuleAnswer]) -> tuple[Finding, ...]:
    """The rule of P11 for K, then for P, every finding at once, whatever the order of
    ``rules``."""
    expected = alert_queries(tenancy.project.identities.scaleway)
    stale = (
        " Every change of the people in operators, apply or bootstrap_admins needs a new alert,"
        " because an alert cannot be edited."
    )
    keys = [rule for rule in rules if _folded(rule.query) == expected.keys]
    policies = [rule for rule in rules if _folded(rule.query) == expected.policies]
    return (
        *_check("API keys issued by anyone outside project.yaml", stale, keys),
        *_check("changes of IAM policies and groups", "", policies),
    )
