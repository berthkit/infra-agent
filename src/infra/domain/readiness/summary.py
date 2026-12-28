"""The first page of a readiness report, computed from its file (plan Z2.7b.2a, part d).

Nothing here is in the file, and nothing is added to it: the summary only counts. The verdict
stands in one object with the numbers that limit it, so no caller gets it alone (condition
22). A sum never says more than its rows: a missing amount is counted, never zero, and there
is no difference between the two sides (condition 34).
"""

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Final, Literal, get_args

from infra.domain.readiness import models as m
from infra.domain.readiness import values as v
from infra.domain.readiness.switches import Verdict, switch_rows, verdict

TotalState = Literal["complete", "partial", "unknown"]


@dataclass(frozen=True)
class Sum:
    amount: Decimal
    currency: str
    period: v.Period | None  # None: a cost that comes once


@dataclass(frozen=True)
class Total:
    """The known amounts of one side, added for each currency and period on its own."""

    state: TotalState
    sums: tuple[Sum, ...]
    unknown: int  # rows with an unknown amount
    missing: int  # resources of the inventory without a row
    reason: v.Reason | None  # why the whole side was not assessed


@dataclass(frozen=True)
class Summary:
    verdict: Verdict
    # Rows of inventory.items with and without a rating of the chosen option.
    rated: int
    not_rated: int
    ratings: Mapping[v.Rating, int]
    outside: int  # rows that infra cannot deploy and does not plan to
    # Resources, counted with ``count``; the second number is that of inventory.unassessed.
    resources: int
    unassessed_resources: int
    blockers: tuple[m.Gap, ...]
    decisions: tuple[m.Gap, ...]  # gaps with the severity blocker or redesign
    to_confirm: tuple[tuple[str, v.Parameter], ...]  # protections that nobody assessed
    protection_not_applicable: int  # rows of mapping with such a protection, one or more
    parameters_not_assessed: int  # rows without parameters, although they have an equivalent
    # Open rows of settings (SwitchRow.is_open).
    switches_unread: int
    switches_without_effect: int  # nobody assessed what the customer loses
    switches_not_assessed: int  # nobody knows the state at the target
    switches_blocking_condition: int  # a condition would make the setting block the exit
    not_compared: int  # resources without a table of settings
    conditions_unknown: int  # rows of the conditions of the chosen options
    conditions_not_met: int
    critical: int
    critical_without_test: int  # critical rows that no row of testPlan has
    tested: bool
    tested_items: int  # rows in the scope of a test with the result verified
    source: Total
    target: Total
    one_off: Total
    duration: m.Duration | m.NotAssessed
    remains_in_aws: int | None  # None: not assessed


def _rating(row: m.Mapping | None) -> v.Rating | None:
    if row is None or isinstance(row.equivalent, m.NotAssessed):
        return None
    return row.equivalent.value


type _Cost = m.Monthly | m.KnownAmount | m.UnknownAmount


def _total(costs: Iterable[_Cost], missing: int = 0, reason: v.Reason | None = None) -> Total:
    sums: dict[tuple[str, v.Period | None], Decimal] = {}
    unknown = 0
    for cost in costs:
        if isinstance(cost, m.UnknownAmount):
            unknown += 1
            continue
        key = (cost.currency, cost.period if isinstance(cost, m.Monthly) else None)
        sums[key] = sums.get(key, Decimal(0)) + Decimal(cost.amount)
    state: TotalState = "complete"
    if unknown or missing or reason is not None or len(sums) > 1:
        state = "partial" if sums else "unknown"
    ordered = sorted(sums.items(), key=lambda entry: (entry[0][0], entry[0][1] or ""))
    return Total(state, tuple(Sum(x, *key) for key, x in ordered), unknown, missing, reason)


def _source(report: m.Readiness) -> Total:
    side = report.cost.source
    if isinstance(side, m.NotAssessed):
        return _total((), reason=side.reason)
    items = {row.item for row in side.rows}
    services = {row.aws_service for row in side.rows}
    missing = [
        item
        for item in report.inventory.items
        if item.id not in items and item.aws_service not in services
    ]
    return _total((row.monthly for row in side.rows), len(missing))


def _target(report: m.Readiness) -> Total:
    side = report.cost.target
    if isinstance(side, m.NotAssessed):
        return _total((), reason=side.reason)
    items = {row.item for row in side.rows}
    missing = [item for item in report.inventory.items if item.id not in items]
    return _total((row.monthly for row in side.rows), len(missing))


def _one_off(report: m.Readiness) -> Total:
    side = report.cost.one_off
    if isinstance(side, m.NotAssessed):
        return _total((), reason=side.reason)
    return _total(row.cost for row in side.rows)


RATINGS: Final[tuple[v.Rating, ...]] = get_args(v.Rating)


def summarize(report: m.Readiness) -> Summary:
    """The summary of a report that ``check_readiness`` gave, so its rules hold."""
    items = report.inventory.items
    by_item = {row.item: row for row in report.mapping}
    ratings = [_rating(by_item.get(item.id)) for item in items]
    counts = Counter(ratings)
    protections = [
        (row.item, one.parameter, one.state)
        for row in report.mapping
        if isinstance(row.parameters, m.ParameterRows)
        for one in row.parameters.rows
        if one.parameter in v.PROTECTIVE
    ]
    critical = {item.id for item in items if item.critical_function.value == "yes"}
    plans = report.test_plan.rows if isinstance(report.test_plan, m.Rows) else ()
    planned = {item for plan in plans for item in plan.items}
    verified = [test for test in report.evidence.tests if test.result == "verified"]
    unassessed = sum(row.count for row in report.inventory.unassessed)
    settings = [row for row in switch_rows(report) if row.is_open]
    met = Counter(one.met for row in report.mapping for one in row.conditions)
    plan, remains = report.exit_plan, report.data_and_state.remains_in_aws
    return Summary(
        verdict=verdict(report, ratings),
        rated=len(items) - counts[None],
        not_rated=counts[None],
        ratings={rating: counts[rating] for rating in RATINGS},
        outside=sum(row.supported.status == "outside" for row in report.mapping),
        resources=sum(item.count for item in items) + unassessed,
        unassessed_resources=unassessed,
        blockers=tuple(gap for gap in report.gaps if gap.severity == "blocker"),
        decisions=tuple(gap for gap in report.gaps if gap.severity != "accept"),
        to_confirm=tuple(
            (item, one) for item, one, state in protections if state == "not-assessed"
        ),
        protection_not_applicable=len(
            {item for item, _, state in protections if state == "not-applicable"}
        ),
        parameters_not_assessed=sum(
            isinstance(row.parameters, m.NotAssessed) and _rating(row) != "none"
            for row in report.mapping
        ),
        switches_unread=sum(row.use.used == "unknown" for row in settings),
        switches_without_effect=sum(row.effect is None for row in settings),
        switches_not_assessed=sum(
            row.fact is None or row.fact.state == "not-assessed" for row in settings
        ),
        switches_blocking_condition=sum(
            row.effect is not None and row.effect.blocks_when is not None for row in settings
        ),
        not_compared=sum(isinstance(row.switches, m.NotCompared) for row in report.mapping),
        conditions_unknown=met["unknown"],
        conditions_not_met=met["no"],
        critical=len(critical),
        critical_without_test=len(critical - planned),
        tested=report.evidence.tested,
        tested_items=len({item for test in verified for item in test.scope}),
        source=_source(report),
        target=_target(report),
        one_off=_one_off(report),
        duration=plan.duration if isinstance(plan, m.ExitPlan) else plan,
        remains_in_aws=len(remains.rows) if isinstance(remains, m.Rows) else None,
    )
