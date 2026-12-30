"""The reads of the events of Audit Trail in the client's organization (plan Z1.2.5c, D1-D6;
ADR-029 A1).

``read_events`` is for every check of events (parts c, v and t): it knows no rule, no point of
reference in the decision log and no code of a used-up budget. It starts only after the key of the
profile was checked, like the lists of ``scw_organization``.
"""

from collections.abc import Sequence

from infra.domain.guard.scw_events import (
    EventAnswer,
    EventBudget,
    EventPages,
    EventsRead,
    EventWindow,
    add_events_page,
)
from infra.domain.guard.scw_identity import EventMethod, events_request
from infra.domain.guard.scw_profile import IsolatedScwProfile
from infra.domain.results import Finding
from infra.ports.scaleway import ScwApi


def read_events(
    api: ScwApi,
    profile: IsolatedScwProfile,
    methods: Sequence[EventMethod],
    window: EventWindow,
    budget: EventBudget,
) -> EventsRead:
    """The events of every method in ``window``, one list after another, because the API filters
    by one name. The first finding or a used-up budget ends the reading and leaves the events read
    so far (D5). ``read_after_ns`` is the latest of the borders of the methods, the end of the
    window for a method not read at all; part c sets this rule without a caller that has two
    methods, so part v may change it (WA5)."""
    events: list[EventAnswer] = []
    borders, dates = [window.after_ns], list[int]()
    failed: Finding | None = None
    over_budget = False
    for method in methods:
        pages = EventPages(window)
        while not (pages.ended or failed or over_budget):
            if not budget.take():
                over_budget = True
                break
            request = events_request(
                profile.organization_id, method, window.after_ns, window.before_ns, pages.token
            )
            answer = api.get(request, profile.secret_key)
            step = add_events_page(pages, answer, profile.organization_id, method)
            if isinstance(step, Finding):
                failed = step
            else:
                pages = step
        events.extend(pages.events)
        borders.append(pages.read_after_ns)
        dates += [] if pages.date_ns is None else [pages.date_ns]
    return EventsRead(
        events=tuple(sorted(events, key=lambda one: (one.recorded_ns, one.id))),
        date_ns=dates[0] if dates else None,
        read_after_ns=max(borders),
        failed=failed,
        over_budget=over_budget,
    )
