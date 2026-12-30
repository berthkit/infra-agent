"""``read_events``: which requests leave, when the reading ends and what is left of it (plan
Z1.2.5c, D3-D5; WA5, WA6, W3, W4). The rules of one page are in tests/guard/test_scw_events.py."""

import re
from collections.abc import Callable
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

import infra
from infra.app.scw_events import read_events
from infra.domain.guard import scw_identity
from infra.domain.guard.scw_events import EventBudget, EventsRead, events_window
from infra.domain.guard.scw_identity import (
    ScwRequest,
    ScwResponse,
    http_date_ns,
    rfc3339_ns,
    transport_finding,
)
from infra.domain.results import Finding
from scw_guard_fixtures import (
    ADMIN,
    DATE,
    EVENT_MARK,
    SECRET_KEY,
    TOKEN_MARK,
    TOOL_PROFILE_OF_PLAN,
    answer,
    event,
    events_page,
)

LATER = "Fri, 11 Dec 2026 10:06:00 GMT"
BEFORE = http_date_ns(DATE)
assert BEFORE is not None
WINDOW = events_window(BEFORE)
Reply = Callable[[str, int], ScwResponse | Finding]


class Events:
    """``ScwApi`` that answers with ``reply`` of the method and of the number in the token."""

    def __init__(self, reply: Reply) -> None:
        self.reply = reply
        self.asked: list[tuple[str, int]] = []

    def get(self, request: ScwRequest, secret: str) -> ScwResponse | Finding:
        assert (request.operation, secret) == ("ListEvents", SECRET_KEY)
        query = parse_qs(urlsplit(request.path).query)
        token = query.get("page_token", [f"{TOKEN_MARK}0"])[0].removeprefix(TOKEN_MARK)
        self.asked.append((query["method_name"][0], int(token)))
        return self.reply(*self.asked[-1])


def paged(last: int) -> Reply:
    """Pages 0 to ``last`` of one event each."""

    def reply(method: str, number: int) -> ScwResponse:
        token = f"{TOKEN_MARK}{number + 1}" if number < last else None
        return events_page([event(number, method_name=method)], token)

    return reply


def read(api: Events, limit: int = 20, *methods: str) -> EventsRead:
    names = methods or ("CreateAPIKey",)
    result = read_events(api, TOOL_PROFILE_OF_PLAN, names, WINDOW, EventBudget(limit))  # type: ignore[arg-type]
    assert not [mark for mark in (EVENT_MARK, "marker", ADMIN, "01a20000") if mark in repr(result)]
    return result


def recorded(number: int) -> int | None:
    return rfc3339_ns(event(number)["recorded_at"])


def test_a_whole_list_is_complete_and_sorted_by_its_moments() -> None:
    api = Events(paged(2))
    result = read(api)
    assert api.asked == [("CreateAPIKey", number) for number in range(3)]
    assert [one.recorded_ns for one in result.events] == [recorded(n) for n in (2, 1, 0)]
    assert (result.complete, result.read_after_ns) == (True, WINDOW.after_ns)


def test_events_of_one_moment_are_sorted_by_their_id() -> None:
    same = [event(n, recorded_at=event(9)["recorded_at"]) for n in (3, 1, 2)]
    result = read(Events(lambda *_: events_page(same)))
    assert [one.id[-1] for one in result.events] == ["1", "2", "3"]


def test_the_date_is_that_of_the_first_answer() -> None:
    def reply(method: str, number: int) -> ScwResponse:
        given = paged(1)(method, number)
        assert isinstance(given, ScwResponse)
        return answer(given.body, dates=(LATER if number else DATE,))

    assert read(Events(reply)).date_ns == BEFORE != http_date_ns(LATER)


@pytest.mark.parametrize(("last", "over"), [(19, False), (20, True), (500, True)])
def test_the_request_after_the_budget_does_not_leave(last: int, over: bool) -> None:
    api = Events(paged(last))
    result = read(api)
    assert (len(api.asked), len(result.events)) == (20, 20)
    assert (result.over_budget, result.complete, result.failed) == (over, not over, None)
    assert result.read_after_ns == (recorded(19) if over else WINDOW.after_ns)


@pytest.mark.parametrize("failed", [0, 2])
@pytest.mark.parametrize(
    ("stop", "code"),
    [
        (transport_finding("ListEvents"), "GUARD-API-001"),
        (answer(b"", 401), "GUARD-API-004"),
        (answer(b"{}"), "GUARD-API-003"),
    ],
)
def test_a_finding_ends_the_reading_and_leaves_the_pages_before_it(
    failed: int, stop: ScwResponse | Finding, code: str
) -> None:
    api = Events(lambda method, number: stop if number == failed else paged(9)(method, number))
    result = read(api)
    assert (len(api.asked), len(result.events)) == (failed + 1, failed)
    assert result.failed is not None
    assert (result.failed.code, result.complete, result.over_budget) == (code, False, False)
    assert result.read_after_ns == (recorded(failed - 1) if failed else WINDOW.before_ns)
    assert result.date_ns == (BEFORE if failed else None)


@pytest.mark.parametrize(
    ("limit", "asked", "border"),
    [
        (5, 5, WINDOW.after_ns),
        (4, 4, recorded(0)),  # one page of the second method
        (3, 3, WINDOW.before_ns),  # none of it
        (1, 1, WINDOW.before_ns),
    ],
)
def test_two_methods_share_the_budget_and_the_latest_border(
    monkeypatch: pytest.MonkeyPatch, limit: int, asked: int, border: int
) -> None:
    # No caller of part c has two; the second name is put into the closed list here only.
    prefix, form = scw_identity._PATHS["ListEvents"]
    both = re.compile(form.pattern.replace("CreateAPIKey", "CreateAPIKey|CommitLogin"))
    monkeypatch.setitem(scw_identity._PATHS, "ListEvents", (prefix, both))

    def reply(method: str, number: int) -> ScwResponse:
        first = method == "CreateAPIKey"
        given = paged(2 if first else 1)(method, number)
        assert isinstance(given, ScwResponse)
        return answer(given.body, dates=(DATE if first else LATER,))

    api = Events(reply)
    result = read(api, limit, "CreateAPIKey", "CommitLogin")
    order = [("CreateAPIKey", 0), ("CreateAPIKey", 1), ("CreateAPIKey", 2)]
    assert api.asked == [*order, ("CommitLogin", 0), ("CommitLogin", 1)][:asked]
    assert (result.read_after_ns, result.over_budget) == (border, limit < 5)
    assert (len(result.events), result.date_ns) == (asked, BEFORE)


def test_a_read_of_no_method_is_refused() -> None:
    # It would be "complete" without a single request.
    with pytest.raises(ValueError, match="no method"):
        read_events(Events(paged(0)), TOOL_PROFILE_OF_PLAN, (), WINDOW, EventBudget(20))


CLOCK = re.compile(r"\b(?:(?:import time|from time|datetime|monotonic)\b|now\()")


def test_no_clock_of_the_machine_is_read() -> None:
    # WA6, D3: domain/ has its own contract; app/ has none, so the text of the module is searched.
    root = Path(infra.__file__).parent
    for name in (
        "app/scw_events.py",
        "domain/guard/scw_events.py",
        "domain/guard/scw_creations.py",
    ):
        text = (root / name).read_text(encoding="utf-8")
        assert CLOCK.search(text) is None
    for text in ("import time", "from time import time", "clock.now()", "now(tz)", "datetime.x"):
        assert CLOCK.search(text) is not None
