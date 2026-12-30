"""The pages of the events of Audit Trail and when they are whole (plan Z1.2.5c, D1-D3, D6; W1-W4).

Every reason that makes a page no page of the list, with a hit and a miss, on answers in the form
of the SDK; who sends the requests is in tests/app/test_scw_read_events.py. Everything is synthetic.
"""

import json
from collections.abc import Sequence
from typing import Any

import pytest
from pydantic import BaseModel

from infra.domain.guard.scw_events import (
    EventAnswer,
    EventPages,
    EventWindow,
    add_events_page,
    events_window,
)
from infra.domain.guard.scw_identity import (
    ScwResponse,
    http_date_ns,
    rfc3339_ns,
    transport_finding,
)
from infra.domain.results import Finding
from scw_guard_fixtures import (
    ADMIN,
    APPLICATION,
    DATE,
    EVENT_MARK,
    ORGANIZATION,
    OTHER_APPLICATION,
    TOKEN_MARK,
    USER,
    access_key,
    answer,
    event,
    events_page,
)

NS = 1_000_000_000


def moment(text: str) -> int:
    found = rfc3339_ns(text)
    assert found is not None
    return found


BEFORE = moment("2026-12-11T10:05:00Z")
WINDOW = events_window(BEFORE)
EventsStep = EventPages | Finding


def read(*answers: ScwResponse | Finding, window: EventWindow = WINDOW) -> EventsStep:
    """Every answer in turn; nothing may be left after the list ended."""
    step: EventsStep = EventPages(window)
    for each in answers:
        assert isinstance(step, EventPages) and not step.ended, "an answer after the end"
        step = add_events_page(step, each, ORGANIZATION, "CreateAPIKey")
        # W3, W4: neither the token nor a text of an event, from a good page or a bad one.
        said = repr(step) + (step.model_dump_json() if isinstance(step, Finding) else "")
        assert not [m for m in (EVENT_MARK, "marker", ADMIN, access_key(1)) if m in said]
    return step


def code(step: EventsStep) -> str:
    assert isinstance(step, Finding)
    assert step.location is not None and step.location.field == "scaleway-api ListEvents"
    return step.code


def one(**changes: object) -> EventAnswer:
    """The event of a page with one, which must be a page of the list."""
    step = read(events_page([event(1, **changes)]))
    assert isinstance(step, EventPages) and step.ended
    (found,) = step.events
    return found


def test_the_window_is_90_days_that_end_at_the_date_of_the_lists() -> None:
    # D3: both ends come from ``Date`` of an answer; no clock of the machine is read.
    assert http_date_ns(DATE) == BEFORE
    assert EventWindow(moment("2026-09-12T10:05:00Z"), BEFORE) == WINDOW


# --- whole lists --------------------------------------------------------------------------------


@pytest.mark.parametrize("token", [None, ""], ids=["null", "empty"])
def test_a_page_with_an_empty_token_ends_the_list(token: object) -> None:
    step = read(events_page([event(1), event(2)], token))
    assert isinstance(step, EventPages)
    assert (step.ended, step.read_after_ns, step.date_ns) == (True, WINDOW.after_ns, BEFORE)
    assert [each.id[-1] for each in step.events] == ["1", "2"]
    nothing = read(events_page([], token))
    assert isinstance(nothing, EventPages) and (nothing.ended, nothing.events) == (True, ())


def test_an_event_is_read_with_the_fields_that_decide() -> None:
    found = one()
    assert (found.id, found.method) == (f"01a20000-0000-7000-8000-{1:012x}", "CreateAPIKey")
    assert found.recorded_ns == moment("2026-12-11T09:59:58.5Z")
    assert (found.status, found.caller) == (200, ADMIN)
    assert found.resources == (("iam_api_key", access_key(1)),)
    assert found.bearer == ("application", APPLICATION)
    assert ADMIN not in repr(found)
    assert EVENT_MARK not in repr(vars(found))  # W4: nothing else of the event is kept


def test_until_the_end_only_the_part_after_the_last_event_was_read() -> None:
    assert EventPages(WINDOW).read_after_ns == BEFORE
    step = read(events_page([event(1), event(2)], TOKEN_MARK))
    assert isinstance(step, EventPages)
    assert (step.ended, step.token) == (False, TOKEN_MARK)
    assert step.read_after_ns == moment("2026-12-11T09:59:57.5Z")


@pytest.mark.parametrize("sizes", [[100], [60, 40], [1, 19, 40, 39, 1], [99, 1, 0]])
def test_the_split_into_pages_changes_nothing(sizes: Sequence[int]) -> None:
    # Two events of the same moment stand on every border of pages.
    events = [event(n, recorded_at=event(n // 2)["recorded_at"]) for n in range(100)]
    pages, start = [], 0
    for number, size in enumerate(sizes, start=1):
        token = f"{TOKEN_MARK}{number}" if number < len(sizes) else None
        pages.append(events_page(events[start : start + size], token))
        start += size
    if sizes[-1] == 0:  # the last page may be empty, no other one
        pages[-1] = events_page([], None)
    step = read(*pages)
    assert isinstance(step, EventPages)
    whole = read(events_page(events))
    assert isinstance(whole, EventPages)
    assert [vars(each) for each in step.events] == [vars(each) for each in whole.events]
    assert (step.ended, step.read_after_ns) == (True, WINDOW.after_ns)


def test_the_ends_of_the_window_belong_to_it() -> None:
    edges = [event(1, recorded_at="2026-12-11T10:05:00Z")]
    edges.append(event(2, recorded_at="2026-09-12T12:05:00+02:00"))
    step = read(events_page(edges))
    assert isinstance(step, EventPages) and len(step.events) == 2


# --- answers that are no page of the list (D1, D2, D6) -------------------------------------------

FIRST = events_page([event(1), event(2)], f"{TOKEN_MARK}1")
NO_PAGES = [
    pytest.param(events_page([event(3)], ...), id="no-token-field"),  # D1: not the same as null
    *(
        pytest.param(events_page([event(3)], token), id=f"token-{name}")
        for name, token in (
            ("number", 7),
            ("false", False),
            ("list", []),
            ("space", f"{TOKEN_MARK} 1"),
            ("not-ascii", f"{TOKEN_MARK}é"),
            ("surrogate", f"{TOKEN_MARK}\ud800"),
            ("too-long", TOKEN_MARK + "1" * 1024),
            ("repeated", f"{TOKEN_MARK}1"),
        )
    ),
    pytest.param(events_page([], f"{TOKEN_MARK}2"), id="empty-with-a-token"),
    pytest.param(events_page([event(n) for n in range(3, 104)]), id="101-events"),
    pytest.param(events_page([event(2)]), id="id-of-another-page"),
    pytest.param(events_page([event(3), event(3)]), id="id-twice"),
    pytest.param(events_page([event(1, id=event(4)["id"])]), id="newer-than-the-last-page"),
    pytest.param(events_page([event(4), event(3)]), id="older-first"),
    pytest.param(events_page([7]), id="no-object"),
    pytest.param(events_page(None), id="events-null"),
    pytest.param(events_page(...), id="no-events"),
    *(
        pytest.param(events_page([event(3, **{name: value})]), id=f"{name}-{number}")
        for name, values in {
            "id": (..., None, 7, "", EVENT_MARK, "0A000000-0000-4000-8000-000000000003"),
            "recorded_at": (..., None, 7, "", EVENT_MARK, "2026-12-11 09:00:00Z"),
            "product_name": (..., None, 7, ""),
            "method_name": (..., None, "UpdateAPIKey"),
            "organization_id": (..., None, ORGANIZATION.replace("0a", "0b")),
        }.items()
        for number, value in enumerate(values)
    ),
    pytest.param(events_page([event(3, recorded_at="2026-09-12T10:04:59Z")]), id="before-window"),
    pytest.param(answer(b"[]"), id="a-list"),
    pytest.param(answer(b'{"events": "' + EVENT_MARK.encode()), id="cut-json"),
    pytest.param(answer(b"\xff" + EVENT_MARK.encode()), id="not-utf-8"),
    pytest.param(answer(b'{"events": ' + b"[" * 200_000), id="nested"),
    pytest.param(answer(events_page([event(3)]).body, dates=()), id="no-date"),
    pytest.param(answer(events_page([event(3)]).body, dates=(DATE, DATE)), id="two-dates"),
    pytest.param(answer(b"", 302), id="302"),
    pytest.param(answer(b"", 404), id="404"),
    pytest.param(answer(b"", 500), id="500"),
]


@pytest.mark.parametrize("second", NO_PAGES)
def test_an_answer_that_is_no_next_page_is_api_003(second: ScwResponse) -> None:
    assert code(read(FIRST, second)) == "GUARD-API-003"


def test_an_event_after_the_end_of_the_window_is_api_003() -> None:
    late = event(1, recorded_at="2026-12-11T10:05:00.000000001Z")
    assert code(read(events_page([late]))) == "GUARD-API-003"


@pytest.mark.parametrize(
    ("stop", "expected"),
    [
        (answer(b"", 401, ()), "GUARD-API-004"),
        (answer(b"", 403, ()), "GUARD-API-002"),
        (transport_finding("ListEvents"), "GUARD-API-001"),
    ],
)
def test_a_refusal_ends_the_list_on_any_page(stop: ScwResponse | Finding, expected: str) -> None:
    assert code(read(stop)) == code(read(FIRST, stop)) == expected


# --- a repeated key (W1) and the fields of one event (D6, W2) ------------------------------------


def with_twice(place: str, name: str, first: object, second: object) -> ScwResponse:
    """A page of one event whose object ``place`` has the key ``name`` twice."""
    field = f"{json.dumps(name)}: "
    twice = f"{field}{json.dumps(first)}, {field}{json.dumps(second)}"
    body = events_page([event(1, **{place: {"hole": 1}} if place else {"hole": 1})]).body
    if place == "resources":
        body = events_page([event(1, resources=[{"hole": 1, "type": "iam_api_key"}])]).body
    return answer(body.replace(b'"hole": 1', twice.encode()))


@pytest.mark.parametrize(
    ("name", "values"),
    [
        ("application_id", (OTHER_APPLICATION, APPLICATION)),
        ("application_id", (APPLICATION, OTHER_APPLICATION)),
        ("user_id", (ADMIN, USER)),
    ],
)
def test_a_key_twice_in_the_request_leaves_no_bearer(name: str, values: tuple[str, str]) -> None:
    given = with_twice("request_body", name, *values)

    class Usual(BaseModel):
        events: list[dict[str, Any]]

    # What the parser of every other answer would do: the last one wins in silence.
    usual = Usual.model_validate_json(given.body).events[0]["request_body"]
    assert usual == {name: values[1]}
    step = read(given)
    assert isinstance(step, EventPages)
    assert [each.bearer for each in step.events] == [None]


@pytest.mark.parametrize(
    ("place", "name", "value"),
    [
        ("", "status_code", 403),
        ("", "id", EVENT_MARK),
        ("", "request_body", {}),
        ("principal", "id", ADMIN),
        ("resources", "id", access_key(1)),
    ],
)
def test_a_key_twice_anywhere_else_is_no_page(place: str, name: str, value: object) -> None:
    assert code(read(with_twice(place, name, value, value))) == "GUARD-API-003"


def test_a_key_twice_on_the_page_is_no_page() -> None:
    body = b'{"events": [], "events": [], "next_page_token": null}'
    assert code(read(answer(body))) == "GUARD-API-003"


@pytest.mark.parametrize("value", [..., None, "200", True, 200.0, []])
def test_a_status_that_is_no_number_is_none(value: object) -> None:
    assert one(status_code=value).status is None


@pytest.mark.parametrize(
    "value", [..., None, EVENT_MARK, {}, {"id": None}, {"id": ""}, {"id": ADMIN.upper()}]
)
def test_a_caller_in_another_form_is_none(value: object) -> None:
    assert one(principal=value).caller is None


@pytest.mark.parametrize(
    "value",
    [..., None, {}, [7], [{}], [{"type": "iam_api_key"}], [{"type": 1, "id": "x"}]],
)
def test_resources_in_another_form_are_none(value: object) -> None:
    assert one(resources=value).resources is None


@pytest.mark.parametrize("status", [200, 201, 299])
@pytest.mark.parametrize(
    ("asked", "bearer"),
    [
        ({"application_id": APPLICATION}, ("application", APPLICATION)),
        ({"application_id": APPLICATION, "user_id": None}, ("application", APPLICATION)),
        ({"user_id": USER, "application_id": None}, ("user", USER)),
        ({"user_id": USER, "application_id": APPLICATION}, None),
        # W2: only an absent key and ``null`` say "not this one".
        *(
            ({"user_id": USER, "application_id": odd}, None)
            for odd in ("", 7, [7], EVENT_MARK, APPLICATION.upper())
        ),
        ({"user_id": None}, None),
        ({EVENT_MARK: EVENT_MARK}, None),
        (None, None),
        (..., None),
        (f'{{"user_id": "{USER}"}}', None),
        ([USER], None),
    ],
)
def test_the_bearer_is_exactly_one_identifier(status: int, asked: object, bearer: object) -> None:
    assert one(status_code=status, request_body=asked).bearer == bearer


@pytest.mark.parametrize("status", [..., 100, 302, 403, 500])
def test_the_request_is_read_only_for_a_creation(status: object) -> None:
    # D6: whoever holds the key writes any text into a request that ends with 403, so nothing
    # there may stop the guard: not a key twice, a long number or half of a surrogate pair.
    odd: dict[str, object] = {
        "user_id": f"{EVENT_MARK}\ud800",
        "n": 1,
        "application_id": APPLICATION,
    }
    body = events_page([event(1, status_code=status, request_body=odd)]).body
    body = body.replace(b'"n": 1', b'"user_id": 1, "n": ' + b"9" * 5000)
    step = read(answer(body))
    assert isinstance(step, EventPages) and step.ended
    assert [each.bearer for each in step.events] == [None]
    assert EVENT_MARK not in repr(vars(step.events[0]))
    assert one(status_code=status).bearer is None
