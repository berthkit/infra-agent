"""The pages of a Scaleway list and their completeness (plan Z1.2.5b, D2, D7; W-B2, W-B3,
W-B5, W-B9, W-B17-W-B19; plan Z1.2.5n, D6, D8, W-N1, W-N13).

On a list of the tests' own (``Thing``): the module knows no field of a real one. Every
branch with a hit and a miss; the rules of the projects are in test_scw_organization.py.
"""

import json
from collections.abc import Sequence
from functools import partial

import pytest

from infra.app.scw_organization import read_list
from infra.domain.guard.scw_identity import (
    MAX_ORGANIZATION_READS,
    PAGE_SIZE,
    ScwAnswer,
    ScwResponse,
    http_date_ns,
    list_request,
    transport_finding,
)
from infra.domain.guard.scw_lists import (
    CompleteList,
    ListPage,
    ListQuery,
    PartialList,
    ReadCounter,
    add_page,
    ends_reads,
)
from infra.domain.results import Finding
from scw_guard_fixtures import DATE, ORGANIZATION, TOOL_PROFILE_OF_PLAN, ScwApiStub, answer

MARK = "marker-of-an-answer"
LATER = "Fri, 11 Dec 2026 10:06:00 GMT"


class Thing(ScwAnswer):
    key: str
    owner: str


class ThingsPage(ListPage[Thing]):
    things: tuple[Thing, ...]

    def entries(self) -> tuple[tuple[str, Thing], ...]:
        return tuple((thing.key, thing) for thing in self.things)


QUERY = ListQuery(
    "ListProjects",
    partial(list_request, "ListProjects", ORGANIZATION),
    ThingsPage,
    lambda thing: thing.owner == "us",
    "Remove some.",
)


def body(keys: Sequence[str], total: object, owner: str = "us") -> bytes:
    things = [{"key": key, "owner": owner, "note": MARK} for key in keys]
    return json.dumps({"things": things, "total_count": total, "note": MARK}).encode()


def page(keys: Sequence[str], total: object, dates: tuple[str, ...] = (DATE,)) -> ScwResponse:
    return answer(body(keys, total), dates=dates)


def names(start: int, count: int) -> list[str]:
    return [f"{MARK}-{number}" for number in range(start, start + count)]


def read(
    *answers: ScwResponse | Finding,
) -> PartialList[Thing] | CompleteList[Thing] | Finding:
    """Every answer in turn; nothing may be left after the list ended."""
    step: PartialList[Thing] | CompleteList[Thing] | Finding = PartialList()
    for number, each in enumerate(answers, start=1):
        assert isinstance(step, PartialList), "an answer after the end of the list"
        assert step.next_page == number
        step = add_page(step, each, QUERY)
        assert MARK not in repr(step)  # W-B9: pages, findings and the models of a page
    return step


def code(step: object) -> str:
    assert isinstance(step, Finding)
    assert MARK not in step.model_dump_json()
    assert step.location is not None and step.location.field == "scaleway-api ListProjects"
    return step.code


# --- complete lists ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sizes",
    [
        pytest.param([0], id="empty"),
        pytest.param([3], id="one-page"),
        pytest.param([PAGE_SIZE], id="one-full-page"),
        pytest.param([PAGE_SIZE, 1], id="two-pages"),
        pytest.param([40, PAGE_SIZE, 2], id="a-short-page-goes-on"),  # W-B2
        pytest.param([PAGE_SIZE] * MAX_ORGANIZATION_READS, id="at-the-limit"),  # W-B5
    ],
)
def test_a_list_is_complete_when_it_has_all_it_counts(sizes: list[int]) -> None:
    total = sum(sizes)
    starts = [sum(sizes[:index]) for index in range(len(sizes))]
    pages = [page(names(*part), total) for part in zip(starts, sizes, strict=True)]
    result = read(*pages)
    assert isinstance(result, CompleteList)
    assert [thing.key for thing in result.objects] == names(0, total)
    assert result.pages == len(sizes)


def test_the_list_keeps_the_date_of_its_first_page() -> None:
    result = read(page(["a"], 2), page(["b"], 2, (LATER,)))
    assert isinstance(result, CompleteList)
    assert result.date_ns == http_date_ns(DATE) != http_date_ns(LATER)  # W-B15, W-B17


def test_a_list_with_more_pages_goes_on() -> None:
    assert isinstance(read(page(["a"], 2)), PartialList)


def test_one_request_more_than_the_limit_is_api_005() -> None:
    counter = ReadCounter()
    taken = [counter.take("ListProjects", QUERY.shorten) for _ in range(MAX_ORGANIZATION_READS)]
    assert taken == [None] * 60
    for _ in range(2):  # it stays used up
        result = counter.take("ListProjects", QUERY.shorten)
        assert code(result) == "GUARD-API-005"
        assert isinstance(result, Finding)
        assert (result.severity, "Remove some." in result.message) == ("blocked", True)
        assert ends_reads((result,))
    assert counter.used == 60


@pytest.mark.parametrize(
    ("status", "ends"), [(None, True), (401, True), (403, False), (404, False), (500, False)]
)
def test_only_no_answer_401_and_the_counter_end_the_reads(status: int | None, ends: bool) -> None:
    given = transport_finding("ListProjects") if status is None else answer(b"", status)
    result = read(given)
    assert isinstance(result, Finding)
    assert (ends_reads((result,)), ends_reads(())) == (ends, False)


# --- answers that are no page of the list ------------------------------------------------------

FIRST = page(["a", "b"], 4)
NO_PAGES = [
    pytest.param(page(["c", "d"], 5), id="another-total"),
    pytest.param(page(["c"], 3), id="a-smaller-total"),
    pytest.param(page(["c", "d", "e"], 4), id="more-than-the-total"),
    pytest.param(page([], 4), id="empty-before-the-end"),
    pytest.param(page(["b", "c"], 4), id="seen-on-another-page"),
    pytest.param(page(["c", "c"], 4), id="twice-on-the-page"),
    pytest.param(answer(body(["c", "d"], 4, owner="them")), id="another-owner"),  # D12, W-B3
    pytest.param(page(["c", "d"], 4, ()), id="no-date"),  # W-B17
    pytest.param(page(["c", "d"], 4, (DATE, DATE)), id="two-dates"),
    pytest.param(page(["c", "d"], 4, ("2026-12-11",)), id="another-form-of-date"),
    pytest.param(page(["c", "d"], "4"), id="total-as-text"),  # W-B19
    pytest.param(answer(b'{"things": []}'), id="no-total"),
    pytest.param(answer(b'{"total_count": 4}'), id="no-objects"),
    pytest.param(answer(b'{"total_count": 4, "things": [{"key": "c"}]}'), id="no-owner"),
    pytest.param(answer(MARK.encode()), id="not-json"),
    pytest.param(answer(b"", 404), id="404"),  # W-B4
    pytest.param(answer(b"", 500), id="500"),
]


@pytest.mark.parametrize("second", NO_PAGES)
def test_an_answer_that_is_no_next_page_is_api_003(second: ScwResponse) -> None:
    assert code(read(FIRST, second)) == "GUARD-API-003"


@pytest.mark.parametrize(
    "first",
    [
        pytest.param(page(["a"], 1, ()), id="no-date"),  # W-B17
        pytest.param(page(["a", "b"], 1), id="more-than-the-total"),
        pytest.param(page([], 1), id="empty-before-the-end"),
        pytest.param(page(["a", "a"], 2), id="twice-on-the-page"),
        pytest.param(page(names(0, PAGE_SIZE + 1), PAGE_SIZE + 1), id="over-the-page-size"),
        pytest.param(page([], -1), id="negative-total"),  # W-B19
        pytest.param(page(["a"], True), id="total-true"),
        pytest.param(page(["a"], 1.0), id="total-fraction"),
        pytest.param(page([], None), id="total-null"),
    ],
)
def test_an_answer_that_is_no_first_page_is_api_003(first: ScwResponse) -> None:
    assert code(read(first)) == "GUARD-API-003"


@pytest.mark.parametrize(
    ("stop", "expected"),
    [
        (answer(b"", 401, ()), "GUARD-API-004"),
        (answer(b"", 403, ()), "GUARD-API-002"),
        (transport_finding("ListProjects"), "GUARD-API-001"),
    ],
)
def test_a_refusal_ends_the_list_on_any_page(stop: ScwResponse | Finding, expected: str) -> None:
    assert code(read(stop)) == code(read(FIRST, stop)) == expected


def test_only_a_whole_list_leaves_its_date_in_the_counter() -> None:
    # Plan Z1.2.5c, D3: the end of the window of the events; a list read in part proves nothing.
    later = [answer(body(["a"], 2)), answer(body(["b"], 2), dates=(LATER,))]
    counter, api = ReadCounter(), ScwApiStub(projects=later)
    assert isinstance(read_list(api, TOOL_PROFILE_OF_PLAN, counter, QUERY), CompleteList)
    assert counter.last_date_ns == http_date_ns(DATE)
    api.projects = [answer(body(["a"], 1), dates=(LATER,))]
    assert isinstance(read_list(api, TOOL_PROFILE_OF_PLAN, counter, QUERY), CompleteList)
    assert counter.last_date_ns == http_date_ns(LATER)
    api.projects = [later[0], answer(b"", 403)]
    assert isinstance(read_list(api, TOOL_PROFILE_OF_PLAN, counter, QUERY), Finding)
    assert counter.last_date_ns == http_date_ns(LATER)
