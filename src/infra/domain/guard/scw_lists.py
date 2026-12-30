"""The pages of a list of the Scaleway API and whether the list is complete (plan Z1.2.5b, D2,
D7; ADR-029 A1, fail-closed).

A check of the form "nothing foreign is there" means something only on the whole list, so a
status 200 and one page prove nothing. ``add_page`` takes the answers one by one and says:
read the next page (``PartialList``), the list is complete (``CompleteList``) or a finding,
which ends the reading. Only this module decides that; ``app/`` sends the requests, and the
rules of one list (its fields, the objects that must be on it) belong to its caller:
``scw_organization``, ``scw_keys``, ``scw_policies`` and ``scw_alerts``.

A list is complete when the number of different identifiers equals ``total_count``, the same on
every page (W-B2). The page size is a request, not a promise: a page shorter than
``PAGE_SIZE`` that is not the last one leads to the next. ``GUARD-API-003`` for an answer that
cannot be a page of this list: a status, ``Date`` or body the identity rules refuse as well
(W-B17), more than ``PAGE_SIZE`` objects, a ``total_count`` that is negative or no integer
(W-B19), another one than before, more objects than it counts, an identifier seen before, an
empty page before the end, an object that does not belong to the question (D12, W-B3).
``GUARD-API-005`` when the request for the next page would be one more than
``MAX_ORGANIZATION_READS``: one ``ReadCounter`` counts the requests of every list of the
organization in a run (plan Z1.2.5n, D6, W-N1).

Two limits (W-B2, R1, R2). A project deleted and another created between the reads of two
pages can hide an object on their border while ``total_count`` agrees; only lists of several
pages, and the next run reads the list again. For the API keys ``scw_keys`` closes it by their
creation dates (plan Z1.2.5p, D19); for every other list the limit stays. And
``total_count`` counts what the key may see: a list cut by permissions is complete here. The
caller's anchors narrow that gap;
``scw_policies`` closes it by the permission sets of the plan application, on the assumption
that a read set in the scope of the organization gives the whole list (plan Z1.2.5n,
assumption 1, not measured yet).

``CompleteList.date_ns`` is the ``Date`` of the first page: part p measures the age of keys
against it (W-B15), and the last one of a run ends the window of the events
(``ReadCounter.last_date_ns``; plan Z1.2.5c, D3). No value of an answer is in a finding or in
``repr`` (W-B9).
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from pydantic import NonNegativeInt, ValidationError

from infra.domain.guard.aws_env import SOURCE
from infra.domain.guard.scw_identity import (
    API_REJECTED,
    API_TRANSPORT,
    MAX_ORGANIZATION_READS,
    PAGE_SIZE,
    Operation,
    ScwAnswer,
    ScwRequest,
    ScwResponse,
    answer_date,
    response_finding,
    status_finding,
)
from infra.domain.results import Finding, Location

LIST_TOO_LONG: Final = "GUARD-API-005"
LIST_PARTIAL: Final = "GUARD-API-006"
# What gives the key the whole organization, whoever holds it.
WHOLE: Final = (
    "the policy of the key's holder must cover the whole organization: the second rule of a"
    " plan application is fixed with the bootstrap, the policy of a bootstrap administrator by"
    " the owner of the organization."
)


class ListPage[T](ScwAnswer):
    """The model of one page; a list adds the field of its objects."""

    total_count: NonNegativeInt

    def entries(self) -> tuple[tuple[str, T], ...]:
        """The objects of the page, each with its identifier."""
        raise NotImplementedError


@dataclass(frozen=True)
class ListQuery[T]:
    """What the caller knows about its list: the request for a page, the model of a page, whether
    an object belongs to the question asked, and how the user shortens a list that is too
    long."""

    operation: Operation
    request: Callable[[int], ScwRequest]
    page: type[ListPage[T]]
    belongs: Callable[[T], bool]
    shorten: str


@dataclass(frozen=True)
class PartialList[T]:
    """The pages read so far; the list goes on at ``next_page``."""

    objects: dict[str, T] = field(default_factory=dict, repr=False)
    pages: int = 0
    total_count: int | None = None
    date_ns: int | None = None

    @property
    def next_page(self) -> int:
        return self.pages + 1


@dataclass(frozen=True)
class CompleteList[T]:
    objects: tuple[T, ...] = field(repr=False)
    pages: int
    date_ns: int


def list_finding(operation: Operation, code: str, message: str) -> Finding:
    location = Location(field=f"scaleway-api {operation}")
    return Finding(source=SOURCE, severity="blocked", code=code, message=message, location=location)


@dataclass
class ReadCounter:
    """The requests of every list of the organization in one run (plan Z1.2.5n, D6), and the
    ``Date`` of the last whole list, which only ``read_list`` sets (plan Z1.2.5c, D3)."""

    used: int = 0
    last_date_ns: int | None = None

    def take(self, operation: Operation, shorten: str) -> Finding | None:
        """Counts the next request, or ``GUARD-API-005`` at the operation whose request may not
        leave any more (W-N13); ``shorten`` says what to delete. ``GetUser`` counts here too,
        though it is no list (plan Z1.2.5p, D7)."""
        if self.used < MAX_ORGANIZATION_READS:
            self.used += 1
            return None
        message = (
            "The organization has more objects on its lists than the guard reads"
            f" ({MAX_ORGANIZATION_READS} requests for all of them together), so it cannot check"
            f" every one. {shorten}"
        )
        return list_finding(operation, LIST_TOO_LONG, message)


def ends_reads(found: tuple[Finding, ...]) -> bool:
    """No further list of the organization after no answer, 401 or a used-up counter; after any
    other finding the next one is read, so the user sees every block at once (D8, W-N15)."""
    return any(one.code in (API_TRANSPORT, API_REJECTED, LIST_TOO_LONG) for one in found)


def add_page[T](
    read: PartialList[T], answer: ScwResponse | Finding, query: ListQuery[T]
) -> PartialList[T] | CompleteList[T] | Finding:
    """The next step after the answer to ``read.next_page``."""
    operation = query.operation
    if isinstance(answer, Finding):
        return answer
    stopped = status_finding(answer, operation)
    if stopped is not None:
        return stopped
    date = answer_date(answer, operation)
    if isinstance(date, Finding):
        return date
    try:
        page = query.page.model_validate_json(answer.body)
    except ValidationError:
        return response_finding(operation)  # W-R7: no value
    entries, total = page.entries(), page.total_count
    objects = {**read.objects, **dict(entries)}
    if (
        len(entries) > PAGE_SIZE
        or not all(query.belongs(entry) for _, entry in entries)
        or read.total_count not in (None, total)
        or len(objects) != len(read.objects) + len(entries)  # an identifier seen before
        or len(objects) > total
        or (not entries and len(objects) < total)
    ):
        return response_finding(operation)
    first = date if read.date_ns is None else read.date_ns
    if len(objects) == total:
        return CompleteList(tuple(objects.values()), read.next_page, first)
    return PartialList(objects, read.next_page, total, first)
