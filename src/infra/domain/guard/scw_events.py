"""The events of Audit Trail of one method and whether all of them were read (plan Z1.2.5c, D1-D6;
ADR-029 A1).

``ListEvents`` gives no number of events, so a list that ends too early looks like "nothing
happened". ``add_events_page`` takes the answers one by one. The list goes on at the token of the
page and ends only with the field ``next_page_token`` there and ``null`` or empty; a page without
the field is ``GUARD-API-003``, because a renamed field would otherwise end every list after its
first page. So is every answer that cannot be the next page: a status, ``Date`` or body the other
lists refuse as well, more than ``PAGE_SIZE`` events, no event but a token, a token seen before or
in another form than ``EVENT_TOKEN``, an ``id`` that is no UUID or was seen before, an event
outside the window or newer than the one before it, of another method or organization or without a
product. Nothing here says that a page hides an event; only the rule on the active keys does
(``scw_creations``).

What one event says about itself is read here and judged by its caller: a field that decides and
cannot be read is ``None``, never a guess, and the event keeps its ``id``, so a person can name it.
The body of the request is written by whoever holds the key, so it is read only for a status 2xx,
only the two fields of the bearer, and nothing of it is kept in another form. A JSON parser takes
the last of two equal keys in silence; two of them in the request leave the event without a
bearer, anywhere else they make the page unreadable (W1).

The window has both ends from ``Date`` of answers of this run, never from the clock of the machine
(D3). The caller chooses the methods, the window and the budget, and the code of a used-up budget
(parts d, t and v). No token and no value of an event is in ``repr`` or in a finding (W3, W4).
"""

import json
from dataclasses import dataclass, field, replace
from itertools import pairwise
from typing import Final, Literal

from infra.domain.guard.scw_identity import (
    EVENT_TOKEN,
    PAGE_SIZE,
    EventMethod,
    ScwResponse,
    answer_date,
    response_finding,
    rfc3339_ns,
    status_finding,
)
from infra.domain.results import Finding
from infra.domain.tenancy.ids import UUID_PATTERN

# "Events are stored for 90 days by default", https://www.scaleway.com/en/audit-trail/, read
# 2026-12-28; measured so far: at least 21 days (Z1.2.5g, 2026-12-18).
AVAILABLE_NS: Final = 90 * 24 * 3600 * 1_000_000_000

type Bearer = tuple[Literal["user", "application"], str]


@dataclass(frozen=True)
class EventWindow:
    """Whole seconds since the epoch in nanoseconds; both ends belong to it and are always sent."""

    after_ns: int
    before_ns: int


def events_window(date_ns: int) -> EventWindow:
    """Everything Audit Trail still has at ``date_ns``, a ``Date`` of an answer of this run."""
    return EventWindow(date_ns - AVAILABLE_NS, date_ns)


@dataclass
class EventBudget:
    """The most requests of one check, never shared with another one, so the number of events of
    this check alone decides how far it reads (C68)."""

    limit: int
    used: int = 0

    def take(self) -> bool:
        if self.used >= self.limit:
            return False
        self.used += 1
        return True


@dataclass(frozen=True, repr=False)
class EventAnswer:
    """What decides in one event; ``None``: the field is missing or in another form."""

    id: str
    recorded_ns: int
    method: EventMethod
    status: int | None
    caller: str | None  # the identifier of the principal
    resources: tuple[tuple[str, str], ...] | None  # the type and the identifier of each
    bearer: Bearer | None  # of the new key; read only for a status 2xx


@dataclass(frozen=True)
class EventPages:
    """The pages of one method read so far, the newest event first."""

    window: EventWindow
    events: tuple[EventAnswer, ...] = field(default=(), repr=False)
    tokens: tuple[str, ...] = field(default=(), repr=False)
    ended: bool = False
    date_ns: int | None = None  # of the first page

    @property
    def token(self) -> str | None:
        """The token of the next page, ``None`` for the first one."""
        return self.tokens[-1] if self.tokens else None

    @property
    def read_after_ns(self) -> int:
        """Everything recorded later than this was read; an event of this very moment may be on
        the next page."""
        if self.ended:
            return self.window.after_ns
        return self.events[-1].recorded_ns if self.events else self.window.before_ns


@dataclass(frozen=True)
class EventsRead:
    """Every event read, sorted by its moment and ``id``, also when the reading ended early."""

    events: tuple[EventAnswer, ...] = field(repr=False)
    date_ns: int | None  # ``Date`` of the first answer
    read_after_ns: int  # everything recorded later than this was read
    failed: Finding | None  # the read that ended with a finding
    over_budget: bool  # the caller chooses the code

    @property
    def complete(self) -> bool:
        return self.failed is None and not self.over_budget


class _Object(dict[str, object]):
    """A JSON object that remembers whether a key stood in it twice."""

    repeated = False


def _object(pairs: list[tuple[str, object]]) -> _Object:
    found = _Object(pairs)
    found.repeated = len(found) != len(pairs)
    return found


def _integer(digits: str) -> int | None:
    """No number that decides has 20 digits, and ``int`` refuses 5000 of them (a request may have
    them)."""
    return int(digits) if len(digits) < 20 else None


def _unambiguous(value: object) -> bool:
    """No key twice anywhere but in the body of a request."""
    if isinstance(value, _Object):
        inner = [one for name, one in value.items() if name != "request_body"]
        return not value.repeated and all(map(_unambiguous, inner))
    return not isinstance(value, list) or all(map(_unambiguous, value))


def _page_of(body: bytes) -> _Object | None:
    try:
        page = json.loads(body, object_pairs_hook=_object, parse_int=_integer)
        return page if isinstance(page, _Object) and _unambiguous(page) else None
    except ValueError, RecursionError:  # with the value: nothing of it leaves
        return None


def _identifier(holder: object, name: str) -> str | None:
    """A UUID in canonical form."""
    value = holder.get(name) if isinstance(holder, _Object) else None
    return value if isinstance(value, str) and UUID_PATTERN.fullmatch(value) else None


def _resources(value: object) -> tuple[tuple[str, str], ...] | None:
    found: list[tuple[str, str]] = []
    for one in value if isinstance(value, list) else [None]:
        kind, identifier = (
            (one.get("type"), one.get("id")) if isinstance(one, _Object) else (None, None)
        )
        if not (isinstance(kind, str) and isinstance(identifier, str)):
            return None
        found.append((kind, identifier))
    return tuple(found)


def _bearer(request: object) -> Bearer | None:
    """W2: exactly one of the two fields has a UUID, and the other is absent or ``null``."""
    if not isinstance(request, _Object) or request.repeated:
        return None
    user, application = _identifier(request, "user_id"), _identifier(request, "application_id")
    if user is not None and request.get("application_id") is None:
        return "user", user
    if application is not None and request.get("user_id") is None:
        return "application", application
    return None


def _event(raw: object, organization_id: str, method: EventMethod) -> EventAnswer | None:
    """The event, or ``None`` when the page is none of this list (D6)."""
    if not isinstance(raw, _Object):
        return None
    recorded, product, status = (
        raw.get(name) for name in ("recorded_at", "product_name", "status_code")
    )
    identifier = _identifier(raw, "id")
    moment = rfc3339_ns(recorded) if isinstance(recorded, str) else None
    if (
        identifier is None
        or moment is None
        or not (isinstance(product, str) and product)
        or raw.get("method_name") != method
        or raw.get("organization_id") != organization_id
    ):
        return None
    read_status = status if type(status) is int else None
    return EventAnswer(
        id=identifier,
        recorded_ns=moment,
        method=method,
        status=read_status,
        caller=_identifier(raw.get("principal"), "id"),
        resources=_resources(raw.get("resources")),
        bearer=_bearer(raw.get("request_body")) if is_success(read_status) else None,
    )


def is_success(status: int | None) -> bool:
    return status is not None and 200 <= status <= 299


def add_events_page(
    read: EventPages, answer: ScwResponse | Finding, organization_id: str, method: EventMethod
) -> EventPages | Finding:
    """The next step after the answer to the request with ``read.token``."""
    if isinstance(answer, Finding):
        return answer
    stopped = status_finding(answer, "ListEvents")
    if stopped is not None:
        return stopped
    date = answer_date(answer, "ListEvents")
    if isinstance(date, Finding):
        return date
    page = _page_of(answer.body)
    listed = None if page is None else page.get("events")
    if page is None or not isinstance(listed, list) or "next_page_token" not in page:
        return response_finding("ListEvents")
    found = [_event(one, organization_id, method) for one in listed]
    events = (*read.events, *(one for one in found if one is not None))
    token = page["next_page_token"]
    ended = token is None or token == ""
    window = read.window
    if (
        None in found
        or len(listed) > PAGE_SIZE
        or len({one.id for one in events}) != len(events)
        or not all(window.after_ns <= one.recorded_ns <= window.before_ns for one in events)
        or any(older.recorded_ns > newer.recorded_ns for newer, older in pairwise(events))
    ):
        return response_finding("ListEvents")
    first = date if read.date_ns is None else read.date_ns
    read = replace(read, events=events, date_ns=first, ended=ended)
    if ended:
        return read
    if (
        not isinstance(token, str)
        or EVENT_TOKEN.fullmatch(token) is None
        or token in read.tokens
        or not listed
    ):
        return response_finding("ListEvents")
    return replace(read, tokens=(*read.tokens, token))
