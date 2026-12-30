"""Who created the API keys of the client's organization, also those deleted since (plan Z1.2.5c,
D4-D11; ADR-029 A1).

The state of the keys (``scw_keys``) shows only keys active now. A key issued with a stolen key
for somebody else and deleted before the run is only in the events of ``CreateAPIKey``. Every rule
here is about a creation, a request with a status 2xx (C73):

- a caller of ``project.yaml`` creates keys only for a closed set: a person for themselves, a
  bootstrap administrator also for a plan application of ``project.yaml``. Anything else is
  ``GUARD-CREATION-001``, "possible takeover", whether the key is still there or not. Callers off
  the lists are not judged by it: ADR-029 leaves them to the alert (``scw_alerts``) and to
  ``GUARD-ORG-003`` (the human decision of 2026-12-29);
- the active key of a plan application was created by a bootstrap administrator, whoever else the
  caller is; the same code;
- a status outside 2xx, 4xx and 5xx, or a creation whose caller, bearer or one key cannot be read,
  or whose key another creation has too, is ``GUARD-CREATION-002``: the event is named by its
  ``id``, whoever the caller is. The product of the event excuses nothing (D11);
- every active key of ``project.yaml`` has the creation with its ``access_key`` and its bearer.
  That is also the only sign that ``ListEvents`` hides something. That the resource of the event
  is the ``access_key`` is an assumption until it is measured (part v waits for it). Without its
  creation a key up to ``LATE_NS`` old is ``GUARD-RETRY-001``, "run it again", because an event
  may come late; an older one, one without a readable date and one newer than ``Date`` is
  ``GUARD-CREATION-003``. A key from before the part that was read is not judged but counted
  (``CreationsCheck.unjudged``).

A list read in part is judged too, beside ``GUARD-CREATION-004`` (the budget of requests) or the
finding of the read: otherwise a flood of refused requests would hide a takeover (C55).

The login before a creation is not checked here: a key that a thief creates for its own bearer
passes until part v. So ``key-creations`` stays out of ``DONE`` (``scw_required``).

Findings name an event by its moment, ``id``, caller and bearer, each only in its checked form;
never an ``access_key`` or a text of the event (D9).
"""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from infra.domain.guard.aws_env import SOURCE
from infra.domain.guard.scw_events import Bearer, EventAnswer, EventsRead, EventWindow, is_success
from infra.domain.guard.scw_identity import rfc3339_ns, utc_text
from infra.domain.guard.scw_keys import ListedKey
from infra.domain.guard.scw_lists import list_finding
from infra.domain.guard.scw_policies import Holder, holders
from infra.domain.guard.scw_profile import FIELDS
from infra.domain.results import Finding, Location
from infra.domain.tenancy.check import Tenancy

TAKEOVER: Final = "GUARD-CREATION-001"
UNREADABLE: Final = "GUARD-CREATION-002"
NO_EVENT: Final = "GUARD-CREATION-003"
TOO_MANY: Final = "GUARD-CREATION-004"
# Sorts after GUARD-IDENTITY-011: ADR-029 puts "run it again" last.
TOO_NEW: Final = "GUARD-RETRY-001"

# D4: 20 pages of 100 are 2000 events in 90 days; the sandbox had 32 in 30 days (2026-12-18).
# At 30 s each they add at most 10 minutes to the 30 of ``MAX_ORGANIZATION_READS``: 40 minutes of
# a key that lives at most one hour. A part that adds a budget counts the sum again.
MAX_CREATION_READS: Final = 20
# Events came after 4 s to about 7 minutes (Z1.2.7, 2026-11-30; Z1.2.5g, 2026-12-18), and some.
LATE_NS: Final = 600 * 1_000_000_000


@dataclass(frozen=True, repr=False)
class KeyCreation:
    """A creation whose every deciding field was read."""

    event: EventAnswer
    caller: str
    bearer: Bearer
    key: str


@dataclass(frozen=True)
class CreationsCheck:
    """Every finding of the check. ``checked``: the whole window was read and compared with the
    list of active keys; it says nothing about logins (part v). ``unjudged``: the active keys of
    ``project.yaml`` from before the part that was read, so with nothing about who created them;
    ``None`` without that list, never "none"."""

    findings: tuple[Finding, ...]
    checked: bool
    unjudged: int | None


def _creation(event: EventAnswer) -> KeyCreation | str | None:
    """The creation, what of it cannot be read, or ``None`` for a refused request."""
    if event.status is not None and 400 <= event.status <= 599:
        return None
    if not is_success(event.status):
        return "the status"
    key = None
    if event.resources is not None and len(event.resources) == 1:
        kind, identifier = event.resources[0]
        if kind == "iam_api_key" and FIELDS["access_key"].fullmatch(identifier):
            key = identifier
    caller, bearer = event.caller, event.bearer
    if caller is None or bearer is None or key is None:
        fields = {"the caller": caller, "the bearer": bearer, "the key": key}
        return ", ".join(name for name, value in fields.items() if value is None)
    return KeyCreation(event, caller, bearer, key)


def _unreadable(event: EventAnswer, what: str) -> Finding:
    message = (
        "The guard cannot judge an event of the creation of an API key:"
        f" {utc_text(event.recorded_ns)}, event {event.id}, {what}. Either Scaleway"
        " changed its events and a newer version of infra reads them, or it is an incident: look"
        " for the event in Audit Trail in the Scaleway console."
    )
    return list_finding("ListEvents", UNREADABLE, message)


def _broken_rule(one: KeyCreation, everyone: Sequence[Holder], active: bool | None) -> str | None:
    kind, bearer = one.bearer
    of_plan = kind == "application" and any(
        holder.role.principal == kind and holder.identifier == bearer for holder in everyone
    )
    callers = [
        holder
        for holder in everyone
        if holder.role.principal == "user" and holder.identifier == one.caller
    ]
    issues_keys = any(holder.issues_keys for holder in callers)
    if one.bearer == ("user", one.caller) or (of_plan and issues_keys):
        return None
    if issues_keys:
        return (
            "a bootstrap administrator creates keys only for themselves and for the plan"
            " applications of project.yaml"
        )
    if callers:
        return "an operator creates keys only for themselves"
    if of_plan and active is not False:
        return "only a bootstrap administrator creates the key of a plan application"
    return None


def _takeover(one: KeyCreation, rule: str, active: bool | None) -> Finding:
    state = {
        True: "The key is active: delete it in the Scaleway console.",
        False: "The key is not active any more.",
        None: "Whether the key is active is unknown.",
    }[active]
    message = (
        f"Possible takeover of an API key: {utc_text(one.event.recorded_ns)}, event {one.event.id},"
        f" {one.caller} created a key for the {one.bearer[0]} {one.bearer[1]}, but {rule}."
        f" {state} An event that nobody of the team recognizes is an incident: the owner of the"
        " organization blocks the member."
    )
    return list_finding("ListEvents", TAKEOVER, message)


def _without_event(holder: Holder, code: str, number: int) -> Finding:
    keys = f"{holder.role.name} has {number} active API key(s)"
    message = (
        f"{keys} without an event of the creation in Audit Trail. Delete each in the Scaleway"
        " console and issue a new one; a key that nobody of the team recognizes is an incident."
    )
    if code == TOO_NEW:
        message = (
            f"{keys} created in the last 10 minutes, and Audit Trail does not show the creation"
            " yet. Run the command again in 10 minutes."
        )
    location = Location(field=holder.place)
    return Finding(source=SOURCE, severity="blocked", code=code, message=message, location=location)


def _bearer_of(key: ListedKey) -> Bearer | None:
    if key.user_id and not key.application_id:
        return "user", key.user_id
    return ("application", key.application_id) if key.application_id and not key.user_id else None


def _keys_without_event(
    everyone: Sequence[Holder],
    active: Sequence[ListedKey],
    creations: Sequence[KeyCreation],
    window: EventWindow,
    read_after_ns: int,
) -> tuple[list[Finding], int]:
    """D8; the age of a key is measured against ``Date`` of the lists (W6)."""
    proved = {(one.key, one.bearer) for one in creations}
    ours = {(one.role.principal, one.identifier): one for one in everyone}
    unjudged = 0
    missing: Counter[tuple[Holder, str]] = Counter()
    for key in active:
        bearer = _bearer_of(key)
        if bearer is None or bearer not in ours or (key.access_key, bearer) in proved:
            continue
        created = rfc3339_ns(key.created_at or "")
        if created is not None and created <= read_after_ns:
            unjudged += 1
        elif created is not None and 0 <= window.before_ns - created <= LATE_NS:
            missing[ours[bearer], TOO_NEW] += 1
        else:
            missing[ours[bearer], NO_EVENT] += 1
    return [_without_event(*which, number) for which, number in missing.items()], unjudged


def _unfinished(read: EventsRead, unjudged: int) -> Finding | None:
    """Why the list was read only in part, with the keys nothing is known about (W5)."""
    earlier = (
        f" {unjudged} active API key(s) of project.yaml are older than the part that was read, so"
        " nothing says who created them."
        if unjudged
        else ""
    )
    if read.failed is not None:
        return read.failed.model_copy(update={"message": read.failed.message + earlier})
    if not read.over_budget:
        return None
    message = (
        f"Audit Trail has more events of the creation of API keys than the guard reads: it read"
        f" {len(read.events)} event(s), all later than {utc_text(read.read_after_ns)}, and none"
        f" before.{earlier} So many are unusual for a team: treat them as an event that nobody"
        " recognizes and tell the owner of the organization."
    )
    return list_finding("ListEvents", TOO_MANY, message)


def check_creations(
    tenancy: Tenancy,
    active: Sequence[ListedKey] | None,
    window: EventWindow,
    read: EventsRead,
) -> CreationsCheck:
    """Every rule on every event that was read. ``active``: the active keys of the organization
    from the list read before the events, ``None`` when that list proves nothing."""
    everyone = holders(tenancy)
    found: list[Finding] = []
    creations: list[KeyCreation] = []
    for event in read.events:
        one = _creation(event)
        if isinstance(one, str):
            found.append(_unreadable(event, f"unreadable: {one}"))
        elif one is not None:
            creations.append(one)
    times = Counter(one.key for one in creations)
    there = None if active is None else {key.access_key for key in active}
    for one in creations:
        is_active = None if there is None else one.key in there
        rule = _broken_rule(one, everyone, is_active)
        if rule is not None:
            found.append(_takeover(one, rule, is_active))
        if times[one.key] > 1:
            found.append(_unreadable(one.event, "another event has the same key"))
    unjudged = None
    if active is not None:
        single = [one for one in creations if times[one.key] == 1]
        missing, unjudged = _keys_without_event(
            everyone, active, single, window, read.read_after_ns
        )
        found += missing
    unfinished = _unfinished(read, unjudged or 0)
    if unfinished is not None:
        found.append(unfinished)
    return CreationsCheck(tuple(found), read.complete and active is not None, unjudged)
