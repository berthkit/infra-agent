"""The API keys, applications and people of the client's Scaleway organization (plan Z1.2.5p,
D3-D5, D10, D14, D15, D17, D19; ADR-029 P1-P3, A1, "state of the keys").

An organization belongs to one client, so every active key in it belongs to a person or a plan
application of ``project.yaml``, every IAM application is a plan application of an operator, and
every person of ``project.yaml`` is a member of the organization with MFA turned on. The rules,
every finding at once:

- an active key of anyone else, of the owner off the lists, with two bearers or with none is
  ``GUARD-ORG-003`` alone, with the number of such keys: whatever its dates, it must go. A key
  has no organization in its answer; this rule takes the place of that check (W-B3). A bearer
  is looked up by its kind: a user never matches an application (W-S3);
- an active key of our own other than the profile's follows the same rules of dates as the
  profile's key (``key_dates``, ``lives_too_long``): ``GUARD-SESSION-001``, ``-004``, ``-005``
  at its bearer's place in ``project.yaml``. The key of the profile itself, and only that one,
  is not judged again (W-S5);
- any active key of a bootstrap administrator is ``GUARD-IDENTITY-011`` (D10), on both kinds of
  stage: the issuer deletes it right after issuing the plan key. Only the key of the profile is
  excused, by its ``access_key``, so in the first bootstrap it is the only one;
- in the first bootstrap, where an administrator's key reads, no application may exist: one of
  ``project.yaml`` on the list, or an active key of any, is ``GUARD-BOOTSTRAP-002``. That also
  binds the secret of the profile to its ``access_key`` without a request to Object Storage,
  which ADR-029 leaves out of this run: the secret of any other key shows itself on the lists
  (another key of an administrator, of a stranger or of an application) or cannot read them;
- a foreign application is ``GUARD-ORG-002``; a person of another type than ``member`` is
  ``GUARD-IDENTITY-009``, one the organization does not have ``GUARD-IDENTITY-010``, one
  without MFA ``GUARD-MFA-003``.

**Active** is every key without a readable ``expires_at`` up to ``Date`` of the first page (D3):
the list is read without the filter ``expired``, which could hide a key without a date. The
service of IAM enforces the expiry and another one writes ``Date``, so with a difference between
their clocks a key counted as expired may work a moment longer (W-S9).

**The list proves nothing** (``KeysCheck.active`` is ``None``, and only the reason is reported)
when a read ended with a finding, when the key of the profile is not on it (``GUARD-API-006``) or
is there unlike the phase of the key read it, and when it changed while it was read (D19, both
``GUARD-API-003``). The last: a key deleted from a page already read moves the first key of the
next page out of sight, and a new key keeps ``total_count`` the same. So on a list of several
pages any key, also an expired or a foreign one, created after ``Date`` of the first page means
that the list changed. The rule rests on ``created_at``, which Scaleway sets and no client can;
an entry without a readable one does not trigger it (W-S11), and an exchange inside the
difference between the two clocks stays unseen.

**No application** (``no_application``) is a proof of its own, never the lack of a finding: both
lists read whole, no application on one and no active key of an application on the other.

No value of an answer is in a finding, in ``repr`` or in an exception (W-S7): findings name
places in ``project.yaml`` and numbers. ``secret_key``, addresses and names are not in the models.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import partial
from typing import Final

from pydantic import ValidationError

from infra.domain.guard.aws_env import SOURCE
from infra.domain.guard.scw_identity import (
    API_RESPONSE,
    KEY_DATE,
    KEY_TOO_LONG,
    KEY_UNDATED,
    HiddenAnswer,
    Operation,
    ScwResponse,
    answer_date,
    key_dates,
    list_request,
    lives_too_long,
    response_finding,
    rfc3339_ns,
    status_finding,
)
from infra.domain.guard.scw_lists import (
    LIST_PARTIAL,
    WHOLE,
    CompleteList,
    ListPage,
    ListQuery,
    list_finding,
)
from infra.domain.guard.scw_policies import Holder, holders
from infra.domain.guard.scw_profile import FIELDS, IsolatedScwProfile
from infra.domain.results import Finding, Location
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.ids import UUID_PATTERN

APPLICATION_EXISTS: Final = "GUARD-BOOTSTRAP-002"
FOREIGN_APPLICATION: Final = "GUARD-ORG-002"
FOREIGN_KEY: Final = "GUARD-ORG-003"
NOT_MEMBER: Final = "GUARD-IDENTITY-009"
NO_USER: Final = "GUARD-IDENTITY-010"
ADMIN_KEY: Final = "GUARD-IDENTITY-011"
NO_MFA: Final = "GUARD-MFA-003"

SHORTEN_KEYS: Final = "Delete the expired API keys; Scaleway keeps them on the list."


class ListedKey(HiddenAnswer):
    """A key on the list of the organization. The dates are the raw text of the API: they may be
    ``None`` or unreadable, which has already blocked, and are read with ``key_dates`` only. An
    empty identifier says "not this one", like ``None``."""

    access_key: str
    application_id: str | None = None
    user_id: str | None = None
    created_at: str | None = None
    expires_at: str | None = None


class ApplicationAnswer(HiddenAnswer):
    id: str
    organization_id: str


class UserAnswer(HiddenAnswer):
    id: str
    organization_id: str
    type: str
    mfa: bool


class KeysPage(ListPage[ListedKey]):
    api_keys: tuple[ListedKey, ...]

    def entries(self) -> tuple[tuple[str, ListedKey], ...]:
        return tuple((key.access_key, key) for key in self.api_keys)


class ApplicationsPage(ListPage[ApplicationAnswer]):
    applications: tuple[ApplicationAnswer, ...]

    def entries(self) -> tuple[tuple[str, ApplicationAnswer], ...]:
        return tuple((one.id, one) for one in self.applications)


@dataclass(frozen=True)
class KeysCheck:
    """Every finding of the phase; ``active`` has every active key of the organization, the
    profile's too, in the order of the API, on which no rule may rest (W-A5). ``None``: the list
    of keys proves nothing, never "no keys", and a finding that stops says why (W-A3).
    ``no_application`` is the answer of the function of this name."""

    findings: tuple[Finding, ...]
    active: tuple[ListedKey, ...] | None = field(repr=False)
    no_application: bool = False


def keys_query(organization_id: str) -> ListQuery[ListedKey]:
    def belongs(key: ListedKey) -> bool:  # W-S4: part c may put them in a path
        bearers = (key.application_id, key.user_id)
        return FIELDS["access_key"].fullmatch(key.access_key) is not None and all(
            not one or UUID_PATTERN.fullmatch(one) for one in bearers
        )

    return ListQuery(
        operation="ListAPIKeys",
        request=partial(list_request, "ListAPIKeys", organization_id),
        page=KeysPage,
        belongs=belongs,
        shorten=SHORTEN_KEYS,
    )


def applications_query(organization_id: str) -> ListQuery[ApplicationAnswer]:
    return ListQuery(
        operation="ListApplications",
        request=partial(list_request, "ListApplications", organization_id),
        page=ApplicationsPage,
        belongs=lambda one: one.organization_id == organization_id,
        shorten=f"{SHORTEN_KEYS} Delete the IAM applications nobody uses.",
    )


def _unproven(message: str) -> KeysCheck:
    location = Location(field="scaleway-api ListAPIKeys")
    finding = Finding(
        source=SOURCE, severity="error", code=API_RESPONSE, message=message, location=location
    )
    return KeysCheck((finding,), None)


def _partial(operation: Operation, missing: str) -> Finding:
    message = (
        f"{missing}, so the key of the profile sees only a part of the organization, or the list"
        f" changed. Run the command again; if it repeats, {WHOLE}"
    )
    return list_finding(operation, LIST_PARTIAL, message)


def _held_finding(code: str, holder: Holder, message: str) -> Finding:
    location = Location(field=holder.place)
    return Finding(source=SOURCE, severity="blocked", code=code, message=message, location=location)


def _changed(keys: CompleteList[ListedKey]) -> bool:
    """D19, on every entry, whoever bears it and whether it is active (W-S10)."""
    created = [rfc3339_ns(key.created_at or "") for key in keys.objects]
    return keys.pages > 1 and any(one is not None and one > keys.date_ns for one in created)


def _is_active(key: ListedKey, date_ns: int) -> bool:
    expires = rfc3339_ns(key.expires_at or "")
    return expires is None or expires > date_ns


def _bears(holder: Holder, key: ListedKey) -> bool:
    bearer, other = key.application_id, key.user_id
    if holder.role.principal == "user":
        bearer, other = other, bearer
    return bearer == holder.identifier and not other


def _date_code(key: ListedKey) -> str | None:
    dates = key_dates(key.created_at, key.expires_at)
    if isinstance(dates, str):
        return dates
    return KEY_TOO_LONG if lives_too_long(dates) else None


_DATE_PROBLEMS: Final = {
    KEY_TOO_LONG: "that live(s) longer than one hour",
    KEY_UNDATED: "without a creation or an expiry date",
    KEY_DATE: "with an unreadable date or an expiry that is not after the creation",
}


def _held(holder: Holder, keys: Sequence[ListedKey]) -> list[Finding]:
    """The findings on the active keys of one person or application, one per code with the number
    of keys."""
    found: list[Finding] = []
    advice = "Delete each in the Scaleway console and issue a new one for at most one hour."
    if holder.issues_keys:
        advice = "Delete each in the Scaleway console."  # W-A2: a new one would block as well
        if keys:
            message = (
                f"{holder.role.name} has {len(keys)} active API key(s). Beside the key"
                " of the profile, no key of an administrator may exist while a command runs: the"
                " administrator deletes it in the Scaleway console right after issuing the plan key"
                " or after the first bootstrap."
            )
            found.append(_held_finding(ADMIN_KEY, holder, message))
    codes = [_date_code(key) for key in keys]
    for code, problem in _DATE_PROBLEMS.items():
        if number := codes.count(code):
            message = f"{holder.role.name} has {number} active API key(s) {problem}. {advice}"
            found.append(_held_finding(code, holder, message))
    return found


def _application_exists(operation: Operation, what: str) -> Finding:
    message = (
        f"{what}, so this is not the first bootstrap and the key of a bootstrap administrator may"
        " not run it. Use the plan key and delete the key of the administrator. Only when the"
        " apply of the first bootstrap was interrupted and left an application without a working"
        " policy: delete that application and start the first bootstrap again."
    )
    return list_finding(operation, APPLICATION_EXISTS, message)


def no_application(
    active: Sequence[ListedKey] | None, applications: CompleteList[ApplicationAnswer] | Finding
) -> bool:
    """Whether both whole lists say that the organization has no application."""
    return (
        active is not None
        and not any(key.application_id for key in active)
        and not isinstance(applications, Finding)
        and not applications.objects
    )


def check_keys(
    profile: IsolatedScwProfile, tenancy: Tenancy, reader: Holder, keys: CompleteList[ListedKey]
) -> KeysCheck:
    """The rules on the whole list. ``reader`` holds the profile's key, from the phase of the
    key."""
    if _changed(keys):
        return _unproven(
            "The API keys of the organization changed while the guard read their list: a key is"
            " newer than the first page, so another one may be missing. Run the command again."
        )
    own = [key for key in keys.objects if key.access_key == profile.access_key]
    if not own:
        missing = "The list of API keys does not have the key of the profile"
        return KeysCheck((_partial("ListAPIKeys", missing),), None)
    active = tuple(key for key in keys.objects if _is_active(key, keys.date_ns))
    if own[0] not in active or not _bears(reader, own[0]):
        return _unproven(
            "The list of API keys shows the key of the profile as expired or with another bearer"
            " than the guard read just before. Run the command again; if it repeats, issue a new"
            " key."
        )
    everyone = holders(tenancy)
    others = [key for key in active if key.access_key != profile.access_key]
    found: list[Finding] = []
    foreign = sum(not any(_bears(holder, key) for holder in everyone) for key in others)
    if foreign:
        message = (
            f"The Scaleway organization has {foreign} active API key(s) of neither a person nor a"
            " plan application of project.yaml; a key of the owner of the organization counts"
            " too. The bearer of each key or the owner of the organization deletes it in the"
            " Scaleway console."
        )
        found.append(list_finding("ListAPIKeys", FOREIGN_KEY, message))
    of_applications = sum(bool(key.application_id) for key in active)
    if reader.issues_keys and of_applications:
        what = f"IAM applications of the organization have {of_applications} active API key(s)"
        found.append(_application_exists("ListAPIKeys", what))
    for holder in everyone:
        found.extend(_held(holder, [key for key in others if _bears(holder, key)]))
    return KeysCheck(tuple(found), active)


def check_applications(
    tenancy: Tenancy, reader: Holder, applications: CompleteList[ApplicationAnswer]
) -> tuple[Finding, ...]:
    """The foreign applications and the anchor, both findings at once. An application of
    ``project.yaml`` that is not on the list does not block. For an administrator, the
    applications of ``project.yaml`` in place of the anchor: ``GUARD-POLICY-006`` makes the list
    whole there."""
    found: list[Finding] = []
    seen = {one.id for one in applications.objects}
    ours = {one.identifier for one in holders(tenancy) if one.role.principal == "application"}
    if foreign := len(seen - ours):
        message = (
            f"The Scaleway organization has {foreign} IAM application(s) that no operator in"
            " project.yaml has as application_id. Delete an application that does not come from"
            " the bootstrap of this project or belonged to a removed operator. Only one that this"
            " bootstrap created goes to project.yaml, as application_id of its operator."
        )
        if reader.issues_keys:
            message += (
                " With it there, go on with the plan key of that application. An application"
                " without a working policy, left by an interrupted apply of the first bootstrap,"
                " is deleted by hand, and the first bootstrap starts again."
            )
        found.append(list_finding("ListApplications", FOREIGN_APPLICATION, message))
    if reader.issues_keys:
        if existing := len(seen & ours):
            what = f"The organization has {existing} plan application(s) of project.yaml"
            found.append(_application_exists("ListApplications", what))
    elif reader.identifier not in seen:
        missing = "The list of IAM applications does not have the plan application of the key"
        found.append(_partial("ListApplications", missing))
    return tuple(found)


def people(tenancy: Tenancy) -> tuple[Holder, ...]:
    """The people of ``project.yaml``, each once: the only source of a request ``GetUser``
    (W-S6)."""
    users = [one for one in holders(tenancy) if one.role.principal == "user"]
    return tuple({one.identifier: one for one in reversed(users)}.values())[::-1]


def check_user(
    organization_id: str, person: Holder, answer: ScwResponse | Finding
) -> tuple[Finding, ...]:
    """The rules on the answer of ``GetUser`` about ``person``. A field that was not read says
    nothing about the person: it is ``GUARD-API-003`` (W-B7)."""
    if isinstance(answer, Finding):
        return (answer,)
    unknown = _held_finding(
        NO_USER,
        person,
        "The Scaleway organization of project.yaml has no user with this user_id. Correct"
        " user_id: the identifier of a member is in the Scaleway console, IAM, Users.",
    )
    if answer.status == 404:
        return (unknown,)
    stopped = status_finding(answer, "GetUser")
    if stopped is not None:
        return (stopped,)
    date = answer_date(answer, "GetUser")
    if isinstance(date, Finding):
        return (date,)
    try:
        user = UserAnswer.model_validate_json(answer.body)
    except ValidationError:
        return (response_finding("GetUser"),)  # W-S7: no value
    if user.id != person.identifier:
        return (response_finding("GetUser"),)
    if user.organization_id != organization_id:
        return (unknown,)
    found: list[Finding] = []
    if user.type != "member":
        who = (
            "This person is the owner of the Scaleway organization, whose rights no policy limits."
            if user.type == "owner"
            else "The Scaleway API does not show this person as a member of the organization."
        )
        message = f"{who} Enter a separate member of the organization in project.yaml."
        found.append(_held_finding(NOT_MEMBER, person, message))
    if not user.mfa:
        message = (
            "This person has no MFA turned on in Scaleway; it is required also for a login through"
            " SSO. The person turns it on in the Scaleway console."
        )
        found.append(_held_finding(NO_MFA, person, message))
    return tuple(found)
