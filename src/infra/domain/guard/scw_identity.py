"""The identity of the plan key in the Scaleway profile, checked online (plan Z1.2.5h, D5,
D9, D13, D14, D17; ADR-029 P1, P13, A1, A2a, A6).

Two reads with the profile's key, both GET requests of a closed list (D17):
``GetAPIKey`` of the profile's ``access_key`` (``/iam/v1alpha1/api-keys/{access_key}``) and
``GetProject`` of the environment's project (``/account/v3/projects/{project_id}``). The
parameters follow the alphabets of the profile's fields before they enter a path;
``ScwRequest`` refuses any other path, so the port never sends a free text. The other
operations read the organization: ``GetUser`` of a person of ``project.yaml`` (plan Z1.2.5p)
and pages of lists: ``ListProjects`` (plan Z1.2.5b, D11, W-B1), ``ListAPIKeys`` and
``ListApplications`` (plan Z1.2.5p), ``ListGroups``, ``ListPolicies`` and ``ListRules`` (plan
Z1.2.5n) and ``ListCustomAlertRules`` of one fixed region (plan Z1.2.5q): every parameter in a
fixed order, the page at most ``MAX_ORGANIZATION_READS``; their rules are in ``scw_lists``,
``scw_organization``, ``scw_keys``, ``scw_policies`` and ``scw_alerts``, their status here, with
a text of its own per operation (W-B4). ``ListEvents`` (plan Z1.2.5c) reads the events of one
method in the same region between two moments, the newest first; it has a token of an answer in
place of the number of a page, percent-encoded, so it adds no parameter, and never in ``repr``.

Rules on the answers, every finding at once:

- the status decides first (D13, W-V6): 401 ``GUARD-API-004``, 403 ``GUARD-API-002``, 404
  ``GUARD-IDENTITY-008`` (the key) or ``GUARD-PROJECT-001`` (the project), any other status
  but 200 ``GUARD-API-003``, whatever the ``Date`` headers; a 404 of an operation without its
  own meaning is ``GUARD-API-003`` too;
- an answer 200 needs exactly one ``Date`` in IMF-fixdate with ``GMT`` and a body of the
  model, else ``GUARD-API-003`` (W-R8, W-V4);
- the key (D9): another ``access_key`` than the profile's is ``GUARD-IDENTITY-008`` (W-R6);
  its bearer must be the plan application of one of ``operators`` (``application_id``
  filled, ``user_id`` empty), else ``GUARD-IDENTITY-001``, and ``GUARD-IDENTITY-007`` alone
  when no operator has an ``application_id`` yet (A6). On the bootstrap stage, and only there,
  it may also be a user of ``bootstrap_admins``: the answer says whose run it is, not a flag
  that could disagree with the key, and no ``application_id`` in ``project.yaml`` is normal
  there, so ``-007`` never comes; ``created_at`` or ``expires_at``
  missing is ``GUARD-SESSION-004``; a date outside RFC 3339 with an offset, or
  ``expires_at <= created_at``, is ``GUARD-SESSION-005``; ``expires_at - created_at`` over
  3600 s is ``GUARD-SESSION-001`` (P1, no tolerance: ADR-048's 5 s measure an AWS session
  against ``Date``, not two fields of one record); ``expires_at <= Date + 1 s`` is
  ``GUARD-SESSION-006``; ``default_project_id`` other than the environment's project, or
  none, is ``GUARD-PROJECT-001``;
- the project (D14): another ``id`` is ``GUARD-PROJECT-001``, another ``organization_id``
  ``GUARD-ACCOUNT-001``.

Dates are compared as integer nanoseconds since the epoch, so up to nine fraction digits are
read exactly and none is cut (assumption 8); a tenth digit is ``GUARD-SESSION-005``. Both
parsers are regular expressions with fixed tables (W-X5): no locale, no clock (W8).

The response models are the one exception to ``extra="forbid"`` (U5 of the review r1 of
Z1.2.5a): they describe another party's API, whose new fields must not stop every Scaleway
stage, so they read only the fields that decide and ignore the rest (D5). ``secret_key`` has
no place in them. A ``ValidationError`` never leaves this module: it becomes a fixed finding
(W-R7). Messages are fixed texts without any value of the profile or of an answer (W1).
"""

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from typing import Final, Literal, get_args
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from infra.domain.guard.aws_env import SOURCE
from infra.domain.guard.scw_profile import ACCOUNT, FIELDS, PROJECT, IsolatedScwProfile
from infra.domain.results import Finding, Location, Severity
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.ids import UUID_PATTERN

NOT_PLAN_KEY: Final = "GUARD-IDENTITY-001"
NO_APPLICATION: Final = "GUARD-IDENTITY-007"
KEY_UNKNOWN: Final = "GUARD-IDENTITY-008"
KEY_TOO_LONG: Final = "GUARD-SESSION-001"
KEY_UNDATED: Final = "GUARD-SESSION-004"
KEY_DATE: Final = "GUARD-SESSION-005"
KEY_EXPIRED: Final = "GUARD-SESSION-006"
API_TRANSPORT: Final = "GUARD-API-001"
API_DENIED: Final = "GUARD-API-002"
API_RESPONSE: Final = "GUARD-API-003"
API_REJECTED: Final = "GUARD-API-004"

MAX_KEY_SECONDS: Final = 3600  # ADR-029 P1
EXPIRY_MARGIN_SECONDS: Final = 1  # D9: only against the key, never for it
_NS: Final = 1_000_000_000

# Plan Z1.2.5n, D6: the most requests of all the reads of the organization in one run together
# (``ReadCounter``), 30 s each, so at most 30 minutes of a key that lives at most one hour. It
# counts the projects (part b), the groups, policies and rules (n), the alert rules (q; one
# request for up to 100 of them) and the keys, applications and users (p); 60 is enough for the
# 50 policies of the default quota. ``ListEvents`` does not count here: ``EventBudget``.
MAX_ORGANIZATION_READS: Final = 60
PAGE_SIZE: Final = 100

Operation = Literal[
    "GetAPIKey",
    "GetProject",
    "GetUser",
    "ListProjects",
    "ListAPIKeys",
    "ListApplications",
    "ListGroups",
    "ListPolicies",
    "ListRules",
    "ListCustomAlertRules",
    "ListEvents",
]
# D7, W-B14: the largest body the adapter reads, with an entry for every operation.
BODY_LIMITS: Final[Mapping[Operation, int]] = {
    "GetAPIKey": 64 * 1024,
    "GetProject": 64 * 1024,
    "GetUser": 64 * 1024,
    "ListProjects": 1024 * 1024,
    "ListAPIKeys": 1024 * 1024,
    "ListApplications": 1024 * 1024,
    "ListGroups": 1024 * 1024,
    "ListPolicies": 1024 * 1024,
    "ListRules": 1024 * 1024,
    "ListCustomAlertRules": 1024 * 1024,
    "ListEvents": 1024 * 1024,
}
_PAGES: Final = "|".join(str(page) for page in range(1, MAX_ORGANIZATION_READS + 1))  # W-B18


def _pages_of(path: str, parameter: str, order: str = "") -> tuple[str, re.Pattern[str]]:
    query = rf"{UUID_PATTERN.pattern}{order}&page=(?:{_PAGES})&page_size={PAGE_SIZE}"
    return f"{path}?{parameter}=", re.compile(query)


ALERT_REGION: Final = "fr-par"  # the region of the IAM events; a constant, not a parameter
_BY_AGE: Final = "&order_by=created_at_asc"
EventMethod = Literal["CreateAPIKey"]  # parts v and t add the names they read
# Plan Z1.2.5c, D2: the token of the next page is untrusted and its form was not measured.
EVENT_TOKEN: Final = re.compile(r"[\x21-\x7e]{1,1024}")
_EVENTS_ORDER: Final = f"&order_by=recorded_at_desc&page_size={PAGE_SIZE}"
_MOMENT: Final = "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}%3A[0-9]{2}%3A[0-9]{2}Z"
_EVENTS: Final = re.compile(
    rf"{UUID_PATTERN.pattern}&method_name=(?:{'|'.join(get_args(EventMethod))})"
    rf"&recorded_after={_MOMENT}&recorded_before={_MOMENT}{_EVENTS_ORDER}"
    r"(?:&page_token=(?:[A-Za-z0-9._~-]|%(?:2[1-9A-F]|[3-6][0-9A-F]|7[0-9A-E])){1,1024})?"
)
_PATHS: Final[Mapping[Operation, tuple[str, re.Pattern[str]]]] = {
    "GetAPIKey": ("/iam/v1alpha1/api-keys/", FIELDS["access_key"]),
    "GetProject": ("/account/v3/projects/", FIELDS["default_project_id"]),
    "GetUser": ("/iam/v1alpha1/users/", UUID_PATTERN),
    "ListProjects": _pages_of("/account/v3/projects", "organization_id", _BY_AGE),
    "ListAPIKeys": _pages_of("/iam/v1alpha1/api-keys", "organization_id", _BY_AGE),
    "ListApplications": _pages_of("/iam/v1alpha1/applications", "organization_id", _BY_AGE),
    "ListGroups": _pages_of("/iam/v1alpha1/groups", "organization_id", _BY_AGE),
    "ListPolicies": _pages_of("/iam/v1alpha1/policies", "organization_id", _BY_AGE),
    "ListRules": _pages_of("/iam/v1alpha1/rules", "policy_id"),
    "ListCustomAlertRules": _pages_of(
        f"/audit-trail/v1alpha1/regions/{ALERT_REGION}/custom-alert-rules", "organization_id"
    ),
    "ListEvents": (
        f"/audit-trail/v1alpha1/regions/{ALERT_REGION}/events?organization_id=",
        _EVENTS,
    ),
}
_ORGANIZATION_DENIED: Final[Mapping[Operation, str]] = {
    "GetUser": "read a user of project.yaml: the plan application needs IAMUserReadOnly",
    "ListProjects": "list the projects of the organization: the plan application needs"
    " ProjectReadOnly",
    "ListAPIKeys": "list the API keys of the organization: the plan application needs"
    " IAMReadOnly, IAMApplicationReadOnly and IAMUserReadOnly",
    "ListApplications": "list the IAM applications of the organization: the plan application"
    " needs IAMApplicationReadOnly",
    "ListGroups": "list the IAM groups of the organization: the plan application needs IAMReadOnly",
    "ListPolicies": "list the IAM policies of the organization: the plan application needs"
    " IAMPolicyReadOnly",
    "ListRules": "list the rules of an IAM policy: the plan application needs IAMPolicyReadOnly",
    "ListCustomAlertRules": "list the custom alerts of Audit Trail: the plan application needs"
    " AuditTrailReadOnly",
    "ListEvents": "list the events of Audit Trail: the plan application needs AuditTrailReadOnly",
}
_RFC3339: Final = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?"
    r"(?:(Z)|([+-])([0-9]{2}):([0-9]{2}))"
)
_DAYS: Final = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS: Final = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)
_IMF_FIXDATE: Final = re.compile(
    rf"({'|'.join(_DAYS)}), ([0-9]{{2}}) ({'|'.join(_MONTHS)}) ([0-9]{{4}})"
    r" ([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT"
)
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_NOT_CLOSED: Final = "not a request of the closed list of the Scaleway guard"


@dataclass(frozen=True)
class ScwRequest:
    """A read of the closed list; any other operation or path is refused (D17)."""

    operation: Operation
    path: str = field(repr=False)  # a token of an answer may be in it (plan Z1.2.5c, W3)

    def __post_init__(self) -> None:
        prefix, alphabet = _PATHS.get(self.operation, ("", None))
        if alphabet is None or not (
            self.path.startswith(prefix) and alphabet.fullmatch(self.path.removeprefix(prefix))
        ):
            raise ValueError(_NOT_CLOSED)


def api_key_request(access_key: str) -> ScwRequest:
    return ScwRequest("GetAPIKey", _PATHS["GetAPIKey"][0] + access_key)


def project_request(project_id: str) -> ScwRequest:
    return ScwRequest("GetProject", _PATHS["GetProject"][0] + project_id)


def user_request(user_id: str) -> ScwRequest:
    """``user_id`` comes from ``project.yaml``, never from an answer (plan Z1.2.5p, W-S6)."""
    return ScwRequest("GetUser", _PATHS["GetUser"][0] + user_id)


def list_request(
    operation: Literal[
        "ListProjects", "ListAPIKeys", "ListApplications", "ListGroups", "ListPolicies"
    ],
    organization_id: str,
    page: int,
) -> ScwRequest:
    """A page of a list of the organization, the oldest object first."""
    query = f"{organization_id}{_BY_AGE}&page={page}&page_size={PAGE_SIZE}"
    return ScwRequest(operation, _PATHS[operation][0] + query)


def rules_request(policy_id: str, page: int) -> ScwRequest:
    """A page of the rules of a policy; the API has no order for them. ``policy_id`` comes from
    an answer, so its caller has checked the form of it (plan Z1.2.5n, W-N2)."""
    query = f"{policy_id}&page={page}&page_size={PAGE_SIZE}"
    return ScwRequest("ListRules", _PATHS["ListRules"][0] + query)


def alerts_request(organization_id: str, page: int) -> ScwRequest:
    """A page of the custom alert rules of Audit Trail; the API has no order for them."""
    query = f"{organization_id}&page={page}&page_size={PAGE_SIZE}"
    return ScwRequest("ListCustomAlertRules", _PATHS["ListCustomAlertRules"][0] + query)


def utc_text(nanoseconds: int) -> str:
    """A moment in RFC 3339 with ``Z``, to the second."""
    return (_EPOCH + timedelta(seconds=nanoseconds // _NS)).strftime("%Y-%m-%dT%H:%M:%SZ")


def events_request(
    organization_id: str, method: EventMethod, after_ns: int, before_ns: int, token: str | None
) -> ScwRequest:
    """A page of the events of one method, the newest first; ``token`` of the page before, or
    ``None`` for the first one. Without both ends of the window the API gives the last hour."""
    query = (
        f"{organization_id}&method_name={method}&recorded_after={quote(utc_text(after_ns))}"
        f"&recorded_before={quote(utc_text(before_ns))}{_EVENTS_ORDER}"
    )
    if token is not None:
        if EVENT_TOKEN.fullmatch(token) is None:
            raise ValueError(_NOT_CLOSED)
        query += f"&page_token={quote(token, safe='')}"
    return ScwRequest("ListEvents", _PATHS["ListEvents"][0] + query)


@dataclass(frozen=True)
class ScwResponse:
    """An HTTP answer: its status, the values of every ``Date`` header (W-R8) and the body
    (at most the adapter's limit), never in ``repr``."""

    status: int
    dates: tuple[str, ...]
    body: bytes = field(repr=False)


class ScwAnswer(BaseModel):
    # D5: another party's API; strict types, unknown fields ignored (U5 of Z1.2.5a).
    model_config = ConfigDict(extra="ignore", strict=True, frozen=True)


class HiddenAnswer(ScwAnswer):
    """An object of a list of the organization: no value of it in ``repr`` (plan Z1.2.5n,
    W-N6)."""

    def __repr_args__(self) -> Iterator[tuple[str | None, object]]:
        return iter(())


class ApiKeyAnswer(ScwAnswer):
    access_key: str
    application_id: str | None = None
    user_id: str | None = None
    created_at: str | None = None
    expires_at: str | None = None
    default_project_id: str | None = None


class ProjectAnswer(ScwAnswer):
    id: str = Field(repr=False)  # a project of the list may be foreign (Z1.2.5b, W-B9)
    organization_id: str = Field(repr=False)


@dataclass(frozen=True)
class ScwIdentityCheck:
    """Every finding of the online phase at once; the data only without one."""

    findings: tuple[Finding, ...]
    application_id: str | None = None
    key_lifetime_s: int | None = None
    expires_in_s: int | None = None
    user_id: str | None = None  # of a bootstrap administrator, on the bootstrap stage only


# The status and the dates are read before or without the bearer, so these texts name both.
_NEW_KEY: Final = (
    " Issue a new plan key as the issuer's instructions say; a bootstrap administrator logs in"
    " again instead (scw login), for less than one hour."
)
_FIX_POLICY: Final = (
    " Fix the policy of a plan application with the bootstrap; the owner of the organization"
    " fixes the policy of a bootstrap administrator."
)


def _finding(code: str, message: str, operation: str, severity: Severity = "blocked") -> Finding:
    location = Location(field=f"scaleway-api {operation}")
    return Finding(source=SOURCE, severity=severity, code=code, message=message, location=location)


def transport_finding(operation: Operation) -> Finding:
    """``GUARD-API-001`` of the adapter: no answer (network, DNS, TLS, time, request)."""
    message = (
        "The Scaleway API could not be reached over a verified TLS connection (network, DNS,"
        " TLS or timeout). Check the network; a proxy or a corporate CA needs an approval"
        " (ADR-029 A2b)."
    )
    return _finding(API_TRANSPORT, message, operation, "error")


def response_finding(operation: Operation) -> Finding:
    """``GUARD-API-003``: an answer the guard does not read (status, size, form, Date)."""
    message = (
        "The Scaleway API gave an answer the guard does not accept (an unexpected status, a"
        " form outside the model, a page that does not fit its list, too large, or not exactly"
        " one Date header in IMF-fixdate)."
        " Run the command again; if it repeats, report it."
    )
    return _finding(API_RESPONSE, message, operation, "error")


def stops_reads(answer: ScwResponse | Finding) -> bool:
    """After ``GUARD-API-001`` or 401 the second read does not start (D13)."""
    if isinstance(answer, Finding):
        return answer.code == API_TRANSPORT
    return answer.status == 401


def status_finding(answer: ScwResponse, operation: Operation) -> Finding | None:
    """The finding of a status other than 200 (D13); it decides before ``Date`` and the body."""
    if answer.status == 401:
        message = (
            "The Scaleway API rejected the key of the profile: it expired, was deleted or the"
            " secret does not match."
        )
        return _finding(API_REJECTED, message + _NEW_KEY, operation)
    if answer.status == 403 and operation in _ORGANIZATION_DENIED:
        message = (
            f"The Scaleway API refused to {_ORGANIZATION_DENIED[operation]} in the scope of the"
            " organization, in the second rule of its policy."
        )
        return _finding(API_DENIED, message + _FIX_POLICY, operation)
    if answer.status == 403:
        message = (
            "The Scaleway API refused to read the key's or the project's metadata: the plan"
            " application needs the permission sets of the second rule (IAMReadOnly,"
            " ProjectReadOnly; ADR-029 A2a)."
        )
        return _finding(API_DENIED, message + _FIX_POLICY, operation)
    if answer.status == 404 and operation == "GetAPIKey":
        return _unknown_key()
    if answer.status == 404 and operation == "GetProject":
        return _wrong_project(operation)
    if answer.status != 200:
        return response_finding(operation)
    return None


def _unknown_key() -> Finding:
    message = (
        "The access key of the Scaleway profile does not exist or the answer is about another key."
    )
    return _finding(KEY_UNKNOWN, message + _NEW_KEY, "GetAPIKey")


def _wrong_project(operation: Operation) -> Finding:
    message = (
        "The Scaleway project of this environment in project.yaml does not exist for the key"
        " of the profile, or it is another project. Check environments.<env>.scaleway."
        "project_id and choose the plan profile of this project."
    )
    return _finding(PROJECT, message, operation)


def http_date_ns(value: str) -> int | None:
    """A ``Date`` header in IMF-fixdate with ``GMT`` (RFC 9110), in nanoseconds since the
    epoch; ``None`` for any other form (``-0000``, offsets, the obsolete forms, a weekday that
    does not fit the date)."""
    match = _IMF_FIXDATE.fullmatch(value)
    if match is None:
        return None
    weekday, day, month, year, hour, minute, second = match.groups()
    try:
        moment = datetime(
            int(year),
            _MONTHS.index(month) + 1,
            int(day),
            int(hour),
            int(minute),
            int(second),
            tzinfo=UTC,
        )
    except ValueError:
        return None
    if _DAYS[moment.weekday()] != weekday:
        return None
    return (moment - _EPOCH) // timedelta(seconds=1) * _NS


def rfc3339_ns(value: str) -> int | None:
    """A date of the API in RFC 3339 with ``T``, seconds and ``Z`` or an offset, in
    nanoseconds since the epoch, exact to nine fraction digits; ``None`` otherwise (W-V4)."""
    match = _RFC3339.fullmatch(value)
    if match is None:
        return None
    year, month, day, hour, minute, second, fraction, zulu, sign, off_h, off_m = match.groups()
    try:
        offset = timedelta(0)
        if zulu is None:
            offset = timedelta(hours=int(off_h), minutes=int(off_m))
            if offset >= timedelta(days=1) or int(off_m) > 59:
                return None
            offset = -offset if sign == "-" else offset
        moment = datetime(
            int(year),
            int(month),
            int(day),
            int(hour),
            int(minute),
            int(second),
            tzinfo=timezone(offset),
        )
    except ValueError:
        return None
    nanoseconds = int((fraction or "").ljust(9, "0"))
    return (moment - _EPOCH) // timedelta(seconds=1) * _NS + nanoseconds


def answer_date(answer: ScwResponse, operation: Operation) -> int | Finding:
    """The one ``Date`` of an answer 200 in nanoseconds, or ``GUARD-API-003`` (W-R8)."""
    if len(answer.dates) != 1:
        return response_finding(operation)
    moment = http_date_ns(answer.dates[0])
    return response_finding(operation) if moment is None else moment


def _bearer(key: ApiKeyAnswer, tenancy: Tenancy, bootstrap: bool) -> Finding | None:
    identities = tenancy.project.identities.scaleway
    operators = () if identities is None else identities.operators
    allowed = {operator.application_id for operator in operators if operator.application_id}
    if bootstrap:
        admins = () if identities is None else identities.bootstrap_admins
        if not key.application_id and key.user_id in {admin.user_id for admin in admins}:
            return None
    elif not allowed:
        message = (
            "No operator in project.yaml has the application_id of a plan key yet. Finish the"
            " steps after the apply of the bootstrap: write the application_id of each"
            " operator's plan application (ADR-029 A6)."
        )
        return _finding(NO_APPLICATION, message, "GetAPIKey")
    if key.application_id and not key.user_id and key.application_id in allowed:
        return None
    return not_plan_key(bootstrap=bootstrap)


def not_plan_key(*, bootstrap: bool = False) -> Finding:
    """``GUARD-IDENTITY-001``, also for a key that passed without its bearer (Z1.2.5p, D16)."""
    if bootstrap:
        message = (
            "The key of the Scaleway profile belongs neither to a bootstrap administrator nor to"
            " the plan application of an operator in project.yaml. The first bootstrap takes the"
            " key of a user of bootstrap_admins; every later one the plan key, after the"
            " application_id of its application is in project.yaml."
        )
        return _finding(NOT_PLAN_KEY, message, "GetAPIKey")
    message = (
        "The key of the Scaleway profile does not belong to the plan application of an"
        " operator in project.yaml (it is a user's key or another application's). Use the"
        " plan key the issuer gave you."
    )
    return _finding(NOT_PLAN_KEY, message, "GetAPIKey")


def key_dates(created_at: str | None, expires_at: str | None) -> tuple[int, int] | str:
    """The creation and the expiry of any API key in nanoseconds, or the code of what is wrong
    with them (plan Z1.2.5p, D17): the one rule for the profile's key and for the other keys of
    the organization, whose texts differ."""
    if created_at is None or expires_at is None:
        return KEY_UNDATED
    created, expires = rfc3339_ns(created_at), rfc3339_ns(expires_at)
    if created is None or expires is None or expires <= created:
        return KEY_DATE
    return created, expires


def lives_too_long(dates: tuple[int, int]) -> bool:
    created, expires = dates
    return expires - created > MAX_KEY_SECONDS * _NS


def _ceil_seconds(nanoseconds: int) -> int:
    return -(-nanoseconds // _NS)


def _lifetime(key: ApiKeyAnswer, date: int) -> tuple[list[Finding], int | None, int | None]:
    """The rules of D9 on the key's dates and the answer's ``Date``; the lifetime and the
    seconds to the expiry, rounded up (as ``_expires_in`` of AWS), only without a finding."""
    dates = key_dates(key.created_at, key.expires_at)
    if dates == KEY_UNDATED:
        message = (
            "The key of the Scaleway profile has no creation or expiry date, so nothing says that"
            " it lives at most one hour."
        )
        return [_finding(KEY_UNDATED, message + _NEW_KEY, "GetAPIKey")], None, None
    if isinstance(dates, str):
        message = (
            "The creation or expiry date of the key of the Scaleway profile is unreadable"
            " (not RFC 3339 with a time zone) or the key expires before it was created. If it"
            " repeats with a new key, report it."
        )
        return [_finding(KEY_DATE, message + _NEW_KEY, "GetAPIKey")], None, None
    created, expires = dates
    found: list[Finding] = []
    if lives_too_long(dates):
        message = (
            "The key of the Scaleway profile lives longer than one hour (ADR-029 P1). Leave a"
            " margin below one hour: its expiry is counted on the issuer's clock and its creation"
            " on Scaleway's."
        )
        found.append(_finding(KEY_TOO_LONG, message + _NEW_KEY, "GetAPIKey"))
    if expires <= date + EXPIRY_MARGIN_SECONDS * _NS:
        message = "The key of the Scaleway profile has expired."
        found.append(_finding(KEY_EXPIRED, message + _NEW_KEY, "GetAPIKey"))
    if found:
        return found, None, None
    return [], _ceil_seconds(expires - created), _ceil_seconds(expires - date)


def _check_key(
    answer: ScwResponse | Finding, profile: IsolatedScwProfile, tenancy: Tenancy, bootstrap: bool
) -> tuple[list[Finding], ApiKeyAnswer | None, int | None, int | None]:
    if isinstance(answer, Finding):
        return [answer], None, None, None
    stopped = status_finding(answer, "GetAPIKey")
    if stopped is not None:
        return [stopped], None, None, None
    date = answer_date(answer, "GetAPIKey")
    if isinstance(date, Finding):
        return [date], None, None, None
    try:
        key = ApiKeyAnswer.model_validate_json(answer.body)
    except ValidationError:
        return [response_finding("GetAPIKey")], None, None, None  # W-R7: no value
    if key.access_key != profile.access_key:
        return [_unknown_key()], None, None, None
    found = [bearer] if (bearer := _bearer(key, tenancy, bootstrap)) is not None else []
    dated, lifetime, expires_in = _lifetime(key, date)
    found.extend(dated)
    if key.default_project_id != profile.project_id:
        message = (
            "The default project of the key of the Scaleway profile is not the project of the"
            " environment in project.yaml. Use the plan key issued for this project; a bootstrap"
            " administrator gives the project to scw login as project-id."
        )
        found.append(_finding(PROJECT, message, "GetAPIKey"))
    return found, key, lifetime, expires_in


def _check_project(answer: ScwResponse | Finding, profile: IsolatedScwProfile) -> list[Finding]:
    if isinstance(answer, Finding):
        return [answer]
    stopped = status_finding(answer, "GetProject")
    if stopped is not None:
        return [stopped]
    date = answer_date(answer, "GetProject")
    if isinstance(date, Finding):
        return [date]
    try:
        project = ProjectAnswer.model_validate_json(answer.body)
    except ValidationError:
        return [response_finding("GetProject")]  # W-R7: no value
    found: list[Finding] = []
    if project.id != profile.project_id:
        found.append(_wrong_project("GetProject"))
    if project.organization_id != profile.organization_id:
        message = (
            "The Scaleway project of this environment belongs to another organization than"
            " identities.scaleway.organization_id of project.yaml. Fix project.yaml or the"
            " project of the environment."
        )
        found.append(_finding(ACCOUNT, message, "GetProject"))
    return found


def check_key_identity(
    profile: IsolatedScwProfile,
    tenancy: Tenancy,
    key: ScwResponse | Finding,
    project: ScwResponse | Finding | None,
    *,
    bootstrap: bool,
) -> ScwIdentityCheck:
    """The rules of D9, D13 and D14 on both answers; ``project`` is ``None`` when the second
    read did not start (``stops_reads``). The organization and the project come from
    ``project.yaml`` through ``profile`` (checked against it offline), never from an answer.
    ``bootstrap``: the stage is ``bootstrap``, where an administrator's key passes too."""
    found, answer, lifetime, expires_in = _check_key(key, profile, tenancy, bootstrap)
    if project is not None:
        found.extend(_check_project(project, profile))
    unique = tuple(sorted(dict.fromkeys(found), key=Finding.sort_key))
    if unique or answer is None:
        return ScwIdentityCheck(unique)
    bearers = answer.application_id or None, answer.user_id or None
    return ScwIdentityCheck((), bearers[0], lifetime, expires_in, bearers[1])
