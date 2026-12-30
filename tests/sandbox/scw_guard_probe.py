"""A manual probe of the Scaleway guard's reads on a sandbox key (plan Z1.2.5b, W-B12; plan
Z1.2.5n, W-N17; plan Z1.2.5q; plan Z1.2.5p, D18, W-S8).

Run by a human with a key of at most one hour, never in CI (pytest does not collect it). With
``--env`` it is the plan key on that environment; without it the bootstrap stage, on the plan key
or on the key of an administrator (then ``GUARD-BOOTSTRAP-001`` is among the findings). It takes
the path of ``ScalewayAccountGuard`` without its AWS part: the rules on the environment, the
profile, ``online_key_identity``, ``online_org_projects``, ``online_iam_keys_users``,
``online_iam_policies`` and ``online_audit_alerts``, and ends before the organization is read when
anything was found. It calls nothing in AWS, changes nothing at Scaleway (GET only) and does not
count ``GUARD-INCOMPLETE-001``.

It prints the findings and numbers: projects, pages, the bytes of the largest page, whether
both anchors are on the list, the keys (all, active, without a date), the people by their type
(member, owner, other), the applications, groups, policies, policies with their rules read,
rules and custom alerts, to compare with the owner's console. Never a name or an identifier of
an answer, the key or the path of the configuration file. The exit code is that of the findings.

    uv run --locked python tests/sandbox/scw_guard_probe.py --repo <client repository> \\
        --project <id> [--env <id>] --scw-profile <profile> [--measure-events]

``--measure-events`` (plan Z1.2.5c, D12; WA1, W2, W8) then reads the ``CreateAPIKey`` events of
the last 90 days twice, in one page of 1000 and in pages of 5, at most ``MAX_EVENT_REQUESTS``
requests together. The closed list of the guard has no ``ListEvents`` yet, so ``EventsRequest``
goes around it, in this file only and with a closed form of its own. The client is the same
``ScwHttpApi``: the pinned host, TLS, no redirect and the limit of a body, borrowed from another
list (1 MiB); a larger page is a result of the measurement, ``GUARD-API-003``. It prints numbers,
yes or no and fixed words: never a token, an identifier, a date or a text of an event.
"""

import argparse
import json
import os
import re
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from typing import Any, Final
from urllib.parse import quote

from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from infra.adapters.scaleway.files import ScwConfigReader
from infra.adapters.scaleway.http import ScwHttpApi
from infra.app.scw_guard import check_bootstrap_run, online_key_identity
from infra.app.scw_organization import (
    online_audit_alerts,
    online_iam_keys_users,
    online_iam_policies,
    online_org_projects,
)
from infra.cli.exit_codes import exit_code_for
from infra.domain.context import ScwProfile
from infra.domain.guard.scw_alerts import AlertRulesPage
from infra.domain.guard.scw_env import config_paths, scw_env_findings
from infra.domain.guard.scw_identity import (
    ALERT_REGION,
    Operation,
    ScwRequest,
    ScwResponse,
    http_date_ns,
    rfc3339_ns,
)
from infra.domain.guard.scw_keys import (
    ApplicationsPage,
    KeysCheck,
    KeysPage,
    ListedKey,
    UserAnswer,
)
from infra.domain.guard.scw_lists import ReadCounter, ends_reads
from infra.domain.guard.scw_organization import ProjectsPage
from infra.domain.guard.scw_policies import GroupsPage, PoliciesPage, RulesPage, reader_of
from infra.domain.guard.scw_profile import IsolatedScwProfile, check_profile, choose_file
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.ids import UUID_PATTERN
from infra.ports.scaleway import ScwApi


class RecordingApi:
    """``ScwHttpApi`` that keeps the pages of the lists for counting and the last ``Date``."""

    def __init__(self) -> None:
        self.http = ScwHttpApi()
        self.pages: dict[str, list[bytes]] = {}
        self.date_ns: int | None = None

    def get(self, request: ScwRequest, secret: str) -> ScwResponse | Finding:
        answer = self.http.get(request, secret)
        if isinstance(answer, ScwResponse) and answer.status == 200:
            self.pages.setdefault(request.operation, []).append(answer.body)
            self.date_ns = http_date_ns(answer.dates[0]) if len(answer.dates) == 1 else None
        return answer


def _profile(args: argparse.Namespace, tenancy: Tenancy) -> IsolatedScwProfile | list[Finding]:
    windows = sys.platform == "win32"
    found = scw_env_findings(os.environ, windows)
    paths = config_paths(os.environ, windows)
    if isinstance(paths, Finding):
        return found or [paths]
    if found:
        return found
    files = ScwConfigReader(windows)
    fallback = None if paths.fallback is None else files.read_config(paths.fallback)
    data = choose_file(files.read_config(paths.primary), fallback)
    if isinstance(data, Finding):
        return [data]
    checked = check_profile(data, ScwProfile(args.scw_profile, "flag"), tenancy, args.env)
    return list(checked.findings) if checked.profile is None else checked.profile


def _print_numbers(pages: list[bytes], profile: IsolatedScwProfile) -> None:
    try:
        seen = {p.id for page in pages for p in ProjectsPage.model_validate_json(page).projects}
    except ValueError:  # of pydantic, with the value: only the fact is printed
        print("  a page is outside the model")
        return
    print(f"  projects:             {len(seen)}")
    print(f"  pages:                {len(pages)}")
    print(f"  largest page (bytes): {max(map(len, pages), default=0)}")
    print(f"  default project:      {profile.organization_id in seen}")
    print(f"  environment project:  {profile.project_id in seen}")


def _print_keys(pages: dict[str, list[bytes]], checked: KeysCheck) -> None:
    read = pages.get("ListAPIKeys", [])
    try:
        keys = [key for page in read for key in KeysPage.model_validate_json(page).api_keys]
        users = [UserAnswer.model_validate_json(body).type for body in pages.get("GetUser", [])]
    except ValueError:  # of pydantic, with the value: only the fact is printed
        print("  a page of keys or a user is outside the model")
        return
    active = "unknown" if checked.active is None else len(checked.active)
    undated = sum(not (key.created_at and key.expires_at) for key in keys)
    print(f"  keys: {len(keys)} in {len(read)} request(s), active {active}, undated {undated}")
    types = Counter(one if one in ("member", "owner") else "other" for one in users)
    print(f"  people: {', '.join(f'{one} {n}' for one, n in sorted(types.items())) or 'none'}")


def _print_lists(pages: dict[str, list[bytes]]) -> None:
    models: dict[
        str, type[ApplicationsPage | GroupsPage | PoliciesPage | RulesPage | AlertRulesPage]
    ] = {
        "ListApplications": ApplicationsPage,
        "ListGroups": GroupsPage,
        "ListPolicies": PoliciesPage,
        "ListRules": RulesPage,
        "ListCustomAlertRules": AlertRulesPage,
    }
    for operation, model in models.items():
        read = pages.get(operation, [])
        try:
            objects = sum(len(model.model_validate_json(page).entries()) for page in read)
        except ValueError:  # of pydantic, with the value: only the fact is printed
            print(f"  {operation}: a page is outside the model")
            continue
        print(f"  {operation}: {objects} object(s) in {len(read)} request(s)")


# --- --measure-events (plan Z1.2.5c, D12) -------------------------------------------------------

SECOND: Final = 1_000_000_000
WINDOW_NS: Final = 90 * 24 * 3600 * SECOND
RECENT_NS: Final = 600 * SECOND  # up to it an event may still be missing
EVENT_SIZES: Final = (1000, 5)
MAX_EVENT_REQUESTS: Final = 60  # of both sizes together
BODY_LIMIT: Final = 1024 * 1024
BORROWED: Final[Operation] = "ListCustomAlertRules"  # its limit of a body is that of a list
TOKEN: Final = re.compile(r"[\x21-\x7e]{1,1024}")  # D2
TOKEN_CLASSES: Final = {
    "digits": "[0-9]",
    "upper": "[A-Z]",
    "lower": "[a-z]",
    "-_": "[-_]",
    "+/=": "[+/=]",
    "other ASCII": r"[!-*,.:;<>?@\[-^`{-~]",
    "outside D2": r"[^\x21-\x7e]",
}
END: Final = "the end of the list"
_TIME: Final = "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}%3A[0-9]{2}%3A[0-9]{2}Z"
_EVENTS: Final = f"/audit-trail/v1alpha1/regions/{ALERT_REGION}/events?organization_id="
_EVENTS_QUERY: Final = re.compile(
    rf"{UUID_PATTERN.pattern}&method_name=CreateAPIKey&recorded_after={_TIME}"
    rf"&recorded_before={_TIME}&order_by=recorded_at_desc&page_size=(?:5|1000)"
    r"(?:&page_token=(?:[A-Za-z0-9._~-]|%[0-9A-F]{2}){1,1024})?"
)


class EventsRequest(ScwRequest):
    """The one request that goes around the guard's closed list (WA1): ``GET`` of a page of the
    events, in a closed form of its own. The path, which has the token, is not in ``repr``."""

    def __post_init__(self) -> None:
        query = self.path.removeprefix(_EVENTS)
        if self.operation != BORROWED or _EVENTS + query != self.path:
            raise ValueError("not a request of the probe")
        if _EVENTS_QUERY.fullmatch(query) is None:
            raise ValueError("not a request of the probe")

    def __repr__(self) -> str:
        return "EventsRequest()"


def events_request(
    organization_id: str, window: tuple[int, int], size: int, token: str
) -> EventsRequest:
    after, before = (
        quote(datetime.fromtimestamp(one // SECOND, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), safe="")
        for one in window
    )
    query = (
        f"{organization_id}&method_name=CreateAPIKey&recorded_after={after}"
        f"&recorded_before={before}&order_by=recorded_at_desc&page_size={size}"
    )
    return EventsRequest(
        BORROWED, _EVENTS + query + (f"&page_token={quote(token, safe='')}" if token else "")
    )


@dataclass
class EventsOfSize:
    """What one size of the page gave; ``end`` and ``last`` are fixed words."""

    size: int
    requests: int = 0
    events: list[dict[str, Any]] = field(default_factory=list, repr=False)
    tokens: list[str] = field(default_factory=list, repr=False)
    largest: int = 0  # bytes of a page
    each: int = 0  # bytes of a page by its events, rounded up; the largest
    last: str = "not read"
    end: str = ""


def _shape(holder: object, name: str) -> str:
    if not isinstance(holder, dict) or name not in holder:
        return "absent"
    value = holder[name]
    if value is None:
        return "null"
    if not isinstance(value, str):
        return "other"
    return ("uuid" if UUID_PATTERN.fullmatch(value) else "text") if value else "empty"


def _events_page(body: bytes) -> dict[str, Any] | None:
    try:
        page = json.loads(body)
    except ValueError, RecursionError:  # with the value: only the fact is printed
        return None
    events = page.get("events") if isinstance(page, dict) else None
    good = isinstance(events, list) and all(isinstance(one, dict) for one in events)
    return page if good else None


def _read_size(
    api: ScwApi, profile: IsolatedScwProfile, window: tuple[int, int], size: int, limit: int
) -> EventsOfSize:
    read, token = EventsOfSize(size), ""
    while not read.end:
        if read.requests == limit:
            read.end = "the limit of requests"
            break
        request = events_request(profile.organization_id, window, size, token)
        answer = api.get(request, profile.secret_key)
        read.requests += 1
        if isinstance(answer, Finding):
            read.end = answer.code
        elif answer.status != 200:
            read.end = f"status {answer.status}"
        elif (page := _events_page(answer.body)) is None:
            read.end = "an unreadable page"
        else:
            read.events += page["events"]
            read.largest = max(read.largest, len(answer.body))
            if number := len(page["events"]):
                read.each = max(read.each, -(-len(answer.body) // number))
            read.last = _shape(page, "next_page_token")
            following = page.get("next_page_token")
            if read.last in ("absent", "null", "empty"):
                read.end = END
            elif not isinstance(following, str) or TOKEN.fullmatch(following) is None:
                read.tokens += [following] if isinstance(following, str) else []
                read.end = "a token outside D2"
            elif following in read.tokens:
                read.end = "a repeated token"
            else:
                read.tokens.append(token := following)
    return read


def _counts(values: Sequence[str]) -> str:
    return ", ".join(f"{one} {n}" for one, n in sorted(Counter(values).items())) or "none"


def _status(event: dict[str, Any]) -> int:
    status = event.get("status_code")
    return status if type(status) is int and 100 <= status <= 599 else 0


def _bearers(event: dict[str, Any]) -> str:
    body = event.get("request_body")
    return f"{_shape(body, 'application_id')} + {_shape(body, 'user_id')}"


def _key_of(event: dict[str, Any]) -> str:
    """The identifier of the one resource ``iam_api_key``, or an empty text."""
    match event.get("resources"):
        case [{"type": "iam_api_key", "id": str(identifier)}]:
            return identifier
    return ""


def _same_events(large: EventsOfSize, small: EventsOfSize) -> str:
    number = min(len(large.events), len(small.events))
    whole = large.end == small.end == END
    a, b = (
        sorted(str(one.get("id")) for one in (read.events if whole else read.events[:number]))
        for read in (large, small)
    )
    if not number:
        return "not compared"
    return f"{a == b} ({number} compared{'' if whole else ', not the whole list'})"


def _print_matches(
    name: str, keys: Sequence[ListedKey], events: dict[str, dict[str, Any]], before: int
) -> None:
    """F16 and D8 on ``keys``, and the difference of the two dates (d5)."""
    same = recent = 0
    seconds: list[float] = []
    for key in keys:
        made, event = rfc3339_ns(key.created_at or ""), events.get(key.access_key)
        if event is None:
            recent += made is not None and before - made < RECENT_NS
            continue
        asked = event["request_body"] if isinstance(event.get("request_body"), dict) else {}
        bearers = asked.get("application_id") or None, asked.get("user_id") or None
        same += bearers == (key.application_id or None, key.user_id or None)
        recorded = rfc3339_ns(str(event.get("recorded_at")))
        if made is not None and recorded is not None:
            seconds.append((recorded - made) / SECOND)
    apart = f"{min(seconds):.3f} to {max(seconds):.3f}" if seconds else "unknown"
    print(
        f"  {name}: {sum(key.access_key in events for key in keys)} of {len(keys)} with an event,"
        f" {same} with the same bearer, {recent} without one and younger than 10 minutes,"
        f" recorded_at minus created_at {apart} s"
    )


def _measure_events(
    api: RecordingApi, profile: IsolatedScwProfile, checked: KeysCheck, before: int
) -> None:
    started, window = monotonic(), (before - WINDOW_NS, before)
    large = _read_size(api.http, profile, window, EVENT_SIZES[0], MAX_EVENT_REQUESTS - 1)
    left = MAX_EVENT_REQUESTS - large.requests
    small = _read_size(api.http, profile, window, EVENT_SIZES[1], left)
    print("events (CreateAPIKey, 90 days to the last answer of the lists):")
    for read in (large, small):
        last = f", next_page_token there {read.last}" if read.end == END else ""
        print(
            f"  size {read.size}: {len(read.events)} event(s) in {read.requests} request(s),"
            f" ended by {read.end}{last}"
        )
    print(f"  seconds of both reads: {monotonic() - started:.1f}")
    print(f"  same events with both sizes: {_same_events(large, small)}")
    tokens = [*large.tokens, *small.tokens]
    if tokens:
        lengths = [len(one) for one in tokens]
        classes = [name for name, one in TOKEN_CLASSES.items() if re.search(one, "".join(tokens))]
        print(
            f"  tokens: {len(tokens)}, length {min(lengths)} to {max(lengths)}, characters"
            f" {', '.join(classes)}, all fit D2"
            f" {all(TOKEN.fullmatch(one) is not None for one in tokens)}"
        )
    each = max(large.each, small.each) * 100
    print(f"  largest page (bytes): {max(large.largest, small.largest)}")
    print(f"  100 events of the largest size (bytes): {each}, below 1 MiB {each < BODY_LIMIT}")
    events = max(large, small, key=lambda one: len(one.events)).events
    created = [one for one in events if _status(one) // 100 == 2]
    print(f"  statuses (0: unreadable): {_counts([str(_status(one)) for one in events])}")
    print(f"  2xx, application_id + user_id: {_counts([_bearers(one) for one in created])}")
    print(f"  2xx, principal: {_counts([_shape(one.get('principal'), 'id') for one in created])}")
    print(f"  2xx, one iam_api_key: {sum(bool(_key_of(one)) for one in created)} of {len(created)}")
    by_key = {_key_of(one): one for one in created if _key_of(one)}
    try:
        pages = [KeysPage.model_validate_json(one) for one in api.pages.get("ListAPIKeys", [])]
    except ValueError:  # of pydantic, with the value; the list then has a finding too
        pages = []
    if checked.active is None:
        print("  active keys: unknown, the list of keys proves nothing")
    else:
        _print_matches("active keys", checked.active, by_key, before)
    listed = [key for page in pages for key in page.api_keys]
    _print_matches("all listed keys", listed, by_key, before)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", type=Path, required=True)
    for name in ("--project", "--scw-profile"):
        parser.add_argument(name, required=True)
    parser.add_argument("--env", help="without it: the bootstrap stage")
    parser.add_argument("--measure-events", action="store_true", help="see plan Z1.2.5c, D12")
    args = parser.parse_args(argv)

    tenancy = load_tenancy(RepoRoot.resolve(args.repo), args.project)
    api = RecordingApi()
    profile = _profile(args, tenancy)
    keys: KeysCheck | None = None
    if isinstance(profile, list):
        found = profile
    else:
        identity = online_key_identity(api, profile, tenancy, args.env is None)
        found = list(identity.findings)
        if not found:
            counter = ReadCounter()
            projects = online_org_projects(api, profile, tenancy, counter)
            reader = reader_of(tenancy, identity.application_id, identity.user_id)
            found = [*check_bootstrap_run(reader), *projects]
            print("organization (ListProjects):")
            _print_numbers(api.pages.get("ListProjects", []), profile)
            if reader is not None and not ends_reads(projects):
                keys = online_iam_keys_users(api, profile, tenancy, counter, reader)
                found += keys.findings
                print("keys and people:")
                _print_keys(api.pages, keys)
                print(f"  proof of no application: {keys.no_application}")
                if not ends_reads(keys.findings):
                    policies = online_iam_policies(api, profile, tenancy, counter, reader)
                    found += policies
                    if not ends_reads(policies):
                        found += online_audit_alerts(api, profile, tenancy, counter)
                print("applications, policies (one request of ListRules for each) and alerts:")
                _print_lists(api.pages)
            print(f"requests for the organization: {counter.used}")
    if args.measure_events:
        before = api.date_ns
        if isinstance(profile, list) or keys is None or before is None or ends_reads(tuple(found)):
            print("events: not measured, a finding or a missing Date stopped the reads before them")
        else:
            _measure_events(api, profile, keys, before)
    print("findings:")
    for finding in found:
        place = "" if finding.location is None else finding.location.field
        print(f"  {finding.severity:<18} {finding.code}  {place}  {finding.message}")
    if not found:
        print("  none")
    return int(exit_code_for(found))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
