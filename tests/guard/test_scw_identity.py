"""The identity of the plan key, checked online (plan Z1.2.5h, D5, D9, D13, D14, D17; W1,
W8, W-R6-W-R8, W-V4, W-V6).

Every code of the online phase with a hit and a miss, on answers in the shape of the SDK
(F26) and of the probe of Z1.2.7 (FH4); every value is synthetic.
"""

from collections.abc import Callable
from typing import Any, get_args

import pytest

from infra.domain.guard import scw_identity
from infra.domain.guard.scw_identity import (
    BODY_LIMITS,
    MAX_ORGANIZATION_READS,
    Operation,
    ScwIdentityCheck,
    ScwRequest,
    ScwResponse,
    alerts_request,
    api_key_request,
    check_key_identity,
    events_request,
    http_date_ns,
    key_dates,
    list_request,
    lives_too_long,
    project_request,
    response_finding,
    rfc3339_ns,
    rules_request,
    status_finding,
    stops_reads,
    transport_finding,
    user_request,
)
from infra.domain.guard.scw_profile import IsolatedScwProfile
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from scw_guard_fixtures import (
    ACCESS_KEY,
    ADMIN,
    ANSWER_SECRET,
    APPLICATION,
    CREATED,
    DATE,
    OF_ADMIN,
    OPERATORS,
    ORGANIZATION,
    OTHER_APPLICATION,
    OTHER_PROJECT,
    PROJECT,
    SECRET_KEY,
    USER,
    answer,
    key_body,
    project_body,
    scw_tenancy,
)

PROFILE = IsolatedScwProfile(ACCESS_KEY, SECRET_KEY, ORGANIZATION, PROJECT, "fr-par", "fr-par-1")
OTHER_ORGANIZATION = "0a000000-0000-4000-8000-000000000002"


def check(
    key: ScwResponse | Finding | None = None,
    project: ScwResponse | Finding | None = None,
    tenancy: Tenancy | None = None,
    *,
    second: bool = True,
    bootstrap: bool = False,
) -> ScwIdentityCheck:
    key = answer(key_body()) if key is None else key
    if project is None and second:
        project = answer(project_body())
    return check_key_identity(PROFILE, tenancy or scw_tenancy(), key, project, bootstrap=bootstrap)


def codes(result: ScwIdentityCheck) -> list[str]:
    return [finding.code for finding in result.findings]


def assert_no_values(result: ScwIdentityCheck) -> None:
    # W1, W-R7: no value of the profile or of an answer in a finding or the data.
    text = repr(result) + "".join(f.model_dump_json() for f in result.findings)
    for value in (
        ACCESS_KEY,
        SECRET_KEY,
        ANSWER_SECRET,
        USER,
        OTHER_APPLICATION,
        "description-of-the-key-marker",
    ):
        assert value not in text


# --- requests of the closed list (D17) ---------------------------------------------------------


def test_the_requests_of_one_object_of_the_closed_list() -> None:
    assert api_key_request(ACCESS_KEY) == ScwRequest(
        "GetAPIKey", f"/iam/v1alpha1/api-keys/{ACCESS_KEY}"
    )
    assert project_request(PROJECT) == ScwRequest("GetProject", f"/account/v3/projects/{PROJECT}")
    assert user_request(USER) == ScwRequest("GetUser", f"/iam/v1alpha1/users/{USER}")


REFUSED: dict[str, Callable[[], ScwRequest]] = {
    "key-traversal": lambda: api_key_request(ACCESS_KEY + "/../x"),
    "key-lowercase": lambda: api_key_request(ACCESS_KEY.lower()),
    "key-empty": lambda: api_key_request(""),
    "project-uppercase": lambda: project_request(PROJECT.upper()),
    "project-query": lambda: project_request(PROJECT + "?x=1"),
    "project-key": lambda: project_request(ACCESS_KEY),
    "key-on-project-path": lambda: ScwRequest("GetAPIKey", f"/account/v3/projects/{PROJECT}"),
    "project-on-key-path": lambda: ScwRequest("GetProject", f"/iam/v1alpha1/api-keys/{ACCESS_KEY}"),
    "authority": lambda: ScwRequest("GetProject", f"//evil/account/v3/projects/{PROJECT}"),
    "operation": lambda: ScwRequest("GetGroup", f"/iam/v1alpha1/api-keys/{ACCESS_KEY}"),  # type: ignore[arg-type]
    "user-uppercase": lambda: user_request(USER.upper()),
    "user-empty": lambda: user_request(""),
    "user-traversal": lambda: user_request(USER + "/../x"),
    "user-query": lambda: user_request(USER + "?x=1"),
    "user-key": lambda: user_request(ACCESS_KEY),
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_any_other_request_is_refused_without_its_value(case: str) -> None:
    with pytest.raises(ValueError, match="closed list") as raised:
        REFUSED[case]()
    assert ACCESS_KEY not in str(raised.value)
    assert PROJECT not in str(raised.value)


# --- the pages of the lists in the closed list (plan Z1.2.5b, D11, W-B1, W-B4, W-B18; plan
# Z1.2.5n, D6, W-N1, W-N2; plans Z1.2.5q and Z1.2.5p) ----------------------------------

POLICY = "0f000000-0000-4000-8000-000000000001"
OF_ORGANIZATION = f"?organization_id={ORGANIZATION}&order_by=created_at_asc&page=1&page_size=100"
PAGE_1: dict[str, str] = {
    "ListProjects": "/account/v3/projects" + OF_ORGANIZATION,
    "ListAPIKeys": "/iam/v1alpha1/api-keys" + OF_ORGANIZATION,
    "ListApplications": "/iam/v1alpha1/applications" + OF_ORGANIZATION,
    "ListGroups": "/iam/v1alpha1/groups" + OF_ORGANIZATION,
    "ListPolicies": "/iam/v1alpha1/policies" + OF_ORGANIZATION,
    "ListRules": f"/iam/v1alpha1/rules?policy_id={POLICY}&page=1&page_size=100",
    "ListCustomAlertRules": "/audit-trail/v1alpha1/regions/fr-par/custom-alert-rules"
    f"?organization_id={ORGANIZATION}&page=1&page_size=100",
}
NO_ORDER = ("ListRules", "ListCustomAlertRules")  # the API has no order for them
# Plan Z1.2.5c, D2, D3: the events have a token in place of the number of the page.
AFTER, BEFORE = 1_789_207_500 * 10**9, 1_796_983_500 * 10**9
EVENTS = (
    f"/audit-trail/v1alpha1/regions/fr-par/events?organization_id={ORGANIZATION}"
    "&method_name=CreateAPIKey&recorded_after=2026-09-12T10%3A05%3A00Z"
    "&recorded_before=2026-12-11T10%3A05%3A00Z&order_by=recorded_at_desc&page_size=100"
)


def listing(operation: str, page: int) -> ScwRequest:
    if operation == "ListRules":
        return rules_request(POLICY, page)
    if operation == "ListCustomAlertRules":
        return alerts_request(ORGANIZATION, page)
    return list_request(operation, ORGANIZATION, page)  # type: ignore[arg-type]


@pytest.mark.parametrize("operation", PAGE_1)
def test_a_page_of_a_list_has_one_fixed_form(operation: str) -> None:
    first = listing(operation, 1)
    assert (first.operation, first.path) == (operation, PAGE_1[operation])
    # W-B18, W-N1: the last page is the last request the guard may send.
    assert MAX_ORGANIZATION_READS == 60
    last = listing(operation, MAX_ORGANIZATION_READS)
    assert last.path == PAGE_1[operation].replace("page=1&", "page=60&")


REFUSED_PAGES = [
    ("page=1&", "page=0&"),
    ("page=1&", "page=61&"),
    ("page=1&", "page=01&"),
    ("page=1&", "page=+1&"),
    ("page=1&", "page=&"),
    ("&page=1", ""),
    ("page_size=100", "page_size=99"),
    ("page_size=100", "page_size=1000"),
    ("&page_size=100", ""),
    ("page_size=100", "page_size=100&name=x"),
    ("page_size=100", "page_size=100&editable=true"),
    ("page_size=100", "page_size=100&user_ids=" + USER),
    ("page_size=100", "page_size=100\n"),
    ("-4000-", "-400G-"),
    ("0000-4000-8000", "0000/4000/8000"),
    ("?", "/?"),
]
REFUSED_ORDERS = [
    ("created_at_asc", "created_at_desc"),
    ("&order_by=created_at_asc", ""),
    ("&order_by=created_at_asc&page=1", "&page=1&order_by=created_at_asc"),
    (ORGANIZATION, ORGANIZATION.upper()),
    (ORGANIZATION, ""),
]


@pytest.mark.parametrize(
    ("operation", "old", "new"),
    [
        *((operation, *change) for operation in PAGE_1 for change in REFUSED_PAGES),
        *((one, *change) for one in PAGE_1 if one not in NO_ORDER for change in REFUSED_ORDERS),
        *((one, "&page=1", "&order_by=created_at_asc&page=1") for one in NO_ORDER),
        ("ListCustomAlertRules", "&page=1", "&status=enabled&page=1"),
        ("ListCustomAlertRules", "fr-par", "nl-ams"),
        ("ListCustomAlertRules", "regions/fr-par/", ""),
        ("ListCustomAlertRules", "custom-alert-rules", "alert-rules"),
        ("ListCustomAlertRules", ORGANIZATION, ORGANIZATION.upper()),
        # Plan Z1.2.5p, D3: a filter could hide a key without a date.
        *(
            ("ListAPIKeys", "&page=1", f"&{name}&page=1")
            for name in ("expired=false", "expired=true", f"bearer_id={USER}")
        ),
        ("ListRules", "policy_id", "organization_id"),
        ("ListRules", POLICY, POLICY.upper()),
        ("ListRules", POLICY, ""),
    ],
)
def test_any_other_page_of_a_list_is_refused(operation: str, old: str, new: str) -> None:
    path = PAGE_1[operation].replace(old, new)
    assert path != PAGE_1[operation]
    with pytest.raises(ValueError, match="closed list") as raised:
        ScwRequest(operation, path)  # type: ignore[arg-type]
    assert ORGANIZATION not in str(raised.value) and POLICY not in str(raised.value)


def test_a_page_of_the_events_has_one_fixed_form() -> None:
    first = events_request(ORGANIZATION, "CreateAPIKey", AFTER, BEFORE, None)
    assert (first.operation, first.path) == ("ListEvents", EVENTS)
    # D2, W3: a token adds no parameter, whatever is in it, and is not in ``repr``.
    token = "marker&page_size=1#/../?%41"  # noqa: S105 (synthetic)
    following = events_request(ORGANIZATION, "CreateAPIKey", AFTER, BEFORE, token)
    assert following.path == EVENTS + "&page_token=marker%26page_size%3D1%23%2F..%2F%3F%2541"
    assert "marker" not in repr(following) and "/events" not in repr(following)
    longest = events_request(ORGANIZATION, "CreateAPIKey", AFTER, BEFORE, "~" * 1024)
    assert longest.path.endswith("=" + "~" * 1024)


@pytest.mark.parametrize("token", ["", "marker 1", "marker\n", "marker\ud800", "é", "~" * 1025])
def test_a_token_of_another_form_makes_no_request(token: str) -> None:
    with pytest.raises(ValueError, match="closed list") as raised:
        events_request(ORGANIZATION, "CreateAPIKey", AFTER, BEFORE, token)
    assert "marker" not in repr(raised.value) and raised.value.__context__ is None


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("page_size=100", "page_size=1000"),
        ("page_size=100", "page_size=5"),
        ("&page_size=100", ""),
        ("CreateAPIKey", "DeleteAPIKey"),
        ("CreateAPIKey", "CreateAPIKey&status=200"),
        ("&method_name=CreateAPIKey", ""),
        ("&recorded_after=2026-09-12T10%3A05%3A00Z", ""),
        ("&recorded_before=2026-12-11T10%3A05%3A00Z", ""),
        ("%3A05%3A00Z&order", ":05:00Z&order"),
        ("_desc", "_asc"),
        ("&order_by=recorded_at_desc", ""),
        ("fr-par", "nl-ams"),
        (ORGANIZATION, ORGANIZATION.upper()),
        *(
            ("page_size=100", f"page_size=100&page_token={token}")
            for token in ("", "a&b", "a b", "a%2", "a%20", "a%7F", "a%C3%BC", "a%2f", "~" * 1025)
        ),
        ("page_size=100", "page_size=100&page=1"),
    ],
)
def test_any_other_page_of_the_events_is_refused(old: str, new: str) -> None:
    path = EVENTS.replace(old, new)
    assert path != EVENTS
    with pytest.raises(ValueError, match="closed list"):
        ScwRequest("ListEvents", path)


def test_the_operations_do_not_share_their_paths() -> None:
    paths = {
        **PAGE_1,
        "ListEvents": EVENTS,
        "GetProject": project_request(PROJECT).path,
        "GetQuota": "",
    }
    paths |= {"GetAPIKey": api_key_request(ACCESS_KEY).path, "GetUser": user_request(USER).path}
    for operation in paths:
        for other, path in paths.items():
            if other != operation:
                with pytest.raises(ValueError, match="closed list"):
                    ScwRequest(operation, path)  # type: ignore[arg-type]


def test_every_operation_has_its_path_and_its_limit() -> None:
    # impl-rv Z1.2.5b r1, remark 3: a missing limit would be a KeyError in the request's thread.
    assert set(BODY_LIMITS) == set(scw_identity._PATHS) == set(get_args(Operation))


@pytest.mark.parametrize(
    ("status", "code", "severity", "says"),
    [
        (401, "GUARD-API-004", "blocked", "rejected the key"),
        (403, "GUARD-API-002", "blocked", "refused to "),
        (404, "GUARD-API-003", "error", "Run the command again"),
        (302, "GUARD-API-003", "error", "Run the command again"),
        (500, "GUARD-API-003", "error", "Run the command again"),
    ],
)
@pytest.mark.parametrize("operation", [*PAGE_1, "GetUser", "ListEvents"])
def test_the_status_of_a_list_has_its_own_meaning(
    operation: Any, status: int, code: str, severity: str, says: str
) -> None:
    # W-B4: a 404 is never the code of the key or of the project.
    finding = status_finding(answer(b"", status, ()), operation)
    assert finding is not None and finding.location is not None
    assert (finding.code, finding.severity) == (code, severity)
    assert says in finding.message
    assert finding.location.field == f"scaleway-api {operation}"


@pytest.mark.parametrize(
    ("operation", "says"),
    [
        (
            "ListProjects",
            "projects of the organization: the plan application needs ProjectReadOnly",
        ),
        (
            "ListAPIKeys",
            "refused to list the API keys of the organization: the plan application needs"
            " IAMReadOnly, IAMApplicationReadOnly and IAMUserReadOnly",
        ),
        ("ListApplications", "list the IAM applications of the organization: the plan"),
        ("ListApplications", "needs IAMApplicationReadOnly"),
        ("GetUser", "refused to read a user of project.yaml: the plan application needs IAMUser"),
        ("ListGroups", "IAM groups of the organization: the plan application needs IAMReadOnly"),
        ("ListPolicies", "policies of the organization: the plan application needs IAMPolicyRead"),
        ("ListRules", "rules of an IAM policy: the plan application needs IAMPolicyReadOnly"),
        (
            "ListCustomAlertRules",
            "alerts of Audit Trail: the plan application needs AuditTrailRead",
        ),
        ("ListEvents", "events of Audit Trail: the plan application needs AuditTrailReadOnly"),
        ("GetProject", "the key's or the project's metadata"),
    ],
)
def test_a_403_names_the_missing_permission_set(operation: Any, says: str) -> None:
    finding = status_finding(answer(b"", 403), operation)
    assert finding is not None and says in finding.message
    assert status_finding(answer(b"", 200), operation) is None


# --- a passing key ---------------------------------------------------------------------------


def test_the_plan_key_passes_with_its_data() -> None:
    result = check()
    assert result == ScwIdentityCheck((), APPLICATION, 3300, 3000)


def test_without_the_second_read_the_key_alone_decides() -> None:
    assert check(second=False) == ScwIdentityCheck((), APPLICATION, 3300, 3000)


def test_the_data_is_only_there_without_findings() -> None:
    result = check(project=answer(project_body(), 403))
    assert (codes(result), result.application_id, result.key_lifetime_s) == (
        ["GUARD-API-002"],
        None,
        None,
    )


# --- status before Date (D13, W-V6) -----------------------------------------------------------

STATUSES = [(401, "GUARD-API-004"), (403, "GUARD-API-002"), (500, "GUARD-API-003")]


@pytest.mark.parametrize("dates", [(), (DATE,), (DATE, DATE)], ids=["no-date", "one", "two"])
@pytest.mark.parametrize(
    ("status", "code"),
    [*STATUSES, (404, "GUARD-IDENTITY-008"), (302, "GUARD-API-003"), (204, "GUARD-API-003")],
)
def test_the_status_of_the_key_decides_before_the_date(
    status: int, code: str, dates: tuple[str, ...]
) -> None:
    result = check(answer(key_body(), status, dates), second=False)
    assert codes(result) == [code]
    assert result.findings[0].severity == ("error" if code == "GUARD-API-003" else "blocked")
    assert_no_values(result)


@pytest.mark.parametrize("dates", [(), (DATE, DATE)], ids=["no-date", "two"])
@pytest.mark.parametrize(
    ("status", "code"), [*STATUSES, (404, "GUARD-PROJECT-001"), (301, "GUARD-API-003")]
)
def test_the_status_of_the_project_decides_before_the_date(
    status: int, code: str, dates: tuple[str, ...]
) -> None:
    assert codes(check(project=answer(project_body(), status, dates))) == [code]


@pytest.mark.parametrize("dates", [(), (DATE, DATE)], ids=["no-date", "two"])
@pytest.mark.parametrize("which", ["key", "project"])
def test_an_answer_200_needs_exactly_one_date(which: str, dates: tuple[str, ...]) -> None:
    if which == "key":
        result = check(answer(key_body(), dates=dates))
    else:
        result = check(project=answer(project_body(), dates=dates))
    assert codes(result) == ["GUARD-API-003"]


@pytest.mark.parametrize(
    "date",
    [
        "Fri, 11 Dec 2026 10:05:00 -0000",
        "Fri, 11 Dec 2026 11:05:00 +0100",
        "Friday, 11-Dec-26 10:05:00 GMT",  # RFC 850
        "Fri Dec 11 10:05:00 2026",  # asctime
        "Thu, 11 Dec 2026 10:05:00 GMT",  # the weekday does not fit
        "Fri, 11 dec 2026 10:05:00 GMT",
        "Fri, 31 Nov 2026 10:05:00 GMT",
        "Fri, 11 Dec 2026 10:05:00 UTC",
        " Fri, 11 Dec 2026 10:05:00 GMT",
        "",
    ],
)
def test_a_date_outside_imf_fixdate_is_not_read(date: str) -> None:
    assert http_date_ns(date) is None
    assert codes(check(answer(key_body(), dates=(date,)))) == ["GUARD-API-003"]


def test_the_imf_fixdate_is_read_exactly() -> None:
    assert http_date_ns("Thu, 01 Jan 1970 00:00:01 GMT") == 1_000_000_000
    assert http_date_ns(DATE) == rfc3339_ns("2026-12-11T10:05:00Z")


def test_the_transport_finding_passes_through_and_stops_the_second_read() -> None:
    lost = transport_finding("GetAPIKey")
    result = check(lost, second=False)
    assert (codes(result), result.findings[0].severity) == (["GUARD-API-001"], "error")
    assert stops_reads(lost)
    assert stops_reads(answer(key_body(), 401))
    assert not stops_reads(answer(key_body(), 403))
    assert not stops_reads(answer(key_body(), 404))
    assert not stops_reads(response_finding("GetAPIKey"))
    assert not stops_reads(answer(key_body()))


# --- the body (D5, W-R7) ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"[]",
        b"not json " + ANSWER_SECRET.encode(),
        key_body(access_key=...),
        key_body(access_key=None),
        key_body(access_key=7),
        key_body(application_id=7),
        key_body(created_at=1765447200),
        key_body(user_id=["x"]),
        b'{"secret_key": "' + ANSWER_SECRET.encode() + b'", "access_key": 1}',
    ],
)
def test_a_body_outside_the_model_is_api_003_without_values(body: bytes) -> None:
    result = check(answer(body), second=False)
    assert codes(result) == ["GUARD-API-003"]
    assert_no_values(result)
    assert ANSWER_SECRET not in repr(answer(body))  # the body is never in repr


@pytest.mark.parametrize(
    "body", [b"{}", project_body(id=None), project_body(organization_id=1), b"\xff"]
)
def test_a_project_outside_the_model_is_api_003(body: bytes) -> None:
    assert codes(check(project=answer(body))) == ["GUARD-API-003"]


def test_unknown_fields_of_the_api_are_ignored() -> None:
    body = key_body(new_field={"deny": True}, tags=["a"])
    assert check(answer(body)) == ScwIdentityCheck((), APPLICATION, 3300, 3000)


# --- the key (D9, W-R6) -----------------------------------------------------------------------


def test_an_answer_about_another_key_is_identity_008() -> None:
    other = "SCW" + "1" * 17
    result = check(answer(key_body(access_key=other)), second=False)
    assert codes(result) == ["GUARD-IDENTITY-008"]
    assert other not in repr(result)


BEARERS = [
    pytest.param({"user_id": USER}, id="user-and-application"),
    pytest.param({"application_id": None, "user_id": USER}, id="user"),
    pytest.param({"application_id": None}, id="neither"),
    pytest.param({"application_id": ...}, id="missing"),
    pytest.param({"application_id": ""}, id="empty"),
    pytest.param({"application_id": OTHER_APPLICATION}, id="other-application"),
    pytest.param({"application_id": APPLICATION.upper()}, id="not-canonical"),
]


@pytest.mark.parametrize("changes", BEARERS)
def test_a_bearer_other_than_a_plan_application_is_identity_001(changes: dict[str, object]) -> None:
    result = check(answer(key_body(**changes)))
    assert codes(result) == ["GUARD-IDENTITY-001"]
    assert_no_values(result)


def without_applications() -> Tenancy:
    tenancy = scw_tenancy()
    identities = tenancy.project.identities
    assert identities.scaleway is not None
    operators = tuple(
        operator.model_copy(update={"application_id": None})
        for operator in identities.scaleway.operators
    )
    scaleway = identities.scaleway.model_copy(update={"operators": operators})
    project = tenancy.project.model_copy(
        update={"identities": identities.model_copy(update={"scaleway": scaleway})}
    )
    return Tenancy(tenancy.client, project, tenancy.project_dir)


# --- whose run the bootstrap stage is: read from the bearer, never from a flag ------------------

ONLY_BOOTSTRAP = [
    # The bearer, and whether it passes on the bootstrap stage and on an environment.
    pytest.param(OF_ADMIN, True, False, id="administrator"),
    pytest.param({**OF_ADMIN, "application_id": ""}, True, False, id="administrator-by-value"),
    pytest.param({}, True, True, id="plan-application"),
    pytest.param({**OF_ADMIN, "user_id": OPERATORS[0]}, False, False, id="operator"),
    pytest.param({**OF_ADMIN, "user_id": APPLICATION}, False, False, id="stranger"),
    pytest.param({"user_id": ADMIN}, False, False, id="administrator-and-application"),
    pytest.param({"application_id": ADMIN}, False, False, id="application-with-his-id"),
    pytest.param({"application_id": OTHER_APPLICATION}, False, False, id="other-application"),
    pytest.param({"application_id": None}, False, False, id="nobody"),
]


@pytest.mark.parametrize("bootstrap", [True, False], ids=["bootstrap", "environment"])
@pytest.mark.parametrize(("bearer", "on_bootstrap", "on_environment"), ONLY_BOOTSTRAP)
def test_an_administrators_key_passes_on_the_bootstrap_stage_only(
    bearer: dict[str, object], on_bootstrap: bool, on_environment: bool, bootstrap: bool
) -> None:
    result = check(answer(key_body(**bearer)), bootstrap=bootstrap)
    if on_bootstrap if bootstrap else on_environment:
        application, user = (None, ADMIN) if bearer else (APPLICATION, None)
        assert result == ScwIdentityCheck((), application, 3300, 3000, user)
        return
    assert codes(result) == ["GUARD-IDENTITY-001"]
    assert ("bootstrap administrator" in result.findings[0].message) == bootstrap
    assert_no_values(result)


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"expires_at": "2026-12-11T11:00:00.000000001Z"}, "GUARD-SESSION-001"),
        ({"expires_at": None}, "GUARD-SESSION-004"),
        ({"expires_at": "x"}, "GUARD-SESSION-005"),
        ({"expires_at": "2026-12-11T10:05:01Z"}, "GUARD-SESSION-006"),
        ({"default_project_id": None}, "GUARD-PROJECT-001"),
    ],
)
def test_the_key_of_an_administrator_follows_the_same_rules(
    changes: dict[str, object], expected: str
) -> None:
    result = check(answer(key_body(**OF_ADMIN, **changes)), bootstrap=True)
    assert (codes(result), result.user_id) == ([expected], None)
    assert "administrator" in result.findings[0].message  # what this bearer does, too


def test_the_first_bootstrap_needs_no_application_in_project_yaml() -> None:
    # Nobody has an application_id yet: normal here, so never GUARD-IDENTITY-007.
    before = without_applications()
    result = check(answer(key_body(**OF_ADMIN)), tenancy=before, bootstrap=True)
    assert (result.findings, result.user_id) == ((), ADMIN)
    result = check(tenancy=before, bootstrap=True)
    assert codes(result) == ["GUARD-IDENTITY-001"]
    assert "application_id" in result.findings[0].message


@pytest.mark.parametrize("changes", [{}, {"user_id": USER}], ids=["plan-key", "user-key"])
def test_no_operator_with_an_application_is_identity_007_alone(changes: dict[str, object]) -> None:
    # W-V6: -007 instead of -001, whatever the bearer.
    result = check(answer(key_body(**changes)), tenancy=without_applications())
    assert codes(result) == ["GUARD-IDENTITY-007"]


@pytest.mark.parametrize(
    "changes",
    [
        {"created_at": None},
        {"expires_at": None},
        {"created_at": ...},
        {"expires_at": ...},
        {"created_at": None, "expires_at": None},
    ],
)
def test_a_key_without_both_dates_is_session_004(changes: dict[str, object]) -> None:
    assert codes(check(answer(key_body(**changes)))) == ["GUARD-SESSION-004"]


UNREADABLE = [
    "2026-12-11T10:55:00",  # no time zone
    "20261211T105500Z",
    "2026-W50-5T10:55:00Z",
    "2026-12-11 10:55:00Z",
    "2026-12-11t10:55:00z",
    "2026-12-11T10:55Z",
    "2026-12-11T10:55:00.Z",
    "2026-12-11T10:55:00.1234567890Z",  # a tenth fraction digit
    "2026-12-11T10:55:00+0000",
    "2026-12-11T10:55:00+24:00",
    "2026-12-11T10:55:00+01:60",
    "2026-13-11T10:55:00Z",
    "2026-12-11T10:55:60Z",
    "2026-12-11T10:55:00Z ",
    "",
]


def test_the_dates_of_any_key_are_judged_by_one_function() -> None:
    # Plan Z1.2.5p, D17: also for the keys on the list of the organization.
    created, expires = rfc3339_ns(CREATED), rfc3339_ns("2026-12-11T11:00:00Z")
    assert created is not None and expires is not None
    assert key_dates(CREATED, "2026-12-11T11:00:00Z") == (created, expires)
    assert not lives_too_long((created, expires)) and lives_too_long((created, expires + 1))
    for dates in ((None, CREATED), (CREATED, None), (None, "x")):
        assert key_dates(*dates) == "GUARD-SESSION-004"
    for unreadable in (("x", CREATED), (CREATED, ""), (CREATED, CREATED)):
        assert key_dates(*unreadable) == "GUARD-SESSION-005"


@pytest.mark.parametrize("value", UNREADABLE)
@pytest.mark.parametrize("name", ["created_at", "expires_at"])
def test_an_unreadable_date_is_session_005(name: str, value: str) -> None:
    assert rfc3339_ns(value) is None
    assert codes(check(answer(key_body(**{name: value})))) == ["GUARD-SESSION-005"]


@pytest.mark.parametrize(
    ("value", "nanoseconds"),
    [
        ("2026-12-11T10:55:00Z", 0),
        ("2026-12-11T10:55:00.5Z", 500_000_000),
        ("2026-12-11T10:55:00.123456Z", 123_456_000),
        ("2026-12-11T10:55:00.123456789Z", 123_456_789),
        ("2026-12-11T10:55:00+00:00", 0),
        ("2026-12-11T11:55:00+01:00", 0),
        ("2026-12-11T09:55:00-01:00", 0),
    ],
)
def test_a_readable_date_is_read_exactly(value: str, nanoseconds: int) -> None:
    base = rfc3339_ns("2026-12-11T10:55:00Z")
    assert base is not None
    assert rfc3339_ns(value) == base + nanoseconds


@pytest.mark.parametrize("expires", [CREATED, "2026-12-11T09:59:59Z"])
def test_a_key_that_expires_before_it_was_created_is_session_005(expires: str) -> None:
    result = check(answer(key_body(expires_at=expires)))
    assert codes(result) == ["GUARD-SESSION-005"]


@pytest.mark.parametrize(
    ("expires", "found"),
    [
        ("2026-12-11T11:00:00Z", []),  # 3600 s
        ("2026-12-11T11:00:00.000000001Z", ["GUARD-SESSION-001"]),  # 3600 s + 1 ns
        ("2026-12-11T11:00:00.000001Z", ["GUARD-SESSION-001"]),  # 3600 s + 1 us
        ("2026-12-11T11:00:05Z", ["GUARD-SESSION-001"]),  # no tolerance of ADR-048
        ("2026-12-11T12:00:00+01:00", []),  # 3600 s with an offset
    ],
)
def test_a_key_longer_than_one_hour_is_session_001(expires: str, found: list[str]) -> None:
    result = check(answer(key_body(expires_at=expires)))
    assert codes(result) == found
    if found:
        assert "margin below one hour" in result.findings[0].message  # W-V8
    else:
        assert result.key_lifetime_s == 3600


@pytest.mark.parametrize(
    ("date", "found"),
    [
        ("Fri, 11 Dec 2026 10:54:58 GMT", []),
        ("Fri, 11 Dec 2026 10:54:59 GMT", ["GUARD-SESSION-006"]),  # expires = Date + 1 s
        ("Fri, 11 Dec 2026 10:55:00 GMT", ["GUARD-SESSION-006"]),
        ("Fri, 11 Dec 2026 12:00:00 GMT", ["GUARD-SESSION-006"]),
    ],
)
def test_a_key_that_expires_within_a_second_of_date_is_session_006(
    date: str, found: list[str]
) -> None:
    result = check(answer(key_body(), dates=(date,)))
    assert codes(result) == found
    if not found:
        assert result.expires_in_s == 2


def test_the_expiry_counts_its_fraction_against_the_key() -> None:
    body = key_body(expires_at="2026-12-11T10:54:59.000000001Z")
    result = check(answer(body, dates=("Fri, 11 Dec 2026 10:54:58 GMT",)))
    assert (codes(result), result.expires_in_s) == ([], 2)  # rounded up, as for AWS


def test_a_long_and_expired_key_has_both_findings() -> None:
    body = key_body(created_at="2026-12-11T08:00:00Z", expires_at="2026-12-11T10:00:00Z")
    assert codes(check(answer(body))) == ["GUARD-SESSION-001", "GUARD-SESSION-006"]


@pytest.mark.parametrize(
    "changes", [{"default_project_id": OTHER_PROJECT}, {"default_project_id": None}]
)
def test_a_key_of_another_project_is_project_001(changes: dict[str, object]) -> None:
    result = check(answer(key_body(**changes)), second=False)
    assert codes(result) == ["GUARD-PROJECT-001"]
    assert "default project of the key" in result.findings[0].message


def test_every_finding_of_the_key_comes_at_once() -> None:
    body = key_body(user_id=USER, expires_at=None, default_project_id=OTHER_PROJECT)
    result = check(answer(body), answer(project_body(organization_id=OTHER_ORGANIZATION)))
    assert sorted(codes(result)) == [
        "GUARD-ACCOUNT-001",
        "GUARD-IDENTITY-001",
        "GUARD-PROJECT-001",
        "GUARD-SESSION-004",
    ]
    assert_no_values(result)


# --- the project (D14) ------------------------------------------------------------------------


def test_another_project_and_another_organization() -> None:
    result = check(project=answer(project_body(id=OTHER_PROJECT)))
    assert codes(result) == ["GUARD-PROJECT-001"]
    result = check(project=answer(project_body(organization_id=OTHER_ORGANIZATION)))
    assert codes(result) == ["GUARD-ACCOUNT-001"]
    assert "organization" in result.findings[0].message


def test_the_findings_say_what_to_do_and_name_the_read() -> None:
    result = check(answer(key_body(), 403), answer(project_body(), 401))
    assert [f.location.field if f.location else None for f in result.findings] == [
        "scaleway-api GetAPIKey",
        "scaleway-api GetProject",
    ]
    assert "IAMReadOnly" in result.findings[0].message
    assert "Issue a new plan key" in result.findings[1].message
