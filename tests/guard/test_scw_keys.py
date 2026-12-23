"""The keys, applications and people of the Scaleway organization (plan Z1.2.5p, D3-D5, D10,
D14, D15, D17, D19; W-B3, W-B4, W-B6-W-B8, W-B15, W-A1-W-A5, W-S1-W-S11; ADR-029 P1-P3, A1).

Every code with a hit and a miss on answers in the form of the SDK, read with the models of the
pages; who sends the requests is in tests/app/test_scw_guard.py. Every value is synthetic.
"""

from collections.abc import Sequence
from typing import Any

import pytest

from infra.domain.guard.scw_identity import ScwResponse, transport_finding
from infra.domain.guard.scw_keys import (
    ApplicationAnswer,
    KeysCheck,
    ListedKey,
    applications_query,
    check_applications,
    check_keys,
    check_user,
    keys_query,
    no_application,
    people,
)
from infra.domain.guard.scw_lists import CompleteList, PartialList, add_page
from infra.domain.guard.scw_policies import reader_of
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from scw_guard_fixtures import (
    ACCESS_KEY,
    ADMIN,
    ANSWER_SECRET,
    APPLICATION,
    CREATED,
    DATE,
    EXPIRES,
    IAM_MARK,
    OF_ADMIN,
    OPERATORS,
    ORGANIZATION,
    OTHER_APPLICATION,
    PERSON_MARK,
    TOOL_PROFILE_OF_PLAN,
    Json,
    access_key,
    answer,
    application,
    iam_id,
    list_body,
    listed_key,
    scw_tenancy,
    two_applications,
    user_body,
    with_identities,
)

OTHER_ORGANIZATION = "0a000000-0000-4000-8000-000000000002"
STRANGER, STRANGE_APPLICATION = iam_id(98), iam_id(99)
LATER = "Fri, 11 Dec 2026 10:20:00 GMT"
OP_0, OP_1 = "operators[0].user_id", "operators[1].user_id"
APP_0, APP_1 = "operators[0].application_id", "operators[1].application_id"
ADMIN_0 = "bootstrap_admins[0].user_id"
KEYS, APPLICATIONS = "scaleway-api ListAPIKeys", "scaleway-api ListApplications"
MARKS = (
    *(ACCESS_KEY, access_key(1), access_key(2), ANSWER_SECRET, IAM_MARK, PERSON_MARK),
    *(APPLICATION, OTHER_APPLICATION, STRANGER, STRANGE_APPLICATION, ADMIN, *OPERATORS),
    *(ORGANIZATION, OTHER_ORGANIZATION, "192.0.2.1", "key-marker", "2026-12-11"),
)


def of_user(number: int, user_id: str, **changes: object) -> Json:
    return listed_key(number, **{"application_id": None, "user_id": user_id, **changes})


def assert_no_values(*shown: object) -> None:
    # W-S7: neither in a finding nor in ``repr``, which pytest prints for a failed comparison.
    rows = [one for each in shown if isinstance(each, tuple) for one in each]
    said = repr(shown) + "".join(one.model_dump_json() for one in rows if isinstance(one, Finding))
    assert not [mark for mark in MARKS if mark in said]


def check(
    *keys: Json,
    tenancy: Tenancy | None = None,
    pages: Sequence[ScwResponse] | None = None,
    own: Json | None = None,
    user_id: str | None = None,
) -> KeysCheck:
    """The rules on the profile's key and ``keys`` on one page, or on ``pages``, read by the plan
    application or, with ``user_id``, by that administrator."""
    query = keys_query(ORGANIZATION)
    listed = [own or listed_key(0, **(OF_ADMIN if user_id else {})), *keys]
    reader = reader_of(tenancy or scw_tenancy(), None if user_id else APPLICATION, user_id)
    assert reader is not None
    step: Any = PartialList()
    for page in pages or [answer(list_body("api_keys", listed))]:
        step = add_page(step, page, query)
        assert_no_values(step)
    if isinstance(step, Finding):
        return KeysCheck((step,), None)
    assert isinstance(step, CompleteList)
    result = check_keys(TOOL_PROFILE_OF_PLAN, tenancy or scw_tenancy(), reader, step)
    assert_no_values(result, result.findings)
    return result


def places(found: Sequence[Finding]) -> list[tuple[str, str]]:
    result = []
    for one in found:
        assert one.source == "guard"
        assert one.severity == ("error" if one.code == "GUARD-API-003" else "blocked")
        assert "ADR" not in one.message and "Z1." not in one.message  # W-P1
        assert one.location is not None and one.location.field is not None
        place = one.location.field.removeprefix("identities.scaleway.")
        result.append((one.code.removeprefix("GUARD-"), place))
    return result


def active(result: KeysCheck) -> list[str] | None:
    return None if result.active is None else [key.access_key for key in result.active]


# --- which keys are active (D3; W-B15, W-A4, W-A5) -----------------------------------------------

FOREIGN = [("ORG-003", KEYS)]


def test_the_key_of_the_profile_alone_passes() -> None:
    result = check()
    assert (result.findings, active(result)) == ((), [ACCESS_KEY])
    assert result.active is not None
    (key,) = result.active
    assert (key.application_id, key.user_id) == (APPLICATION, None)
    assert (key.created_at, key.expires_at) == (CREATED, EXPIRES)
    assert (repr(key), str(key)) == ("ListedKey()", "")


@pytest.mark.parametrize(
    ("expires", "is_active"),
    [
        ("2026-12-11T10:04:59Z", False),
        ("2026-12-11T10:05:00Z", False),  # equal to Date
        ("2026-12-11T11:05:00+01:00", False),
        ("2026-12-11T10:05:00.000000001Z", True),
        (None, True),
        (..., True),
        ("", True),
        ("yesterday", True),
    ],
)
def test_only_a_readable_expiry_up_to_date_makes_a_key_expired(
    expires: object, is_active: bool
) -> None:
    result = check(
        listed_key(1, application_id=STRANGE_APPLICATION, expires_at=expires),
        of_user(2, ADMIN, created_at=None, expires_at="2026-12-11T10:00:01Z"),
    )
    # D4: a key of someone else has no code of its dates.
    assert places(result.findings) == (FOREIGN if is_active else [])
    assert active(result) == [ACCESS_KEY, *([access_key(1)] if is_active else [])]


def test_the_date_of_the_first_page_decides() -> None:
    late = listed_key(1, application_id=STRANGE_APPLICATION, expires_at="2026-12-11T10:10:00Z")
    first, second = (
        answer(list_body("api_keys", [each], 2), dates=(date,))
        for each, date in ((listed_key(), DATE), (late, LATER))
    )
    result = check(pages=[first, second])
    assert (places(result.findings), active(result)) == (FOREIGN, [ACCESS_KEY, access_key(1)])


# --- whose keys they are (D4; W-B8, W-S3, W-S5) --------------------------------------------------


@pytest.mark.parametrize(
    "bearer",
    [
        # C27: a key of a foreign application, three hours old and still active.
        {"application_id": STRANGE_APPLICATION, "created_at": "2026-12-11T07:05:00Z"},
        {"application_id": None, "user_id": STRANGER},  # a user off the lists, the owner too
        {"user_id": OPERATORS[0]},  # both
        {"application_id": None},  # neither
        {"application_id": "", "user_id": ""},
        {"application_id": ..., "user_id": ...},
        {"application_id": OPERATORS[0]},  # W-S3: the identifier of the other kind
        {"application_id": None, "user_id": APPLICATION},
        {"application_id": STRANGE_APPLICATION, "created_at": None, "expires_at": None},
    ],
)
def test_an_active_key_of_anyone_else_is_org_003_alone(bearer: dict[str, object]) -> None:
    result = check(listed_key(1, **bearer))
    assert places(result.findings) == FOREIGN
    assert "has 1 active API key(s)" in result.findings[0].message
    assert active(result) == [ACCESS_KEY, access_key(1)]


@pytest.mark.parametrize("nobody", [None, "", ...], ids=["null", "empty", "missing"])
def test_the_bearer_is_read_by_value(nobody: object) -> None:
    keys = [listed_key(1, user_id=nobody), of_user(2, OPERATORS[1], application_id=nobody)]
    assert check(*keys).findings == ()


def test_the_plan_application_of_another_operator_passes() -> None:
    key = listed_key(1, application_id=OTHER_APPLICATION)
    assert check(key, tenancy=two_applications()).findings == ()
    assert places(check(key).findings) == FOREIGN


# --- the dates of the keys of our people and applications (D17; W-B6, W-A1, W-A2) ----------------

DATES = [
    ({"expires_at": "2026-12-11T11:00:00Z"}, None),  # 3600 s
    ({"expires_at": "2026-12-11T11:00:00.000000001Z"}, "SESSION-001"),
    ({"expires_at": "2026-12-11T12:00:00Z"}, "SESSION-001"),
    ({"created_at": None}, "SESSION-004"),
    ({"expires_at": None}, "SESSION-004"),
    ({"created_at": "x"}, "SESSION-005"),
    ({"expires_at": "x"}, "SESSION-005"),
    ({"created_at": EXPIRES}, "SESSION-005"),  # expires when it was created
]
BEARERS = [
    ({"application_id": APPLICATION}, APP_0),  # W-S5: another key of the profile's application
    ({"application_id": OTHER_APPLICATION}, APP_1),
    ({"application_id": None, "user_id": OPERATORS[0]}, OP_0),
    ({"application_id": None, "user_id": OPERATORS[1]}, OP_1),
]


@pytest.mark.parametrize(("bearer", "place"), BEARERS)
@pytest.mark.parametrize(("dates", "code"), DATES)
def test_a_key_of_our_own_lives_at_most_one_hour(
    dates: dict[str, object], code: str | None, bearer: dict[str, object], place: str
) -> None:
    result = check(listed_key(1, **bearer, **dates), tenancy=two_applications())
    assert places(result.findings) == ([] if code is None else [(code, place)])
    assert active(result) == [ACCESS_KEY, access_key(1)]
    for one in result.findings:
        assert "key of the Scaleway profile" not in one.message
        assert "issue a new one" in one.message


def test_the_key_of_the_profile_is_not_judged_again() -> None:
    # Its dates belong to the phase of the key; here it only has to be active (W-S2).
    own = listed_key(created_at="2026-12-11T07:00:00Z")
    assert check(own=own).findings == ()


def test_several_keys_of_one_person_are_one_finding_with_their_number() -> None:
    result = check(*(of_user(n, OPERATORS[0], expires_at=None) for n in (1, 2)))
    assert places(result.findings) == [("SESSION-004", OP_0)]
    assert "has 2 active API key(s)" in result.findings[0].message


@pytest.mark.parametrize(
    ("dates", "extra"),
    [
        ({"expires_at": "2026-12-11T10:30:00Z"}, []),
        ({"expires_at": "2026-12-11T12:00:00Z"}, ["SESSION-001"]),
        ({"expires_at": None}, ["SESSION-004"]),
        ({"expires_at": "x"}, ["SESSION-005"]),
    ],
)
def test_any_active_key_of_an_administrator_blocks(
    dates: dict[str, object], extra: list[str]
) -> None:
    # D10, C29, C38; W-A2: no advice to issue a new key, which would block again.
    result = check(of_user(1, ADMIN, **dates))
    assert places(result.findings) == [(code, ADMIN_0) for code in ["IDENTITY-011", *extra]]
    assert not [one for one in result.findings if "issue a new" in one.message]


# --- when the list proves nothing (D15, D19; W-S1, W-S2, W-S4, W-S10, W-S11) ---------------------


def test_a_list_without_the_key_of_the_profile_is_api_006() -> None:
    for keys in ([], [listed_key(1)], [of_user(1, STRANGER)]):
        result = check(pages=[answer(list_body("api_keys", keys))])
        assert (places(result.findings), result.active) == ([("API-006", KEYS)], None)


@pytest.mark.parametrize(
    "changes",
    [
        {"expires_at": "2026-12-11T10:05:00Z"},
        {"application_id": OTHER_APPLICATION},
        {"application_id": None},
        {"application_id": None, "user_id": OPERATORS[0]},
        {"user_id": OPERATORS[0]},
    ],
)
def test_an_entry_of_the_profile_unlike_the_key_read_before_is_api_003(
    changes: dict[str, Any],
) -> None:
    result = check(of_user(1, STRANGER), own=listed_key(**changes))
    assert (places(result.findings), result.active) == ([("API-003", KEYS)], None)
    assert "Run the command again" in result.findings[0].message


@pytest.mark.parametrize(
    "changes",
    [
        {"access_key": ACCESS_KEY.lower()},
        {"access_key": "../users"},
        {"access_key": None},
        {"access_key": ACCESS_KEY},  # twice
        {"application_id": "../users"},
        {"application_id": APPLICATION.upper()},
        {"application_id": None, "user_id": PERSON_MARK},
        {"user_id": 7},
        {"created_at": 7},
    ],
)
def test_a_key_outside_the_model_is_api_003(changes: dict[str, object]) -> None:
    result = check({**listed_key(1), **changes})
    assert (places(result.findings), result.active) == ([("API-003", KEYS)], None)


def replaced(new: Json, second_date: str = LATER) -> list[ScwResponse]:
    """Two pages of three keys. Between them an old key was deleted and ``new`` was issued: the
    key on their border is on neither, and ``total_count`` agrees."""
    first = [listed_key(), listed_key(1, expires_at="2026-12-11T10:01:00Z")]
    return [
        answer(list_body("api_keys", first, 3)),
        answer(list_body("api_keys", [new], 3), dates=(second_date,)),
    ]


@pytest.mark.parametrize(
    ("created", "changed"),
    [
        ("2026-12-11T10:05:00Z", False),  # equal to Date of the first page
        ("2026-12-11T10:05:00.000000001Z", True),
        ("2026-12-11T10:06:00Z", True),  # earlier than Date of the second page
        ("2026-12-11T11:05:01+01:00", True),
        ("2026-12-11T11:05:00+01:00", False),
        (None, False),
    ],
)
def test_a_key_issued_between_two_pages_makes_the_list_no_proof(
    created: str | None, changed: bool
) -> None:
    new = listed_key(2, created_at=created, expires_at="2026-12-11T10:30:00Z")
    result = check(pages=replaced(new))
    if changed:
        assert (places(result.findings), result.active) == ([("API-003", KEYS)], None)
        assert "Run the command again" in result.findings[0].message
    else:
        assert active(result) == [ACCESS_KEY, access_key(2)]
        expected = [("SESSION-004", APP_0)] if created is None else []
        assert places(result.findings) == expected


@pytest.mark.parametrize(
    "new",
    [
        listed_key(2, application_id=STRANGE_APPLICATION, created_at="2026-12-11T10:06:00Z"),
        # Expired against Date by its other date: read before the filter of the active keys.
        of_user(2, STRANGER, created_at="2026-12-11T10:06:00Z", expires_at=CREATED),
    ],
    ids=["foreign", "expired"],
)
def test_the_new_key_counts_whoever_bears_it_and_whether_it_is_active(new: Json) -> None:
    result = check(pages=replaced(new))
    assert (places(result.findings), result.active) == ([("API-003", KEYS)], None)


def test_on_one_page_a_key_newer_than_date_is_no_change() -> None:
    new = listed_key(1, created_at="2026-12-11T10:05:01Z", expires_at="2026-12-11T10:30:00Z")
    assert check(new).findings == ()


def test_the_result_does_not_depend_on_the_order_of_the_keys() -> None:
    # W-P3; only ``active`` keeps the order of the API (W-A5).
    keys = [
        of_user(1, ADMIN, expires_at="x"),
        of_user(2, OPERATORS[1], expires_at=None),
        listed_key(3, expires_at="2026-12-11T12:00:00Z"),
        of_user(4, STRANGER),
        listed_key(),
    ]
    one, other = (check(pages=[answer(list_body("api_keys", k))]) for k in (keys, keys[::-1]))
    assert len(one.findings) == 5
    assert one.findings == other.findings
    assert active(one) == (active(other) or [])[::-1]


# --- the applications (D4, D15; W-B3) ------------------------------------------------------------


def applications(
    *objects: Json, tenancy: Tenancy | None = None, user_id: str | None = None
) -> list[tuple[str, str]]:
    tenancy = tenancy or scw_tenancy()
    reader = reader_of(tenancy, None if user_id else APPLICATION, user_id)
    assert reader is not None
    step = add_page(
        PartialList[ApplicationAnswer](),
        answer(list_body("applications", objects)),
        applications_query(ORGANIZATION),
    )
    if isinstance(step, Finding):
        return places([step])
    assert isinstance(step, CompleteList)
    found = check_applications(tenancy, reader, step)
    assert_no_values(step, step.objects, found)
    if found and found[0].code == "GUARD-ORG-002":
        said = found[0].message
        assert f"has {sum(one != OURS for one in objects)} IAM application(s)" in said
        assert said.index("Delete") < said.index("application_id of its operator")  # S3
        # In the first bootstrap both ways out of an interrupted apply, else neither.
        assert ("go on with the plan key" in said) == (user_id is not None)
        assert ("without a working policy" in said) == (user_id is not None)
    return places(found)


OURS = application(APPLICATION)


def test_only_the_applications_of_project_yaml_may_exist() -> None:
    # An operator without application_id, and one whose application is not there yet, pass.
    assert applications(OURS) == applications(OURS, tenancy=two_applications()) == []
    other = application(OTHER_APPLICATION)
    assert applications(OURS, other, tenancy=two_applications()) == []
    assert applications(other, OURS) == [("ORG-002", APPLICATIONS)]
    strange = application(STRANGE_APPLICATION)
    assert applications(OURS, application(OPERATORS[0])) == [("ORG-002", APPLICATIONS)]
    assert applications(OURS, strange, other) == [("ORG-002", APPLICATIONS)]


def test_a_list_without_the_application_of_the_key_is_api_006() -> None:
    assert applications() == [("API-006", APPLICATIONS)]
    both = [("ORG-002", APPLICATIONS), ("API-006", APPLICATIONS)]
    strange = [application(STRANGE_APPLICATION), application(STRANGER)]
    assert applications(*strange) == both


@pytest.mark.parametrize("changes", [{"organization_id": OTHER_ORGANIZATION}, {"id": 7}])
def test_an_application_outside_the_question_is_api_003(changes: dict[str, object]) -> None:
    assert applications(OURS, {**OURS, "id": iam_id(1), **changes}) == [("API-003", APPLICATIONS)]


# --- the first bootstrap: the key of an administrator reads -------------------------------------

EXISTS = ("BOOTSTRAP-002", KEYS)


def test_the_key_of_the_administrator_alone_passes_when_it_reads() -> None:
    result = check(user_id=ADMIN)
    assert (result.findings, active(result)) == ((), [ACCESS_KEY])
    operator = of_user(1, OPERATORS[0], expires_at="2026-12-11T10:30:00Z")
    assert check(operator, user_id=ADMIN).findings == ()


@pytest.mark.parametrize("number", [1, 2])
def test_only_the_one_key_that_reads_is_excused(number: int) -> None:
    # A secret of another key in the profile: the API knows the secret, the guard ``access_key``.
    # A second administrator's key counts the same, and so does the plan key's run beside one.
    identities = scw_tenancy().project.identities.scaleway
    assert identities is not None
    entry = identities.bootstrap_admins[0]
    admins = (entry, entry.model_copy(update={"user_id": STRANGER}))
    tenancy = with_identities(bootstrap_admins=admins)
    more = [of_user(n, (ADMIN, STRANGER)[n - 1]) for n in range(1, number + 1)]
    expected = [("IDENTITY-011", f"bootstrap_admins[{n}].user_id") for n in range(number)]
    for user_id in (ADMIN, None):
        assert places(check(*more, tenancy=tenancy, user_id=user_id).findings) == expected


@pytest.mark.parametrize(
    ("changes", "found"),
    [
        ({}, [EXISTS]),
        ({"application_id": STRANGE_APPLICATION}, [EXISTS, *FOREIGN]),
        ({"user_id": ADMIN}, [EXISTS, *FOREIGN]),  # two bearers
        ({"expires_at": "2026-12-11T10:04:59Z"}, []),
        ({"application_id": STRANGE_APPLICATION, "expires_at": DATE}, [EXISTS, *FOREIGN]),
    ],
    ids=["plan", "stranger", "both", "expired", "undated"],
)
def test_an_active_key_of_an_application_is_no_first_bootstrap(
    changes: dict[str, object], found: list[tuple[str, str]]
) -> None:
    result = check(listed_key(1, **changes), user_id=ADMIN)
    assert sorted(places(result.findings)) == sorted(found)
    assert no_application(result.active, CompleteList((), 1, 0)) == (not found)
    # Read by the plan application, a key of it is one of its own.
    assert EXISTS not in places(check(listed_key(2, **changes)).findings)


@pytest.mark.parametrize(
    "changes",
    [
        {"application_id": APPLICATION, "user_id": None},
        {"user_id": OPERATORS[0]},
        {"user_id": None},
        {"application_id": APPLICATION},
        {"expires_at": "2026-12-11T10:05:00Z"},
    ],
)
def test_the_administrators_own_entry_must_be_as_it_was_read(changes: dict[str, object]) -> None:
    result = check(own=listed_key(0, **{**OF_ADMIN, **changes}), user_id=ADMIN)
    assert (places(result.findings), result.active) == ([("API-003", KEYS)], None)


def test_an_application_is_no_first_bootstrap_and_none_is_no_missing_anchor() -> None:
    assert applications(user_id=ADMIN) == []
    exists, strange = ("BOOTSTRAP-002", APPLICATIONS), ("ORG-002", APPLICATIONS)
    assert applications(OURS, user_id=ADMIN) == [exists]
    assert applications(application(STRANGER), user_id=ADMIN) == [strange]
    assert applications(OURS, application(STRANGER), user_id=ADMIN) == [strange, exists]


def test_the_block_of_an_existing_application_names_two_different_ways_out() -> None:
    # The second one only after an interrupted apply: deleting the applications is no way back to
    # the run of an administrator.
    said = check(listed_key(1), user_id=ADMIN).findings[0].message
    assert said.index("plan key") < said.index("interrupted")
    assert "delete the key of the administrator" in said


def test_the_proof_of_no_application_needs_both_whole_lists() -> None:
    nothing = CompleteList[ApplicationAnswer]((), 1, 0)
    one = CompleteList((ApplicationAnswer(id=APPLICATION, organization_id=ORGANIZATION),), 1, 0)
    lost = transport_finding("ListApplications")
    keys = check(user_id=ADMIN).active
    assert no_application(keys, nothing)
    assert not no_application(None, nothing)
    assert not no_application(keys, one)
    assert not no_application(keys, lost)


# --- the people (D5, D14; W-B4, W-B7) ------------------------------------------------------------


def test_every_person_of_project_yaml_is_read_once() -> None:
    # OPERATORS[1] is in apply too, and a plan application is no person.
    everyone = [(one.identifier, one.place) for one in people(two_applications())]
    base = "identities.scaleway."
    expected = [(OPERATORS[0], OP_0), (OPERATORS[1], OP_1), (ADMIN, ADMIN_0)]
    assert everyone == [(one, base + place) for one, place in expected]


def person(given: ScwResponse | Finding) -> tuple[list[tuple[str, str]], str]:
    """The findings on the first operator and their texts."""
    found = check_user(ORGANIZATION, people(scw_tenancy())[0], given)
    assert_no_values(given, found)
    return places(found), " ".join(one.message for one in found)


@pytest.mark.parametrize(
    ("changes", "codes"),
    [
        ({}, []),
        ({"locked": True}, []),
        ({"type": "owner"}, ["IDENTITY-009"]),
        ({"type": "unknown_type"}, ["IDENTITY-009"]),
        ({"type": PERSON_MARK}, ["IDENTITY-009"]),
        ({"type": ""}, ["IDENTITY-009"]),
        ({"mfa": False}, ["MFA-003"]),
        ({"type": "owner", "mfa": False}, ["IDENTITY-009", "MFA-003"]),
        ({"organization_id": OTHER_ORGANIZATION}, ["IDENTITY-010"]),
        ({"organization_id": OTHER_ORGANIZATION, "mfa": False}, ["IDENTITY-010"]),
    ],
)
def test_a_person_is_a_member_with_mfa(changes: dict[str, object], codes: list[str]) -> None:
    found, said = person(answer(user_body(OPERATORS[0], **changes)))
    assert found == [(code, OP_0) for code in codes]
    # W-B7: the text names the owner only when the API did.
    assert ("is the owner" in said) == (changes.get("type") == "owner")


@pytest.mark.parametrize(
    "changes",
    [
        *({"type": value} for value in (..., None, 7, [PERSON_MARK])),
        *({"mfa": value} for value in (..., None, 1, PERSON_MARK)),
        {"id": ADMIN},
        {"id": ...},
        {"organization_id": None},
    ],
)
def test_an_answer_that_does_not_say_who_it_is_about_or_its_mfa_is_api_003(
    changes: dict[str, object],
) -> None:
    found, said = person(answer(user_body(OPERATORS[0], **changes)))
    assert found == [("API-003", "scaleway-api GetUser")]
    assert "MFA" not in said and "owner" not in said


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (answer(b"", 404), ("IDENTITY-010", OP_0)),  # W-B4
        (answer(b"", 401), ("API-004", "scaleway-api GetUser")),
        (answer(b"", 403), ("API-002", "scaleway-api GetUser")),
        (answer(b"", 500), ("API-003", "scaleway-api GetUser")),
        (answer(user_body(OPERATORS[0]), dates=()), ("API-003", "scaleway-api GetUser")),
    ],
)
def test_a_status_other_than_200_has_its_own_meaning(
    given: ScwResponse, expected: tuple[str, str]
) -> None:
    assert person(given)[0] == [expected]


def test_no_answer_about_a_person_passes_through() -> None:
    lost = transport_finding("GetUser")
    assert check_user(ORGANIZATION, people(scw_tenancy())[0], lost) == (lost,)


def test_the_owner_on_a_list_keeps_a_key_of_a_known_bearer() -> None:
    # W-B8: GUARD-IDENTITY-009 says what is wrong; the key is not a stranger's.
    assert check(of_user(1, OPERATORS[0])).findings == ()


def test_the_models_show_no_field() -> None:
    key = ListedKey(access_key=ACCESS_KEY, application_id=APPLICATION, created_at=CREATED)
    assert_no_values(key, KeysCheck((), (key,)), str(key))
