"""Who created the API keys of the organization (plan Z1.2.5c, D6, D8-D11; W1, W2, W4-W7, WA3;
ADR-029 A1, C73): every code with a hit and a miss. Everything is synthetic."""

from collections.abc import Sequence

import pytest

from infra.domain.guard.scw_creations import CreationsCheck, check_creations
from infra.domain.guard.scw_events import EventPages, EventsRead, add_events_page, events_window
from infra.domain.guard.scw_identity import http_date_ns, response_finding, rfc3339_ns
from infra.domain.guard.scw_keys import ListedKey
from infra.domain.tenancy.check import Tenancy
from scw_guard_fixtures import (
    ADMIN,
    APPLICATION,
    DATE,
    EVENT_MARK,
    OPERATORS,
    ORGANIZATION,
    OTHER_APPLICATION,
    Json,
    access_key,
    event,
    events_page,
    iam_id,
    listed_key,
    scw_tenancy,
    two_applications,
)

OPERATOR = OPERATORS[0]
STRANGER, STRANGE_APPLICATION = iam_id(98), iam_id(99)
BEFORE = http_date_ns(DATE)
assert BEFORE is not None
WINDOW = events_window(BEFORE)
OF_OPERATOR: Json = {"principal": {"id": OPERATOR}, "request_body": {"user_id": OPERATOR}}
OP_0, APP_0 = (f"identities.scaleway.operators[0].{one}" for one in ("user_id", "application_id"))
EVENTS = "scaleway-api ListEvents"


def by(caller: object, **bearer: object) -> Json:
    return {"principal": {"id": caller}, "request_body": bearer}


def check(
    *events: Json,
    keys: Sequence[Json] | None = (),
    border: str | None = None,
    failed: bool = False,
    tenancy: Tenancy | None = None,
) -> CreationsCheck:
    """The rules on ``events`` and the active ``keys``; ``border``: the budget ended there, or with
    ``failed`` a finding of the read."""
    pages = add_events_page(EventPages(WINDOW), events_page(events), ORGANIZATION, "CreateAPIKey")
    assert isinstance(pages, EventPages)
    after = WINDOW.after_ns if border is None else rfc3339_ns(border)
    assert after is not None
    finding = response_finding("ListEvents") if failed else None
    over = border is not None and not failed
    read = EventsRead(pages.events, pages.date_ns, after, finding, over)
    active = None if keys is None else tuple(ListedKey.model_validate(key) for key in keys)
    result = check_creations(tenancy or scw_tenancy(), active, WINDOW, read)
    for mark in (EVENT_MARK, "SCW0", "description", "creation_ip"):  # W4
        assert mark not in repr(result)
    assert not [one for one in result.findings if "ADR" in one.message or "Z1." in one.message]
    return result


def found(result: CreationsCheck) -> list[tuple[str, str]]:
    rows = []
    for one in result.findings:
        assert one.location is not None and one.location.field is not None
        assert one.severity == ("error" if one.code == "GUARD-API-003" else "blocked")
        rows.append((one.code.removeprefix("GUARD-"), one.location.field))
    return rows


# --- the event (C73, D6, D11, W1, W2) ------------------------------------------------------------

FOREIGN = by(OPERATOR, user_id=ADMIN)  # what a creation must not be


@pytest.mark.parametrize("status", [200, 201, 204, 299])
def test_every_2xx_is_a_creation(status: int) -> None:
    assert found(check(event(1, status_code=status, **FOREIGN))) == [("CREATION-001", EVENTS)]
    assert found(check(event(1, status_code=status))) == []


@pytest.mark.parametrize("status", [400, 403, 404, 500, 599])
def test_a_refused_request_is_no_creation_whatever_it_asked_for(status: int) -> None:
    refused = event(1, status_code=status, resources=[], principal=None)
    odd = event(2, status_code=status, request_body={"user_id": EVENT_MARK})
    assert found(check(refused, odd, event(3, status_code=status, **FOREIGN))) == []


@pytest.mark.parametrize("status", [..., None, 0, 100, 199, 302, 399, 600, -200, "200", True])
def test_any_other_status_is_creation_002(status: object) -> None:
    result = check(event(1, status_code=status, **FOREIGN))
    assert found(result) == [("CREATION-002", EVENTS)]
    assert "the status." in result.findings[0].message


@pytest.mark.parametrize(
    ("change", "says"),
    [
        ({"principal": {"id": None}}, "the caller"),
        ({"principal": {"id": EVENT_MARK}}, "the caller"),
        ({"request_body": {}}, "the bearer"),
        ({"request_body": {"user_id": ADMIN, "application_id": APPLICATION}}, "the bearer"),
        (by(STRANGER, user_id=""), "the bearer"),  # also of a caller off the lists
        ({"resources": []}, "the key"),
        ({"resources": None}, "the key"),
        ({"resources": [{"type": "iam_user", "id": ADMIN}]}, "the key"),
        ({"resources": [{"type": "iam_user", "id": access_key(1)}]}, "the key"),
        ({"resources": [{"type": "iam_api_key", "id": EVENT_MARK}]}, "the key"),
        ({"resources": event(1)["resources"] * 2}, "the key"),
        ({"principal": None, "request_body": None}, "the caller, the bearer"),
    ],
)
def test_a_creation_with_an_unreadable_field_is_002_with_its_id(change: Json, says: str) -> None:
    result = check(event(1, **change), event(2))
    assert found(result) == [("CREATION-002", EVENTS)]
    said = result.findings[0].message
    assert f"{says}." in said and event(1)["id"] in said and "2026-12-11T09:59:58Z" in said


def test_two_creations_of_one_key_are_002_and_prove_nothing() -> None:
    # W7: one creation, one key. The active key is then without an event of its own.
    twice = [event(1), event(2, resources=event(1)["resources"])]
    key = listed_key(1, created_at="2026-12-11T09:50:00Z")
    result = check(*twice, event(3), keys=[key])
    assert found(result) == [("CREATION-002", EVENTS)] * 2 + [("CREATION-003", APP_0)]
    # The rule on the bearer holds for each of them as well.
    foreign = event(2, resources=event(1)["resources"], **FOREIGN)
    codes = [code for code, _ in found(check(event(1), foreign))]
    assert sorted(codes) == ["CREATION-001", "CREATION-002", "CREATION-002"]


# --- who created a key for whom (P1 B: the callers of project.yaml; ADR-029 A1) ------------------


@pytest.mark.parametrize(
    ("change", "says"),
    [
        (OF_OPERATOR, None),
        (by(OPERATORS[1], user_id=OPERATORS[1]), None),
        (by(ADMIN, user_id=ADMIN), None),
        (by(ADMIN, application_id=APPLICATION), None),
        (by(OPERATOR, application_id=APPLICATION), "an operator creates"),
        (by(OPERATOR, user_id=OPERATORS[1]), "an operator creates"),
        (by(OPERATOR, application_id=OPERATOR), "an operator creates"),  # another kind of bearer
        (by(ADMIN, user_id=OPERATOR), "a bootstrap administrator creates"),
        (by(ADMIN, application_id=OTHER_APPLICATION), "a bootstrap administrator creates"),
        (by(ADMIN, application_id=STRANGE_APPLICATION), "a bootstrap administrator creates"),
        # The human decision of 2026-12-29: a caller off the lists belongs to the alert and, with
        # an active key, to GUARD-ORG-003.
        (by(STRANGER, user_id=STRANGER), None),
        (by(STRANGER, application_id=STRANGE_APPLICATION), None),
        (by(STRANGER, application_id=APPLICATION), None),
        (by(APPLICATION, application_id=APPLICATION), None),
    ],
)
@pytest.mark.parametrize("product", ["iam", "account"])  # D11: the product excuses nobody
def test_a_listed_caller_creates_keys_only_for_the_closed_set(
    change: Json, says: str | None, product: str
) -> None:
    result = check(event(1, product_name=product, **change))
    assert found(result) == ([] if says is None else [("CREATION-001", EVENTS)])
    if says is not None:
        said = result.findings[0].message
        (bearer,) = change["request_body"].values()
        for value in (says, change["principal"]["id"], bearer, event(1)["id"], "09:59:58Z"):
            assert value in said


def test_the_plan_application_of_any_operator_is_in_the_set() -> None:
    other = event(1, **by(ADMIN, application_id=OTHER_APPLICATION))
    assert found(check(other, tenancy=two_applications())) == []


@pytest.mark.parametrize("caller", [STRANGER, APPLICATION])
def test_an_active_plan_key_was_issued_by_an_administrator(caller: str) -> None:
    # A1: whoever else created it, also off the lists, as long as the key is active or the list
    # of keys proves nothing.
    made = event(1, **by(caller, application_id=APPLICATION))
    assert found(check(made, keys=[listed_key(1)])) == [("CREATION-001", EVENTS)]
    assert found(check(made, keys=None)) == [("CREATION-001", EVENTS)]
    assert found(check(made, keys=[])) == []
    alien = event(1, **by(caller, application_id=STRANGE_APPLICATION))
    assert found(check(alien, keys=[listed_key(1, application_id=STRANGE_APPLICATION)])) == []


@pytest.mark.parametrize(
    ("keys", "says"),
    [([listed_key(1)], "is active"), ([], "not active"), (None, "is unknown")],
)
def test_the_finding_says_whether_the_key_is_active(keys: list[Json] | None, says: str) -> None:
    result = check(event(1, **by(ADMIN, application_id=STRANGE_APPLICATION)), keys=keys)
    assert says in result.findings[0].message


def test_every_event_has_its_own_finding() -> None:
    assert found(check(*(event(n, **FOREIGN) for n in range(3)))) == [("CREATION-001", EVENTS)] * 3


# --- every active key has the event of its creation (D8, W6, WA3) --------------------------------


def of_operator(number: int, created_at: object) -> Json:
    return listed_key(number, application_id=None, user_id=OPERATOR, created_at=created_at)


def test_an_active_key_with_its_event_passes() -> None:
    result = check(event(0), event(1, **OF_OPERATOR), keys=[listed_key(0), of_operator(1, None)])
    assert (found(result), result.checked, result.unjudged) == ([], True, 0)


@pytest.mark.parametrize(
    ("created_at", "expected"),
    [
        ("2026-12-11T10:05:00Z", "RETRY-001"),
        ("2026-12-11T09:55:01Z", "RETRY-001"),
        ("2026-12-11T09:55:00Z", "RETRY-001"),
        ("2026-12-11T09:54:59Z", "CREATION-003"),
        # W6: newer than ``Date``, so waiting would never end.
        ("2026-12-11T10:05:00.000000001Z", "CREATION-003"),
        ("2026-12-12T10:05:00Z", "CREATION-003"),
        (None, "CREATION-003"),
        ("yesterday", "CREATION-003"),
        ("2026-09-12T10:05:00.000000001Z", "CREATION-003"),
        ("2026-09-12T10:05:00Z", None),  # WA3: older than what Audit Trail keeps
        ("2026-01-01T00:00:00Z", None),
    ],
)
def test_an_active_key_without_its_event(created_at: object, expected: str | None) -> None:
    result = check(event(0), keys=[listed_key(0), of_operator(1, created_at)])
    assert found(result) == ([] if expected is None else [(expected, OP_0)])
    assert (result.checked, result.unjudged) == (True, int(expected is None))


@pytest.mark.parametrize("other", [OF_OPERATOR, by(ADMIN, user_id=ADMIN)])
def test_the_event_of_another_bearer_is_not_the_event_of_the_key(other: Json) -> None:
    key = listed_key(1, created_at="2026-12-11T09:00:00Z")
    assert found(check(event(1, **other), keys=[key])) == [("CREATION-003", APP_0)]


def test_the_keys_of_one_person_are_counted_together_and_a_stranger_is_not_ours() -> None:
    old, new = "2026-12-11T09:00:00Z", "2026-12-11T10:04:00Z"
    keys = [of_operator(1, old), of_operator(2, old), of_operator(3, new), listed_key(4)]
    alien = listed_key(5, application_id=STRANGE_APPLICATION, created_at=old)
    both = listed_key(6, user_id=OPERATOR, created_at=old)  # two bearers: GUARD-ORG-003
    result = check(keys=[*keys, alien, both])
    expected = [("CREATION-003", OP_0), ("RETRY-001", OP_0), ("RETRY-001", APP_0)]
    assert sorted(found(result)) == sorted(expected)
    (old_ones,) = (one for one in result.findings if one.code == "GUARD-CREATION-003")
    assert "This operator has 2 active API key(s)" in old_ones.message


def test_without_the_list_of_keys_the_events_are_judged_and_nothing_is_proved() -> None:
    result = check(event(1, **FOREIGN), keys=None)
    assert (found(result), result.checked) == ([("CREATION-001", EVENTS)], False)
    assert result.unjudged is None  # never "none of them"


# --- a list read in part (D5, C55, W5) -----------------------------------------------------------


@pytest.mark.parametrize("failed", [False, True], ids=["budget", "finding"])
def test_a_part_of_the_list_is_judged_and_says_what_was_not(failed: bool) -> None:
    border = "2026-12-11T09:30:00Z"
    keys = [
        of_operator(1, "2026-12-11T09:10:00Z"),
        of_operator(2, border),  # an event of this very moment may be on the next page
        of_operator(3, "2026-12-11T09:40:00Z"),
        listed_key(4, created_at="2026-12-11T09:20:00Z"),  # its event was read all the same
    ]
    events = [event(4), event(5, **FOREIGN)]
    result = check(*events, keys=keys, border=border, failed=failed)
    end = "API-003" if failed else "CREATION-004"
    expected = [("CREATION-001", EVENTS), ("CREATION-003", OP_0), (end, EVENTS)]
    assert sorted(found(result)) == sorted(expected)
    assert (result.checked, result.unjudged) == (False, 2)
    (last,) = (one for one in result.findings if one.code == f"GUARD-{end}")
    assert "2 active API key(s)" in last.message
    if not failed:
        assert "2 event(s)" in last.message and border in last.message
    nothing = check(border=border, failed=failed)
    assert "active API key(s)" not in nothing.findings[0].message and not nothing.checked
