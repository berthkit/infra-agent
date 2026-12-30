"""A smoke test of the manual probe tests/sandbox/scw_guard_probe.py on a stand-in API: which
stage it checks (``--env`` or the bootstrap stage), its exit code, and no value of a key, a person
or an IAM object in its output. The reads themselves are covered in test_scw_guard.py.

``--measure-events`` (plan Z1.2.5c, D12; WA1, W2, W8): which requests it sends and how many, that
the guard's closed list still refuses them, and that no token, identifier or text of an event is
in the output. Every event here is synthetic (W9)."""

import importlib.util
import json
import os
import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from infra.domain.guard.scw_identity import (
    BODY_LIMITS,
    ScwRequest,
    ScwResponse,
    response_finding,
    transport_finding,
)
from infra.domain.results import Finding
from scw_guard_fixtures import (
    ACCESS_KEY,
    ADMIN,
    APPLICATION,
    IAM_MARK,
    OF_ADMIN,
    ORGANIZATION,
    PERSON_MARK,
    SCALEWAY,
    SECRET_KEY,
    Json,
    ScwApiStub,
    ScwFiles,
    access_key,
    answer,
    first_bootstrap,
    key_body,
    listed_key,
)

PROBE = Path(__file__).resolve().parents[1] / "sandbox" / "scw_guard_probe.py"
SPEC = importlib.util.spec_from_file_location("scw_guard_probe", PROBE)
assert SPEC is not None and SPEC.loader is not None
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)

EU, BOOTSTRAP = ["--env", "eu"], list[str]()
PROOF = "  proof of no application: "
HOME = "C:\\Users\\user" if sys.platform == "win32" else "/home/user"


def run(monkeypatch: pytest.MonkeyPatch, api: ScwApiStub, options: list[str]) -> int:
    with monkeypatch.context() as patch:
        patch.setattr(probe, "ScwHttpApi", lambda: api)
        patch.setattr(probe, "ScwConfigReader", lambda _: ScwFiles())
        patch.setattr(os, "environ", {"HOME": HOME, "USERPROFILE": HOME})
        arguments = ["--repo", str(SCALEWAY), "--project", "shop", "--scw-profile", "plan"]
        code: int = probe.main([*arguments, *options])
        return code


@pytest.mark.parametrize(
    ("admin", "stage", "exit_code", "code", "proof"),
    [
        (True, BOOTSTRAP, 3, "GUARD-BOOTSTRAP-001", "True"),
        (True, EU, 2, "GUARD-IDENTITY-001", None),
        (False, BOOTSTRAP, 0, None, "False"),
        (False, EU, 0, None, "False"),
    ],
    ids=["administrator", "administrator-on-eu", "plan-key", "plan-key-on-eu"],
)
def test_the_probe_checks_the_stage_of_its_arguments(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    admin: bool,
    stage: list[str],
    exit_code: int,
    code: str | None,
    proof: str | None,
) -> None:
    api = first_bootstrap() if admin else ScwApiStub()
    assert run(monkeypatch, api, stage) == exit_code
    out, err = capsys.readouterr()
    found = [line.split()[1] for line in out.split("findings:\n")[1].splitlines() if "-" in line]
    assert (found, err) == ([] if code is None else [code], "")
    proofs = [line for line in out.splitlines() if line.startswith(PROOF)]
    assert proofs == ([] if proof is None else [PROOF + proof])
    assert set(api.secrets) == {SECRET_KEY}
    for value in (SECRET_KEY, ACCESS_KEY, ADMIN, APPLICATION, IAM_MARK, PERSON_MARK, HOME):
        assert value not in out


# --- --measure-events (plan Z1.2.5c) ------------------------------------------------------------

MEASURE = [*EU, "--measure-events"]
EVENT_MARK = "text-of-an-event-marker"
TOKEN_MARK = "Token-marker/+"  # noqa: S105 (synthetic)
EVENT_PATH = re.compile(
    r"/audit-trail/v1alpha1/regions/fr-par/events"
    rf"\?organization_id={ORGANIZATION}&method_name=CreateAPIKey"
    r"&recorded_after=2026-09-12T10%3A05%3A00Z&recorded_before=2026-12-11T10%3A05%3A00Z"
    r"&order_by=recorded_at_desc&page_size=(5|1000)(?:&page_token=[A-Za-z0-9%._~-]+)?"
)


def event(number: int, **changes: object) -> Json:
    """The creation of ``access_key(number)``, the newest first; ``...`` removes a field."""
    fields: Json = {
        "id": f"01a20000-0000-7000-8000-{number:012x}",
        "recorded_at": f"2026-12-11T09:{59 - number // 60:02}:{59 - number % 60:02}.500000Z",
        "organization_id": ORGANIZATION,
        "principal": {"id": ADMIN},
        "user_agent": EVENT_MARK,
        "product_name": "iam",
        "method_name": "CreateAPIKey",
        "resources": [{"type": "iam_api_key", "id": access_key(number)}],
        "request_body": {"application_id": APPLICATION, "description": EVENT_MARK},
        "status_code": 200,
    }
    fields.update(changes)
    return {k: v for k, v in fields.items() if v is not ...}


OWN = event(0, recorded_at="2026-12-11T10:00:02.500000Z")  # of the key of the profile
Reply = Callable[[int, int], ScwResponse | Finding]


class EventsApi(ScwApiStub):
    """``ScwApiStub`` that also answers ``ListEvents`` from ``events``, or with ``reply`` of the
    size of the page and its place."""

    def __init__(
        self,
        events: Sequence[Json] = (OWN,),
        reply: Reply | None = None,
        keys: Sequence[Json] | None = None,
        key: ScwResponse | None = None,
    ) -> None:
        super().__init__(keys=keys, key=key)
        self.events, self.reply = events, reply
        self.sent: list[ScwRequest] = []

    def get(self, request: ScwRequest, secret: str) -> ScwResponse | Finding:
        if "/events?" not in request.path:
            return super().get(request, secret)
        self.sent.append(request)
        self.secrets.append(secret)
        query = parse_qs(urlsplit(request.path).query)
        size = int(query["page_size"][0])
        token = query.get("page_token", [f"{TOKEN_MARK}0"])[0]
        assert token.startswith(TOKEN_MARK)
        start = int(token.removeprefix(TOKEN_MARK))
        if self.reply is not None:
            return self.reply(size, start)
        end = start + size
        following = f"{TOKEN_MARK}{end}" if end < len(self.events) else None
        return page(self.events[start:end], following)


def page(events: Sequence[Json], token: object) -> ScwResponse:
    body = {"events": events, "next_page_token": token}
    return answer(json.dumps({k: v for k, v in body.items() if v is not ...}).encode())


def measured(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], api: EventsApi
) -> dict[str, str]:
    """The lines of the measurement by their label, after the checks that hold for every run."""
    run(monkeypatch, api, MEASURE)
    out, err = capsys.readouterr()
    assert err == ""
    assert len(api.sent) <= probe.MAX_EVENT_REQUESTS == 60
    assert all(EVENT_PATH.fullmatch(one.path) for one in api.sent)
    assert set(api.secrets) == {SECRET_KEY}
    secret = (SECRET_KEY, EVENT_MARK, TOKEN_MARK, "marker", "01a20000", ADMIN, APPLICATION)
    for value in (*secret, ORGANIZATION, "SCW0", HOME, "2026-"):
        assert value not in out
    lines = out.split("events (CreateAPIKey")[1].split("findings:\n")[0].splitlines()[1:]
    return {label.strip(): value.strip() for label, value in (one.split(":", 1) for one in lines)}


def test_the_measurement_reads_the_same_events_with_both_sizes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    denied = event(3, status_code=403, resources=[], request_body={"user_id": EVENT_MARK})
    odd = event(4, principal={"id": None}, request_body={"application_id": "", "user_id": 7})
    text = event(5, status_code="200", resources=[])
    api = EventsApi([OWN, event(1), event(2), denied, odd, text])
    lines = measured(monkeypatch, capsys, api)
    sizes = [parse_qs(urlsplit(one.path).query)["page_size"] for one in api.sent]
    assert sizes == [["1000"], ["5"], ["5"]]
    ended = "ended by the end of the list, next_page_token there null"
    body = page(api.events, None).body
    assert int(lines.pop("largest page (bytes)")) == len(body)
    assert lines.pop("100 events of the largest size (bytes)").endswith("below 1 MiB True")
    assert float(lines.pop("seconds of both reads")) >= 0
    assert lines == {
        "size 1000": f"6 event(s) in 1 request(s), {ended}",
        "size 5": f"6 event(s) in 2 request(s), {ended}",
        "same events with both sizes": "True (6 compared)",
        "tokens": "1, length 15 to 15, characters digits, upper, lower, -_, +/=, all fit D2 True",
        "statuses (0": "unreadable): 0 1, 200 4, 403 1",
        "2xx, application_id + user_id": "empty + other 1, uuid + absent 3",
        "2xx, principal": "null 1, uuid 3",
        "2xx, one iam_api_key": "4 of 4",
        "active keys": "1 of 1 with an event, 1 with the same bearer, 0 without one and younger"
        " than 10 minutes, recorded_at minus created_at 2.500 to 2.500 s",
        "all listed keys": "1 of 1 with an event, 1 with the same bearer, 0 without one and"
        " younger than 10 minutes, recorded_at minus created_at 2.500 to 2.500 s",
    }


def test_the_keys_are_compared_with_their_events(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = [
        listed_key(0),
        listed_key(1, created_at="2026-12-11T09:50:00Z"),  # an event of two bearers
        listed_key(2, created_at="2026-12-11T09:50:00Z"),  # an event of another identifier
        listed_key(3, created_at="2026-12-11T10:04:00Z"),  # no event yet
        listed_key(4, created_at="2026-12-11T09:00:00Z", expires_at="2026-12-11T09:30:00Z"),
    ]
    two = {"application_id": APPLICATION, "user_id": ADMIN}
    events = [
        OWN,
        event(1, recorded_at="2026-12-11T09:50:01Z", request_body=two),
        event(2, resources=[{"type": "iam_api_key", "id": EVENT_MARK}]),
        event(4, recorded_at="2026-12-11T08:59:59Z"),
    ]
    lines = measured(monkeypatch, capsys, EventsApi(events, keys=keys))
    rest = "1 without one and younger than 10 minutes, recorded_at minus created_at"
    assert lines["active keys"] == (
        f"2 of 4 with an event, 1 with the same bearer, {rest} 1.000 to 2.500 s"
    )
    assert lines["all listed keys"] == (
        f"3 of 5 with an event, 2 with the same bearer, {rest} -1.000 to 2.500 s"
    )


def test_the_events_are_measured_without_the_list_of_keys(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api = EventsApi()
    api.answers["ListAPIKeys"] = answer(b"", status=403)
    lines = measured(monkeypatch, capsys, api)
    assert lines["same events with both sizes"] == "True (1 compared)"
    assert lines["active keys"] == "unknown, the list of keys proves nothing"
    assert lines["all listed keys"].startswith("0 of 0 with an event")


def test_a_history_over_the_limit_compares_the_newest_events(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    api = EventsApi([event(number) for number in range(400)])
    lines = measured(monkeypatch, capsys, api)
    assert len(api.sent) == 60
    assert "ended by the limit of requests" in lines["size 5"]
    assert lines["same events with both sizes"] == "True (295 compared, not the whole list)"


def test_a_page_too_large_and_another_set_of_events_are_results(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    too_large = response_finding("ListCustomAlertRules")  # of the client, over 1 MiB
    lines = measured(
        monkeypatch,
        capsys,
        EventsApi(reply=lambda size, _: too_large if size == 1000 else page([OWN], None)),
    )
    assert "ended by GUARD-API-003" in lines["size 1000"]
    assert lines["same events with both sizes"] == "not compared"
    assert lines["active keys"].startswith("1 of 1 with an event")
    other = EventsApi(reply=lambda size, _: page([event(size)], None))
    lines = measured(monkeypatch, capsys, other)
    assert lines["same events with both sizes"] == "False (1 compared)"


@pytest.mark.parametrize(
    ("reply", "end"),
    [
        (lambda *_: answer(b"", status=403), "status 403"),
        (lambda *_: answer(b"", status=302), "status 302"),
        (lambda *_: transport_finding("ListCustomAlertRules"), "GUARD-API-001"),
        (lambda *_: answer(b'{"events": "' + EVENT_MARK.encode()), "an unreadable page"),
        (lambda *_: answer(b"\xff" + EVENT_MARK.encode()), "an unreadable page"),
        (lambda *_: answer(b'{"events": [7], "next_page_token": null}'), "an unreadable page"),
        (lambda *_: page([OWN], f"{TOKEN_MARK} 1"), "a token outside D2"),
        (lambda *_: page([OWN], f"{TOKEN_MARK}\ud800"), "a token outside D2"),
        (lambda *_: page([OWN], TOKEN_MARK + "1" * 1024), "a token outside D2"),
        (lambda *_: page([OWN], 7), "a token outside D2"),
        (lambda *_: page([OWN], f"{TOKEN_MARK}1"), "a repeated token"),
        (lambda _, start: page([], f"{TOKEN_MARK}{start + 1}"), "the limit of requests"),
        (lambda *_: page([OWN], ...), "the end of the list, next_page_token there absent"),
        (lambda *_: page([OWN], ""), "the end of the list, next_page_token there empty"),
    ],
    ids=[
        "denied",
        "redirect",
        "no-answer",
        "cut-json",
        "not-utf-8",
        "not-an-event",
        "token-with-a-space",
        "token-with-a-surrogate",
        "token-too-long",
        "token-a-number",
        "token-repeated",
        "empty-pages",
        "no-token-field",
        "token-empty",
    ],
)
def test_a_read_that_stops_says_why_without_a_value(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reply: Reply,
    end: str,
) -> None:
    lines = measured(monkeypatch, capsys, EventsApi(reply=reply))
    assert f"ended by {end}" in lines["size 5"]


@pytest.mark.parametrize(
    ("options", "key", "groups"),
    [
        (EU, None, None),
        (MEASURE, answer(key_body(**OF_ADMIN)), None),
        (MEASURE, None, transport_finding("ListGroups")),
    ],
    ids=["no-flag", "the-key-of-an-administrator", "a-list-without-an-answer"],
)
def test_no_event_is_read_without_the_flag_or_after_a_stop(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    options: list[str],
    key: ScwResponse | None,
    groups: Finding | None,
) -> None:
    api = EventsApi(key=key)
    if groups is not None:
        api.answers["ListGroups"] = groups
    run(monkeypatch, api, options)
    assert api.sent == []
    assert ("events: not measured" in capsys.readouterr().out) == (options is MEASURE)


def test_the_request_of_the_probe_is_closed_and_hides_its_token() -> None:
    window = (1_789_000_000 * 10**9, 1_789_000_060 * 10**9)
    request = probe.events_request(ORGANIZATION, window, 5, f"{TOKEN_MARK}&page_size=1#/../")
    assert request.path.count("&page_size=") == 1 and request.path.count("?") == 1
    assert "marker" not in repr(request) and "marker" in request.path
    assert (request.operation, BODY_LIMITS[request.operation]) == ("ListEvents", 1024 * 1024)
    for path in (request.path.replace("page_size=5", "page_size=100"), f"{request.path}&page=1"):
        with pytest.raises(ValueError, match="not a request of the probe") as refused:
            probe.EventsRequest(request.operation, path)
        assert "marker" not in str(refused.value)
    with pytest.raises(ValueError, match="not a request of the probe"):
        probe.EventsRequest("ListProjects", request.path)
    for operation in BODY_LIMITS:  # WA1: the closed list of src/ knows no other size of a page
        with pytest.raises(ValueError, match="closed list"):
            ScwRequest(operation, request.path)
