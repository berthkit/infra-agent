"""The HTTPS client of the Scaleway guard on a stand-in connection (plan Z1.2.5h, D3, D17; W1,
W-R8, W-V3, W-V5).

No network in this process: the connection is the constructor's seam, and the TLS context is
checked as an object. The real ``http.client`` runs over plain TCP on 127.0.0.1 in a process
of its own (scw_http_probe.py: the hard total time, a body cut short, a refused header, and
from Z1.2.5m the race of ``get`` after the deadline against a real TLS server, with its
control on the path before the fix).
"""

import http.client
import json
import socket
import ssl
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator, Mapping
from email.message import Message
from pathlib import Path
from typing import Any

import certifi
import pytest

from infra.adapters.scaleway import http as scw_http
from infra.adapters.scaleway.http import (
    CONNECT_TIMEOUT_S,
    READ_TIMEOUT_S,
    TOTAL_TIMEOUT_S,
    USER_AGENT,
    ScwHttpApi,
    tls_context,
)
from infra.domain.guard.scw_identity import (
    BODY_LIMITS,
    ScwRequest,
    ScwResponse,
    alerts_request,
    api_key_request,
    events_request,
    list_request,
    project_request,
    rules_request,
    user_request,
)
from infra.domain.results import Finding
from scw_guard_fixtures import ACCESS_KEY, DATE, ORGANIZATION, PROJECT, SECRET_KEY
from tls_certs import make_tls_files

REQUEST = api_key_request(ACCESS_KEY)
# Plan Z1.2.5b, D7, W-B14: every operation of the closed list at its own limit.
LIMITS = [
    pytest.param(REQUEST, 64 * 1024, id="GetAPIKey"),
    pytest.param(project_request(PROJECT), 64 * 1024, id="GetProject"),
    pytest.param(list_request("ListProjects", ORGANIZATION, 1), 1024 * 1024, id="ListProjects"),
    pytest.param(list_request("ListAPIKeys", ORGANIZATION, 1), 1024 * 1024, id="ListAPIKeys"),
    pytest.param(
        list_request("ListApplications", ORGANIZATION, 1), 1024 * 1024, id="ListApplications"
    ),
    pytest.param(user_request(PROJECT), 64 * 1024, id="GetUser"),
    pytest.param(list_request("ListGroups", ORGANIZATION, 1), 1024 * 1024, id="ListGroups"),
    pytest.param(list_request("ListPolicies", ORGANIZATION, 1), 1024 * 1024, id="ListPolicies"),
    pytest.param(rules_request(PROJECT, 1), 1024 * 1024, id="ListRules"),
    pytest.param(alerts_request(ORGANIZATION, 1), 1024 * 1024, id="ListCustomAlertRules"),
    pytest.param(
        events_request(ORGANIZATION, "CreateAPIKey", 0, 0, None), 1024 * 1024, id="ListEvents"
    ),
]


class FakeSocket:
    def __init__(self) -> None:
        self.timeouts: list[float] = []

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)


class FakeResponse:
    def __init__(
        self,
        status: int,
        headers: list[tuple[str, str]],
        body: bytes,
        on_read: Callable[[], None] | None = None,
    ) -> None:
        self.status = status
        self.msg = Message()
        for name, value in headers:
            self.msg[name] = value
        self._body = body
        self._on_read = on_read
        self.asked: list[int] = []

    def read(self, amt: int) -> bytes:
        self.asked.append(amt)
        if self._on_read is not None:
            self._on_read()
        chunk, self._body = self._body[:amt], self._body[amt:]
        return chunk


class FakeConnection:
    def __init__(
        self,
        response: FakeResponse | BaseException,
        fail_request: Any = None,
        fail_connect: BaseException | None = None,
    ) -> None:
        self.response = response
        self.fail_request = fail_request
        self.fail_connect = fail_connect
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.sock = FakeSocket()
        self.closed = False

    def connect(self) -> None:
        if self.fail_connect is not None:
            raise self.fail_connect

    def request(self, method: str, url: str, *, headers: Mapping[str, str]) -> None:
        self.requests.append((method, url, dict(headers)))
        if self.fail_request is not None:
            raise self.fail_request

    def getresponse(self) -> FakeResponse:
        if isinstance(self.response, BaseException):
            raise self.response
        return self.response

    def close(self) -> None:
        self.closed = True


class Connector:
    """The constructor's ``connect`` seam; records its arguments."""

    def __init__(self, connection: FakeConnection | BaseException) -> None:
        self.connection = connection
        self.calls: list[tuple[str, int, ssl.SSLContext, float]] = []

    def __call__(
        self, host: str, port: int, context: ssl.SSLContext, timeout: float
    ) -> FakeConnection:
        self.calls.append((host, port, context, timeout))
        if isinstance(self.connection, BaseException):
            raise self.connection
        return self.connection


def ok(body: bytes = b"{}", headers: list[tuple[str, str]] | None = None) -> FakeResponse:
    return FakeResponse(200, [("Date", DATE)] if headers is None else headers, body)


def client(connection: FakeConnection | BaseException) -> tuple[ScwHttpApi, Connector]:
    connector = Connector(connection)
    return ScwHttpApi("api.example.test", 8443, certifi.where(), connector), connector


def test_one_get_with_the_secret_only_in_its_header() -> None:
    connection = FakeConnection(ok(b'{"a": 1}'))
    api, connector = client(connection)
    assert api.get(REQUEST, SECRET_KEY) == ScwResponse(200, (DATE,), b'{"a": 1}')
    ((host, port, context, timeout),) = connector.calls
    assert (host, port, timeout) == ("api.example.test", 8443, CONNECT_TIMEOUT_S)
    assert context.verify_mode == ssl.CERT_REQUIRED
    ((method, url, headers),) = connection.requests
    assert (method, url) == ("GET", f"/iam/v1alpha1/api-keys/{ACCESS_KEY}")
    assert headers == {
        "X-Auth-Token": SECRET_KEY,
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    assert connection.closed


def test_the_project_read_goes_to_its_path() -> None:
    connection = FakeConnection(ok())
    client(connection)[0].get(project_request(PROJECT), SECRET_KEY)
    assert connection.requests[0][:2] == ("GET", f"/account/v3/projects/{PROJECT}")


@pytest.mark.parametrize("status", [200, 204, 301, 302, 401, 403, 404, 429, 500, 503])
def test_every_status_comes_back_as_an_answer(status: int) -> None:
    headers = [("Date", DATE), ("Location", "https://elsewhere.example/")]
    connection = FakeConnection(FakeResponse(status, headers, b"x"))
    assert client(connection)[0].get(REQUEST, SECRET_KEY) == ScwResponse(status, (DATE,), b"x")
    assert len(connection.requests) == 1  # no redirect followed


@pytest.mark.parametrize(
    "headers",
    [[], [("Date", DATE), ("date", "Sat, 12 Dec 2026 10:05:00 GMT")], [("DATE", "x")]],
    ids=["none", "two", "one"],
)
def test_every_date_header_reaches_the_domain(headers: list[tuple[str, str]]) -> None:
    answer = client(FakeConnection(ok(headers=headers)))[0].get(REQUEST, SECRET_KEY)
    assert isinstance(answer, ScwResponse)
    assert answer.dates == tuple(value for _, value in headers)


# --- limits (W-R8, W-V5) -----------------------------------------------------------------------


def test_the_limits_are_named() -> None:
    assert (CONNECT_TIMEOUT_S, READ_TIMEOUT_S, TOTAL_TIMEOUT_S) == (10.0, 10.0, 30.0)
    assert {param.id: param.values[1] for param in LIMITS} == BODY_LIMITS


@pytest.mark.parametrize(("read", "limit"), LIMITS)
def test_a_body_at_the_limit_is_read(read: ScwRequest, limit: int) -> None:
    response = ok(b"a" * limit, [("Date", DATE), ("Content-Length", str(limit))])
    answer = client(FakeConnection(response))[0].get(read, SECRET_KEY)
    assert isinstance(answer, ScwResponse)
    assert (len(answer.body), sum(response.asked)) == (limit, limit + 1)


@pytest.mark.parametrize(("read", "limit"), LIMITS)
def test_a_body_over_the_limit_reads_one_byte_more_and_stops(read: ScwRequest, limit: int) -> None:
    for size in (limit + 1, 3 * limit):
        response = ok(b"a" * size)
        answer = client(FakeConnection(response))[0].get(read, SECRET_KEY)
        assert isinstance(answer, Finding)
        assert (answer.code, sum(response.asked)) == ("GUARD-API-003", limit + 1)


@pytest.mark.parametrize(("read", "limit"), LIMITS)
def test_a_content_length_over_the_limit_ends_without_reading(read: ScwRequest, limit: int) -> None:
    for length in (str(limit + 1), " 99999999 "):
        response = ok(b"a", [("Date", DATE), ("Content-Length", length)])
        answer = client(FakeConnection(response))[0].get(read, SECRET_KEY)
        assert isinstance(answer, Finding)
        assert (answer.code, response.asked) == ("GUARD-API-003", [])


def test_a_content_length_not_in_ascii_digits_is_no_length() -> None:
    response = ok(b"x", [("Date", DATE), ("Content-Length", "\u00b2")])
    assert client(FakeConnection(response))[0].get(REQUEST, SECRET_KEY) == ScwResponse(
        200, (DATE,), b"x"
    )


def test_a_body_cut_short_is_api_003() -> None:
    def cut() -> None:
        raise http.client.IncompleteRead(b"partial " + SECRET_KEY.encode(), 10)

    response = FakeResponse(200, [("Date", DATE)], b"x", on_read=cut)
    answer = client(FakeConnection(response))[0].get(REQUEST, SECRET_KEY)
    assert isinstance(answer, Finding)
    assert answer.code == "GUARD-API-003"


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[float]]:
    now = [1000.0]
    monkeypatch.setattr(scw_http, "monotonic", lambda: now[0])
    yield now


def test_every_read_gets_at_most_the_time_left(clock: list[float]) -> None:
    def slow() -> None:
        clock[0] += 9.0

    response = FakeResponse(200, [("Date", DATE)], b"a" * (40 * 1024), on_read=slow)
    connection = FakeConnection(response)
    answer = client(connection)[0].get(REQUEST, SECRET_KEY)
    assert isinstance(answer, ScwResponse)
    # getresponse, then the reads at 0, 9, 18 and 27 s of 30 (the last one finds the end).
    assert connection.sock.timeouts == [READ_TIMEOUT_S, READ_TIMEOUT_S, 10.0, 10.0, 3.0]


def test_the_total_time_ends_the_request(clock: list[float]) -> None:
    def slow() -> None:
        clock[0] += 11.0

    response = FakeResponse(200, [("Date", DATE)], b"a" * (64 * 1024), on_read=slow)
    connection = FakeConnection(response)
    answer = client(connection)[0].get(REQUEST, SECRET_KEY)
    assert isinstance(answer, Finding)
    assert (answer.code, answer.severity) == ("GUARD-API-001", "error")
    assert connection.closed


# --- failures become fixed findings (W1, W-V3) --------------------------------------------------

MARK = "marker-in-an-exception"


def bad_ca_file() -> tuple[ScwHttpApi, Connector]:
    connector = Connector(FakeConnection(ok()))
    return ScwHttpApi(cafile=MARK, connect=connector), connector


FAILURES: dict[str, Callable[[], tuple[ScwHttpApi, Connector]]] = {
    "refused": lambda: client(ConnectionRefusedError(MARK)),
    "dns": lambda: client(FakeConnection(ok(), fail_connect=socket.gaierror(MARK))),
    "tls": lambda: client(FakeConnection(ok(), ssl.SSLCertVerificationError(MARK))),
    "timeout": lambda: client(FakeConnection(TimeoutError(MARK))),
    "reset": lambda: client(FakeConnection(ConnectionResetError(MARK))),
    "header": lambda: client(FakeConnection(ok(), ValueError(f"{MARK} {SECRET_KEY}"))),
    "url": lambda: client(FakeConnection(ok(), http.client.InvalidURL(MARK))),
    "status-line": lambda: client(FakeConnection(http.client.BadStatusLine(MARK))),
    "no-answer": lambda: client(FakeConnection(http.client.RemoteDisconnected(MARK))),
    "ca-file": bad_ca_file,
}


@pytest.mark.parametrize("case", sorted(FAILURES))
def test_a_failure_is_api_001_without_its_text(case: str) -> None:
    api, _ = FAILURES[case]()
    answer = api.get(REQUEST, SECRET_KEY)
    assert isinstance(answer, Finding)
    assert (answer.code, answer.severity, answer.source) == ("GUARD-API-001", "error", "guard")
    text = answer.model_dump_json()
    assert MARK not in text
    assert SECRET_KEY not in text
    assert ACCESS_KEY not in text


def test_an_unexpected_error_reaches_the_caller_after_the_close() -> None:
    connection = FakeConnection(RuntimeError(MARK))
    with pytest.raises(RuntimeError, match=MARK):
        client(connection)[0].get(REQUEST, SECRET_KEY)
    assert connection.closed


# --- the real http.client on 127.0.0.1, in its own process (W-V3, W-V5) -----------------------


def test_a_connect_past_the_total_time_sends_no_request(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scw_http, "TOTAL_TIMEOUT_S", 0.2)
    release, closed = threading.Event(), threading.Event()

    class Stuck(FakeConnection):
        def connect(self) -> None:  # name resolution or a connect that does not end
            release.wait(10)

        def close(self) -> None:
            super().close()
            closed.set()

    connection = Stuck(ok())
    answer = client(connection)[0].get(REQUEST, SECRET_KEY)
    assert isinstance(answer, Finding)
    assert answer.code == "GUARD-API-001"
    release.set()
    assert closed.wait(10)
    assert connection.requests == []


@pytest.fixture(scope="module")
def probed(tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict[str, Any]]:
    # impl-rv r2, note 3: a hung probe dumps its threads and ends after LIMIT_S (60 s); the
    # 120 s here is the last resort. Either way the test fails with what the probe wrote.
    probe = Path(__file__).with_name("scw_http_probe.py")
    tls = make_tls_files(tmp_path_factory.mktemp("probe"), "infra-test-ca")  # W5, DM3
    try:
        run = subprocess.run(  # noqa: S603 (constant arguments, synthetic values)
            [
                sys.executable,
                "-I",
                str(probe),
                ACCESS_KEY,
                SECRET_KEY,
                str(tls.ca),
                str(tls.cert),
                str(tls.key),
            ],
            capture_output=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        pytest.fail(f"probe past 120 s\nstdout: {error.stdout!r}\nstderr: {error.stderr!r}")
    if run.returncode:
        pytest.fail(f"probe ended with {run.returncode}\nstdout: {run.stdout}\n{run.stderr}")
    return {case["case"]: case for case in map(json.loads, run.stdout.splitlines())}


def test_the_total_time_holds_on_a_real_socket(probed: dict[str, dict[str, Any]]) -> None:
    # The server sends the status line a byte every 0.05 s; the total time is 0.5 s.
    case = probed["drip"]
    assert (case["code"], case["received"] > 0) == ("GUARD-API-001", True)
    assert case["elapsed"] < 2.0
    assert case["server_done"]  # the socket was shut down, not left to the dripping


def test_a_body_shorter_than_its_length_is_api_003_on_a_real_socket(
    probed: dict[str, dict[str, Any]],
) -> None:
    assert probed["cut"]["code"] == "GUARD-API-003"


@pytest.mark.parametrize("case", ["header-lf", "header-crlf", "header-latin"])
def test_a_secret_the_real_http_client_refuses_never_leaves(
    probed: dict[str, dict[str, Any]], case: str
) -> None:
    # W-V3: http.client refuses the header before it sends a byte and puts the value in its
    # exception; the port gets the secret straight, past the domain.
    answer = probed[case]
    assert (answer["code"], answer["received"], answer["leaked"]) == ("GUARD-API-001", 0, False)


def test_the_other_probe_cases_ran_on_the_production_shut_down(
    probed: dict[str, dict[str, Any]],
) -> None:
    # W-N8: the control of the race ran first and put the adapter's shut_down back.
    assert all(case["production"] for name, case in probed.items() if name != "race-before-the-fix")


def test_a_request_past_the_deadline_never_leaves_in_clear(
    probed: dict[str, dict[str, Any]],
) -> None:
    # impl-rv h r2, note 2; plan Z1.2.5m, DM2 (a), WM1, W-N7: through ScwHttpApi.get on a
    # real TLS server, the handshake done, the send held until get has answered.
    case = probed["race"]
    assert (case["code"], case["entered"], case["handshake"]) == ("GUARD-API-001", True, True)
    # Structural: SSLSocket.shutdown unsets the TLS object before it shuts the socket, so
    # get never calls it; nor unwrap or a close from another thread before the send ended.
    assert (case["shutdown"], case["foreign_closes"]) == (0, 0)
    assert case["send_error"] is not None  # an OSError; its subclass differs per system
    # W-N1: "no secret" counts only on a recording that holds the whole handshake.
    assert (case["server_done"], case["raw"] > 0, case["leaked"]) == (True, True, False)


def test_the_race_detector_sees_the_path_before_the_fix(
    probed: dict[str, dict[str, Any]],
) -> None:
    # DM2 (b), W-N7: SSLSocket.shutdown called once, the send in its window goes out in clear
    # text without an error, so the counter and the recording of (a) can fail.
    case = probed["race-before-the-fix"]
    assert (case["code"], case["entered"], case["handshake"]) == ("GUARD-API-001", True, True)
    assert (case["shutdown"], case["send_error"], case["leaked"]) == (1, None, True)
    assert case["production"] is True  # it started on the adapter's shut_down


# --- the TLS context and the real connection (D3) -----------------------------------------------


def test_the_context_verifies_with_certifi_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SSLKEYLOGFILE", "keys.log")
    monkeypatch.setenv("SSL_CERT_FILE", "other.pem")
    context = tls_context(certifi.where())
    assert (context.verify_mode, context.check_hostname) == (ssl.CERT_REQUIRED, True)
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    keylog: object = context.keylog_filename  # typeshed says str; None when unset
    assert keylog is None
    assert context.cert_store_stats()["x509_ca"] > 100


def test_the_default_client_goes_to_the_scaleway_api() -> None:
    api = ScwHttpApi()
    assert (api._host, api._port, api._cafile) == ("api.scaleway.com", 443, None)
    assert api._connect is scw_http._https


def test_the_real_connection_has_no_tunnel_and_the_context() -> None:
    context = tls_context(certifi.where())
    connection = scw_http._https("api.scaleway.com", 443, context, CONNECT_TIMEOUT_S)
    assert isinstance(connection, http.client.HTTPSConnection)
    assert (connection.host, connection.port, connection.timeout) == (
        "api.scaleway.com",
        443,
        CONNECT_TIMEOUT_S,
    )
    assert connection._tunnel_host is None  # type: ignore[attr-defined]
    assert connection._context is context  # type: ignore[attr-defined]
    assert connection.debuglevel == 0
    assert connection.sock is None  # not connected
