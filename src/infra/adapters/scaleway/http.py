"""The HTTPS client of the Scaleway guard (plan Z1.2.5h, D3, D17; W-R8, W-R12, W-V3, W-V5;
ADR-029 A2b).

A2b by construction, not by lists: ``ssl.SSLContext(PROTOCOL_TLS_CLIENT)`` (host name and
certificate checked), TLS 1.2 at least, trusting only the CA file of ``certifi``; never
``create_default_context``, ``load_default_certs`` or ``set_default_verify_paths`` (they
read ``SSL_CERT_FILE``, ``SSL_CERT_DIR`` and ``SSLKEYLOGFILE``), never ``urllib.request``
(proxies from the environment and the Windows registry) and never ``set_tunnel``.
``http.client.HTTPSConnection`` goes straight to ``api.scaleway.com:443``; only GET, no
redirect (a 3xx comes back as a status, which the domain refuses), never ``debuglevel``.

The boundary of A2b (W-R12): the variables ``OPENSSL_CONF``, ``OPENSSL_CONF_INCLUDE``,
``OPENSSL_MODULES`` and ``OPENSSL_ENGINES`` would still reach the TLS library; they are the
job of the guard's environment rule of D18 (``scw_env``, ``GUARD-ENV-006``), not of this client.
OpenSSL's default configuration file (no variable) is trust in the workstation, like the
interpreter's own variables (``PYTHONPATH`` and the like), and outside the property; a
module a configuration file names loads at ``import ssl``, before the guard runs.

Limits (W-V5): ``CONNECT_TIMEOUT_S`` 10 s for each attempt to connect and finish TLS,
``READ_TIMEOUT_S`` 10 s for any one read, the operation's entry of the domain's
``BODY_LIMITS`` (64 KiB, a list 1 MiB; read as at most one byte more; a larger
``Content-Length`` ends without reading the body, a shorter body than it is cut short) and
``TOTAL_TIMEOUT_S`` 30 s for the whole request: name resolution, connecting, the headers and
the body. The exchange runs in a daemon thread; when the time
is up the caller gets ``GUARD-API-001`` at once, the socket is shut down (``shut_down``),
and a thread still connecting (or resolving the name) may end the handshake but sends no
request.

The secret goes only in ``X-Auth-Token``. ``http.client`` puts header values and paths in
the text of its exceptions (FH17), so every exception of building, sending and reading
becomes a fixed finding and none leaves this module (W-V3): no answer is ``GUARD-API-001``,
an answer too large or cut short ``GUARD-API-003``; every HTTP status is a ``ScwResponse``
with the values of all its ``Date`` headers (W-R8).

The constructor's arguments are the test seam (W4): the real composition
(``infra.cli.cloud.account_guards``, wired in Z1.2.5m) builds ``ScwHttpApi()`` without any,
and ``tests/app/test_guard_boundary.py`` scans ``src/`` for that.
"""

import http.client
import socket
import ssl
import threading
from collections.abc import Callable, Mapping
from contextlib import suppress
from email.message import Message
from time import monotonic
from typing import Final, Protocol

import certifi

from infra.domain.guard.scw_identity import (
    BODY_LIMITS,
    ScwRequest,
    ScwResponse,
    response_finding,
    transport_finding,
)
from infra.domain.results import Finding

HOST: Final = "api.scaleway.com"
PORT: Final = 443
CONNECT_TIMEOUT_S: Final = 10.0
READ_TIMEOUT_S: Final = 10.0
TOTAL_TIMEOUT_S: Final = 30.0
USER_AGENT: Final = "infra-agent account-guard"
_CHUNK: Final = 16 * 1024


class Response(Protocol):
    @property
    def status(self) -> int: ...
    @property
    def msg(self) -> Message: ...
    def read(self, amt: int) -> bytes: ...


class Connection(Protocol):
    def connect(self) -> None: ...
    def request(self, method: str, url: str, *, headers: Mapping[str, str]) -> None: ...
    def getresponse(self) -> Response: ...
    def close(self) -> None: ...


# (host, port, TLS context, connect timeout) -> a connection that has not connected yet.
Connect = Callable[[str, int, ssl.SSLContext, float], Connection]


def _https(host: str, port: int, context: ssl.SSLContext, timeout: float) -> Connection:
    return http.client.HTTPSConnection(host, port, timeout=timeout, context=context)


def tls_context(cafile: str) -> ssl.SSLContext:
    """The client's TLS context: verification and host name on, TLS 1.2 at least, only the
    CAs of ``cafile``."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=cafile)
    return context


def _time_left(deadline: float) -> float:
    left = min(READ_TIMEOUT_S, deadline - monotonic())
    if left <= 0:
        raise TimeoutError
    return left


def _set_timeout(connection: Connection, deadline: float) -> None:
    sock = getattr(connection, "sock", None)
    if sock is not None:
        sock.settimeout(_time_left(deadline))
    else:
        _time_left(deadline)


def _declared_length(response: Response) -> int | None:
    """``Content-Length`` in ASCII digits, else ``None`` (``http.client`` reads to the end)."""
    length = (response.msg.get("Content-Length") or "").strip()
    return int(length) if length.isascii() and length.isdigit() else None


def shut_down(connection: Connection) -> None:
    """Wake the worker's read; the worker closes. ``socket.socket.shutdown`` and not the
    ``SSLSocket`` one, which unsets the TLS object before it shuts the socket: a send racing
    it would leave in clear text. With the TLS object kept, a later send fails."""
    sock = getattr(connection, "sock", None)
    if isinstance(sock, socket.socket):
        with suppress(OSError, ValueError):
            socket.socket.shutdown(sock, socket.SHUT_RDWR)


def _exchange(
    connection: Connection,
    request: ScwRequest,
    secret: str,
    deadline: float,
    given_up: threading.Event,
) -> ScwResponse | Finding:
    operation = request.operation
    limit = BODY_LIMITS[operation]
    try:
        connection.connect()
        if given_up.is_set():
            raise TimeoutError  # the caller has answered: send no request
        headers = {"X-Auth-Token": secret, "Accept": "application/json", "User-Agent": USER_AGENT}
        connection.request("GET", request.path, headers=headers)
        _set_timeout(connection, deadline)
        response = connection.getresponse()
        dates = tuple(response.msg.get_all("Date") or ())
        declared = _declared_length(response)
        if declared is not None and declared > limit:
            return response_finding(operation)
        body = b""
        while len(body) <= limit:
            _set_timeout(connection, deadline)
            chunk = response.read(min(_CHUNK, limit + 1 - len(body)))
            if not chunk:
                break
            body += chunk
        if len(body) > limit or (declared is not None and len(body) < declared):
            return response_finding(operation)  # too large, or cut short by the peer
        return ScwResponse(response.status, dates, body)
    except http.client.IncompleteRead:
        return response_finding(operation)  # cut short: an answer, not the network
    except OSError, ValueError, http.client.HTTPException:
        # W-V3: ssl.SSLError and TimeoutError are OSErrors; ValueError and InvalidURL
        # carry the header value or the path. A fixed finding, nothing chained.
        return transport_finding(operation)


class ScwHttpApi:
    """``ScwApi`` over HTTPS to the Scaleway API; see the module's docstring."""

    def __init__(
        self,
        host: str = HOST,
        port: int = PORT,
        cafile: str | None = None,
        connect: Connect | None = None,
    ) -> None:
        self._host = host
        self._port = port
        self._cafile = cafile
        self._connect: Connect = _https if connect is None else connect

    def get(self, request: ScwRequest, secret: str) -> ScwResponse | Finding:
        operation = request.operation
        deadline = monotonic() + TOTAL_TIMEOUT_S
        try:
            context = tls_context(certifi.where() if self._cafile is None else self._cafile)
            connection = self._connect(self._host, self._port, context, CONNECT_TIMEOUT_S)
        except OSError, ValueError, http.client.HTTPException:
            return transport_finding(operation)
        given_up = threading.Event()
        outcome: list[ScwResponse | Finding | BaseException] = []

        def work() -> None:
            answer: ScwResponse | Finding | BaseException
            try:
                answer = _exchange(connection, request, secret, deadline, given_up)
            except BaseException as error:  # handed to the caller's thread below
                answer = error
            with suppress(OSError):
                connection.close()
            outcome.append(answer)

        wait = max(0.0, deadline - monotonic())
        worker = threading.Thread(target=work, name="scw-api", daemon=True)
        worker.start()
        worker.join(wait)
        if not outcome:
            given_up.set()  # before reading the socket: a later connect sends no request
            shut_down(connection)
            return transport_finding(operation)
        if isinstance(outcome[0], BaseException):
            raise outcome[0]
        return outcome[0]
