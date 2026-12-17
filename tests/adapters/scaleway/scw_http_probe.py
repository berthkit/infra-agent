"""The Scaleway HTTP client against servers on 127.0.0.1, in a process of its own (plan
Z1.2.5h, W-V3, W-V5; impl-rv r1, notes 1 and 2; r2, notes 2 and 3; plan Z1.2.5m, DM2).

The unit tests block sockets in their own process (tests/network_guard.py), so
test_scw_http.py runs this file with ``sys.executable -I`` and reads one JSON line per
case. The real ``http.client`` talks plain TCP through the constructor's seam, with the
total time cut to 0.5 s; the race after the deadline (``race``) runs ``ScwHttpApi.get``
against a real TLS server with 2 s. Arguments: the access key and the secret (synthetic),
then the CA, the certificate and the key of the TLS server (tests/tls_certs.py, made by
the test in its temporary directory).
"""

import faulthandler
import http.client
import json
import socket
import ssl
import sys
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from typing import Any

import certifi

from infra.adapters.scaleway import http as scw_http
from infra.domain.guard.scw_identity import api_key_request
from infra.domain.results import Finding

Reply = Callable[[socket.socket], None]
LIMIT_S = 60  # all cases take about 6 s
TOTAL_S = 0.5
# DM2: the handshake on the loopback ends well inside it (about 0.05 s); a slower one is a
# failure of the race cases ("entered", "handshake"), never a pass.
RACE_TOTAL_S = 2.0
RACE_LIMIT_S = 10.0
PRODUCTION_SHUT_DOWN = scw_http.shut_down  # W-N8
CUT = b"HTTP/1.1 200 OK\r\nDate: Fri, 11 Dec 2026 10:05:00 GMT\r\nContent-Length: 10\r\n\r\nabc"


class Server:
    """One connection: reads the request (or up to the end), then ``reply``."""

    def __init__(self, reply: Reply) -> None:
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port: int = self.listener.getsockname()[1]
        self.received = b""
        self.thread = threading.Thread(target=self._serve, args=(reply,), daemon=True)
        self.thread.start()

    def _serve(self, reply: Reply) -> None:
        with suppress(OSError):
            connection, _ = self.listener.accept()
            with connection:
                connection.settimeout(10)
                while not self.received.endswith(b"\r\n\r\n"):
                    data = connection.recv(4096)
                    if not data:
                        return
                    self.received += data
                reply(connection)


def plain(host: str, port: int, context: ssl.SSLContext, timeout: float) -> scw_http.Connection:
    return http.client.HTTPConnection(host, port, timeout=timeout)


def drip(connection: socket.socket) -> None:
    for byte in b"HTTP/1.1 200 OK\r\n" * 200:  # each byte well inside the read limit
        connection.sendall(bytes([byte]))
        time.sleep(0.05)


def run(reply: Reply, access_key: str, secret: str) -> dict[str, object]:
    server = Server(reply)
    api = scw_http.ScwHttpApi("127.0.0.1", server.port, certifi.where(), plain)
    start = time.monotonic()
    answer = api.get(api_key_request(access_key), secret)
    elapsed = time.monotonic() - start
    server.thread.join(10)
    server.listener.close()
    text = answer.model_dump_json() if isinstance(answer, Finding) else ""
    return {
        "code": answer.code if isinstance(answer, Finding) else answer.status,
        "elapsed": elapsed,
        "server_done": not server.thread.is_alive(),
        "received": len(server.received),
        "leaked": secret in text,
    }


class Recorder:
    """A TLS server on 127.0.0.1 that keeps the raw bytes off the wire before any decryption
    (``ssl.MemoryBIO``); ``handshake`` is set when its side of the handshake ends."""

    def __init__(self, cert: str, key: str) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port: int = self.listener.getsockname()[1]
        self.raw = bytearray()
        self.handshake, self.read_after = threading.Event(), threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = self.context.wrap_bio(incoming, outgoing, server_side=True)
        settled = 0
        try:
            connection, _ = self.listener.accept()
            with connection:
                connection.settimeout(RACE_LIMIT_S)
                while True:
                    if not self.handshake.is_set():
                        with suppress(ssl.SSLWantReadError):
                            tls.do_handshake()
                            settled = len(self.raw)
                            self.handshake.set()
                        if outgoing.pending:
                            connection.sendall(outgoing.read())
                    data = connection.recv(65536)
                    if not data:
                        return
                    self.raw += data
                    incoming.write(data)
                    if self.handshake.is_set() and len(self.raw) > settled:
                        self.read_after.set()  # W-N1: what came after the handshake is read
        except OSError:
            return
        finally:
            self.read_after.set()


def race(
    old: bool, access_key: str, secret: str, ca: str, cert: str, key: str
) -> dict[str, object]:
    """A request held in ``request()`` while ``get`` gives up (plan Z1.2.5m, DM2; WM1, W-N1,
    W-N2, W-N7, W-N8). Every order is forced by events with a limit, never by retries.

    (a) ``old`` false, the adapter's ``shut_down``: the send waits until ``get`` has
    answered; ``SSLSocket.shutdown`` is never called, and neither ``unwrap`` nor a close from
    another thread comes before the send ends, so the send fails and the wire holds no
    secret. (b) ``old`` true, the body of ``shut_down`` before the fix
    (``sock.shutdown``): ``Pause`` sits in the MRO between ``SSLSocket`` and
    ``socket.socket``, so ``SSLSocket.shutdown`` reaches it right after ``_sslobj = None``
    and before the socket is shut; the send goes into that window, in clear text.
    """
    production = scw_http.shut_down is PRODUCTION_SHUT_DOWN
    recorder = Recorder(cert, key)
    calls: list[tuple[str, int, bool]] = []  # (method, thread, before the send ended)
    worker: list[int] = []
    window, sent, answered, entered = (threading.Event() for _ in range(4))
    send_error: list[str] = []

    class Pause(socket.socket):
        def shutdown(self, how: int) -> None:
            # Reached from SSLSocket.shutdown only, after it unset the TLS object.
            window.set()
            if not sent.wait(RACE_LIMIT_S):
                raise TimeoutError("the send never came into the window")
            super().shutdown(how)

    def note(method: str) -> None:
        calls.append((method, threading.get_ident(), not sent.is_set()))

    class Watched(ssl.SSLSocket):
        def shutdown(self, how: int) -> None:
            note("shutdown")
            super().shutdown(how)

        def unwrap(self) -> socket.socket:
            note("unwrap")
            return super().unwrap()

        def close(self) -> None:
            note("close")
            super().close()

        def _real_close(self) -> None:
            note("_real_close")
            super()._real_close()  # type: ignore[misc]

    class WatchedPause(Watched, Pause):
        pass

    class Seam(http.client.HTTPSConnection):
        def request(self, method: str, url: str, *_: object, **kwargs: Any) -> None:
            worker.append(threading.get_ident())
            entered.set()
            if not (window if old else answered).wait(RACE_LIMIT_S):
                raise TimeoutError("the order of the race was not reached")
            try:
                super().request(method, url, **kwargs)
            except OSError as error:
                send_error.append(type(error).__name__)
                raise
            finally:
                if old:
                    recorder.read_after.wait(RACE_LIMIT_S)  # W-N1
                sent.set()

    def connect(host: str, port: int, context: ssl.SSLContext, timeout: float) -> Seam:
        context.sslsocket_class = WatchedPause if old else Watched
        return Seam(host, port, timeout=timeout, context=context)

    def shut_down_before_the_fix(connection: scw_http.Connection) -> None:
        sock = getattr(connection, "sock", None)
        if sock is not None:
            with suppress(OSError, ValueError):
                sock.shutdown(socket.SHUT_RDWR)

    setattr(scw_http, "TOTAL_TIMEOUT_S", RACE_TOTAL_S)  # noqa: B010 (a Final in the module)
    if old:
        setattr(scw_http, "shut_down", shut_down_before_the_fix)  # noqa: B010
    try:
        api = scw_http.ScwHttpApi("127.0.0.1", recorder.port, ca, connect)
        answer = api.get(api_key_request(access_key), secret)
    finally:
        setattr(scw_http, "shut_down", PRODUCTION_SHUT_DOWN)  # noqa: B010 (W-N8)
        setattr(scw_http, "TOTAL_TIMEOUT_S", TOTAL_S)  # noqa: B010
    answered.set()
    sent.wait(RACE_LIMIT_S)
    recorder.thread.join(RACE_LIMIT_S)
    recorder.listener.close()
    foreign = [c for c in calls if c[0] != "shutdown" and c[1] not in worker and c[2]]
    return {
        "production": production,
        "code": answer.code if isinstance(answer, Finding) else answer.status,
        "entered": entered.is_set(),
        "handshake": recorder.handshake.is_set(),
        "server_done": not recorder.thread.is_alive(),
        "raw": len(recorder.raw),
        "shutdown": sum(c[0] == "shutdown" for c in calls),
        "foreign_closes": len(foreign),
        "send_error": send_error[0] if send_error else None,
        "leaked": secret.encode() in bytes(recorder.raw),
    }


def main(access_key: str, secret: str, ca: str, cert: str, key: str) -> None:
    faulthandler.dump_traceback_later(LIMIT_S, exit=True)  # a hang: all threads, then exit 1
    setattr(scw_http, "TOTAL_TIMEOUT_S", TOTAL_S)  # noqa: B010 (a Final in the module)
    # W-N8: the control first, so the cases after it show that it put shut_down back.
    old = race(True, access_key, secret, ca, cert, key)
    print(json.dumps({"case": "race-before-the-fix", **old}), flush=True)
    cases: dict[str, tuple[Reply, str]] = {
        "drip": (drip, secret),
        "cut": (lambda connection: connection.sendall(CUT), secret),
        "header-lf": (lambda connection: None, "a\nb" + secret),
        "header-crlf": (lambda connection: None, secret + "\r\nX-Other: 1"),
        "header-latin": (lambda connection: None, "\u0142" + secret),
    }
    for name, (reply, value) in cases.items():
        result = {"production": scw_http.shut_down is PRODUCTION_SHUT_DOWN}
        print(json.dumps({"case": name, **result, **run(reply, access_key, value)}), flush=True)
    new = race(False, access_key, secret, ca, cert, key)
    print(json.dumps({"case": "race", **new}), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:6])
