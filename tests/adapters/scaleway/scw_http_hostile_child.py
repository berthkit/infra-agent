"""The Scaleway HTTP client in a hostile environment, in a process of its own (plan Z1.2.5m;
W-H4, W-V10, W-V11, W-X3, W-X4, W-N3, W-N4; ADR-029 A2b).

test_scw_http_hostile_env.py runs this file with ``-P -s`` and not ``-I`` or ``-E``, so the
environment is read as ``infra`` reads it (``sys.flags.ignore_environment == 0``), with an
environment the test builds: ``SSL_CERT_FILE`` (the CA of server A), ``SSL_CERT_DIR`` (the
CA of server B as ``<hash>.0``), ``OPENSSL_CONF`` (``MaxProtocol = TLSv1.2``),
``SSLKEYLOGFILE`` and the proxy variables. The proxy's port is known only here, so this
process puts it into the proxy variables the test set, before any client runs; Python reads
them at each call, and ``http.client`` never.

First ``ScwHttpApi`` (default store, then the CA of A given through the ``cafile`` seam, then
server B), then the positive controls of the same variables in the same process: the
default context trusts A through the file and B through the directory and writes the key
log, ``urllib.request`` goes through the proxy, the bare context has the ceiling of the
configuration file. One JSON object on stdout. Only 127.0.0.1, synthetic values.

Arguments: the CA, certificate and key of A, the certificate and key of B, the access key
and the secret.
"""

import faulthandler
import json
import os
import socket
import ssl
import sys
import threading
import urllib.request
from contextlib import suppress
from pathlib import Path

import certifi

from infra.adapters.scaleway.http import ScwHttpApi, tls_context
from infra.domain.guard.scw_identity import api_key_request
from infra.domain.results import Finding

LIMIT_S = 60  # all of it takes about 1 s
PROXIES = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY")
ANSWER = (
    b"HTTP/1.1 200 OK\r\nDate: Sat, 12 Dec 2026 10:05:00 GMT\r\nContent-Length: 2\r\n"
    b"Connection: close\r\n\r\n{}"
)
HOSTILE_CAS = ("infra-test-ca-file", "infra-test-ca-dir")


def _read_head(sock: socket.socket) -> bytes:
    received = b""
    while not received.endswith(b"\r\n\r\n"):
        data = sock.recv(4096)
        if not data:
            break
        received += data
    return received


class Listener:
    """Accepts connections on 127.0.0.1 one after another; ``handle`` records each."""

    def __init__(self) -> None:
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port: int = self.socket.getsockname()[1]
        self.records: list[dict[str, bool]] = []
        self.done = threading.Condition()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            record: dict[str, bool] = {}
            with connection, suppress(OSError):
                connection.settimeout(10)
                self.handle(connection, record)
            with self.done:
                self.records.append(record)
                self.done.notify_all()

    def handle(self, connection: socket.socket, record: dict[str, bool]) -> None:
        raise NotImplementedError

    def wait_for(self, count: int) -> list[dict[str, bool]]:
        with self.done:
            if not self.done.wait_for(lambda: len(self.records) >= count, timeout=10):
                raise TimeoutError(f"{count} connections expected, {len(self.records)} seen")
            return list(self.records)

    def close(self) -> None:
        self.socket.close()
        self.thread.join(10)


class TlsServer(Listener):
    """W-N4: per connection, whether the handshake ended and whether a request came."""

    def __init__(self, cert: str, key: str) -> None:
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(cert, key)
        super().__init__()

    def handle(self, connection: socket.socket, record: dict[str, bool]) -> None:
        record.update(tcp=True, handshake=False, request=False)
        with self.context.wrap_socket(connection, server_side=True) as tls:
            record["handshake"] = True
            head = _read_head(tls)
            record["request"] = head.startswith(b"GET ") and head.endswith(b"\r\n\r\n")
            if record["request"]:
                tls.sendall(ANSWER)


class Proxy(Listener):
    """The "proxy": answers 200 to whatever comes, and counts."""

    def handle(self, connection: socket.socket, record: dict[str, bool]) -> None:
        record["request"] = bool(_read_head(connection))
        connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")


def _leg(api: ScwHttpApi, access_key: str, secret: str) -> str | int:
    answer = api.get(api_key_request(access_key), secret)
    return answer.code if isinstance(answer, Finding) else answer.status


def _trusted_by_default(port: int) -> bool | str:
    context = ssl.create_default_context()
    try:
        with (
            socket.create_connection(("127.0.0.1", port), timeout=10) as tcp,
            context.wrap_socket(tcp, server_hostname="127.0.0.1"),
        ):
            return True
    except ssl.SSLError as error:
        return f"{type(error).__name__}: {error.reason}"


def main(argv: list[str]) -> None:
    faulthandler.dump_traceback_later(LIMIT_S, exit=True)  # a hang: all threads, then exit 1
    ca_a, cert_a, key_a, cert_b, key_b, access_key, secret = argv
    keylog = Path(os.environ["SSLKEYLOGFILE"])
    proxy = Proxy()
    for name in list(os.environ):
        if name.upper() in PROXIES:
            os.environ[name] = f"http://127.0.0.1:{proxy.port}"
    server_a, server_b = TlsServer(cert_a, key_a), TlsServer(cert_b, key_b)

    client = tls_context(certifi.where())
    store = [str(ca.get("subject")) for ca in client.get_ca_certs()]
    report: dict[str, object] = {
        "platform": sys.platform,
        "openssl": ssl.OPENSSL_VERSION,
        "ignore_environment": sys.flags.ignore_environment,
        "bare_maximum_version": ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).maximum_version.name,
        "client_context": {
            "verify_mode": client.verify_mode.name,
            "check_hostname": client.check_hostname,
            "minimum_version": client.minimum_version.name,
            "maximum_version": client.maximum_version.name,
            "x509_ca": client.cert_store_stats()["x509_ca"],
            "hostile_ca_in_store": any(ca in subject for ca in HOSTILE_CAS for subject in store),
            "ciphers": len(client.get_ciphers()),
            "keylog_filename": client.keylog_filename,
        },
    }
    legs: dict[str, object] = {}
    legs["default_store"] = _leg(ScwHttpApi("127.0.0.1", server_a.port), access_key, secret)
    server_a.wait_for(1)  # W-N4: the first leg's connection is the first record
    legs["explicit_cafile"] = _leg(ScwHttpApi("127.0.0.1", server_a.port, ca_a), access_key, secret)
    legs["dir_server"] = _leg(ScwHttpApi("127.0.0.1", server_b.port), access_key, secret)
    legs["server_a"] = server_a.wait_for(2)
    legs["server_b"] = server_b.wait_for(1)
    report["legs"] = legs
    report["proxy_after_client"] = len(proxy.records)
    report["keylog_after_client"] = keylog.exists()

    controls: dict[str, object] = {
        "file_trusted": _trusted_by_default(server_a.port),
        "dir_trusted": _trusted_by_default(server_b.port),
    }
    with urllib.request.urlopen("http://proxy-check.invalid/", timeout=10) as answer:
        controls["urllib_status"] = answer.status
    controls["proxy"] = len(proxy.wait_for(1))
    controls["keylog_bytes"] = keylog.stat().st_size if keylog.exists() else 0
    report["controls"] = controls
    for listener in (proxy, server_a, server_b):
        listener.close()
    print(json.dumps(report), flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
