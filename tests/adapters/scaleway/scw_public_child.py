"""The public client in an environment full of secrets, in a process of its own (plan Z2.6.1, S3).

test_scw_price_list.py builds the environment: a Scaleway key, a configuration file in the home
directory, a proxy and ``SSL_CERT_FILE`` with the CA of the server. The bytes of the request go
to stdout. Only 127.0.0.1. Arguments: the CA, the certificate and the key of the server.
"""

import json
import os
import socket
import sys
from pathlib import Path
from time import monotonic

sys.path.insert(0, str(Path(__file__).parent))  # the process runs with -P

from scw_http_hostile_child import ANSWER, PROXIES, Proxy, TlsServer, _read_head

from infra.adapters.scaleway.http import ScwPublicApi


class Recorder(TlsServer):
    heads: list[str]

    def handle(self, connection: socket.socket, record: dict[str, bool]) -> None:
        with self.context.wrap_socket(connection, server_side=True) as tls:
            self.heads.append(_read_head(tls).decode("latin-1"))
            tls.sendall(ANSWER)


def main(ca: str, cert: str, key: str) -> None:
    proxy = Proxy()
    for name in list(os.environ):
        if name.upper() in PROXIES:
            os.environ[name] = f"http://127.0.0.1:{proxy.port}"
    Recorder.heads = []
    server = Recorder(cert, key)
    answers = []
    for cafile in (None, ca):  # the CA of SSL_CERT_FILE is not trusted, the one given is
        answer = ScwPublicApi("127.0.0.1", server.port, cafile).page(1, monotonic() + 30)
        answers.append(answer.decode() if isinstance(answer, bytes) else answer.code)
    config = Path.home() / ".config" / "scw" / "config.yaml"
    report = {
        "answers": answers,
        "heads": server.heads,
        "proxied": len(proxy.records),
        "config": config.read_text(encoding="utf-8"),
        "names": sorted(name.upper() for name in os.environ),
    }
    proxy.close()
    server.close()
    print(json.dumps(report), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
