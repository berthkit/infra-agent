"""The client of the public price list and its pages (plan Z2.6.1, D4, D11; S2-S9, S17).

No network here: the connection is a stand-in of test_scw_http.py, and the real client runs
against 127.0.0.1 in a process of its own (scw_public_child.py).
"""

import ast
import http.client
import json
import os
import ssl
import subprocess
import sys
import threading
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from time import monotonic
from typing import Any

import certifi
import pytest
from test_scw_http import MARK, Connector, FakeConnection, FakeResponse, ok

from infra.adapters.scaleway import http as scw_http
from infra.adapters.scaleway import price_list
from infra.adapters.scaleway.http import PUBLIC_BODY_LIMIT, ScwPublicApi
from infra.adapters.scaleway.price_list import ScwPriceList
from infra.domain.pricing.scaleway import fetch_finding
from infra.domain.results import Finding
from tls_certs import make_tls_files

TREE = ast.parse(Path(scw_http.__file__).read_text(encoding="utf-8"))
RAW = (Path(__file__).parents[2] / "fixtures" / "pricing" / "made-up.json").read_bytes()
FETCH, DATA = "PRICING-FETCH-001", "PRICING-DATA-001"


def ask(connection: FakeConnection | BaseException, number: int = 1) -> bytes | str:
    """The body, or the code of the finding, which never holds text of the answer."""
    api = ScwPublicApi("api.example.test", 8443, certifi.where(), Connector(connection))
    answer = api.page(number, monotonic() + 60)
    if isinstance(answer, bytes):
        return answer
    assert (answer.source, answer.severity, answer.location) == ("pricing", "error", None)
    assert MARK not in answer.model_dump_json()
    return answer.code


def test_the_request_is_a_constant_and_a_number() -> None:
    connection = FakeConnection(ok(b"{}"))
    assert ask(connection, 7) == b"{}"
    ((method, url, headers),) = connection.requests
    assert (method, url) == (
        "GET",
        "/product-catalog/v2alpha1/public-catalog/products?product_types=object_storage"
        "&product_types=managed_relational_database&page_size=100&page=7",
    )
    # All of them, keys and values: no token, cookie or Accept-Encoding (S2, S17).
    assert headers == {"Accept": "application/json", "User-Agent": "infra-agent price-list"}
    assert connection.closed


def test_the_default_client_goes_to_the_public_api() -> None:
    api = ScwPublicApi()
    assert (api._host, api._port, api._cafile) == ("api.scaleway.com", 443, None)
    assert api._connect is scw_http._https
    assert scw_http.PUBLIC_REQUEST_TIMEOUT_S <= scw_http.TOTAL_TIMEOUT_S == 30.0


@pytest.mark.parametrize("status", [201, 204, 301, 302, 307, 400, 401, 403, 404, 429, 500, 503])
def test_only_200_is_an_answer(status: int) -> None:
    response = FakeResponse(status, [("Location", f"https://{MARK}.example/")], b"{}")
    connection = FakeConnection(response)
    assert ask(connection) == FETCH
    assert (len(connection.requests), response.asked) == (1, [])  # not followed, not read


def test_the_limit_of_a_page() -> None:
    assert PUBLIC_BODY_LIMIT == 256 * 1024
    for size, expected in ((PUBLIC_BODY_LIMIT, b"a" * PUBLIC_BODY_LIMIT), (10**6, DATA)):
        response = ok(b"a" * size, [])
        assert ask(FakeConnection(response)) == expected
        assert sum(response.asked) == PUBLIC_BODY_LIMIT + 1
    response = ok(b"a", [("Content-Length", str(PUBLIC_BODY_LIMIT + 1))])
    assert (ask(FakeConnection(response)), response.asked) == (DATA, [])
    assert ask(FakeConnection(ok(b"short", [("Content-Length", "6")]))) == DATA


@pytest.mark.parametrize(
    ("value", "expected"), [("identity", b"{}"), ("gzip", DATA), ("", DATA), ("br", DATA)]
)
def test_an_encoded_body_is_refused(value: str, expected: bytes | str) -> None:
    assert ask(FakeConnection(ok(b"{}", [("Content-Encoding", value)]))) == expected


def cut() -> None:
    raise http.client.IncompleteRead(MARK.encode(), 10)


FAILURES: dict[str, tuple[Callable[[], FakeConnection | BaseException], str]] = {
    "refused": (lambda: ConnectionRefusedError(MARK), FETCH),
    "connect": (lambda: FakeConnection(ok(), fail_connect=OSError(MARK)), FETCH),
    "tls": (lambda: FakeConnection(ssl.SSLCertVerificationError(MARK)), FETCH),
    "timeout": (lambda: FakeConnection(TimeoutError(MARK)), FETCH),
    "status-line": (lambda: FakeConnection(http.client.BadStatusLine(MARK)), FETCH),
    "url": (lambda: FakeConnection(ok(), http.client.InvalidURL(MARK)), FETCH),
    "cut": (lambda: FakeConnection(FakeResponse(200, [], b"x", on_read=cut)), DATA),
}


@pytest.mark.parametrize("case", sorted(FAILURES))
def test_a_failure_is_a_fixed_finding(case: str) -> None:
    build, code = FAILURES[case]
    assert ask(build()) == code


def test_a_stuck_connection_ends_in_time_and_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(scw_http, "PUBLIC_REQUEST_TIMEOUT_S", 0.2)
    release, closed = threading.Event(), threading.Event()

    class Stuck(FakeConnection):
        def connect(self) -> None:
            release.wait(10)

        def close(self) -> None:
            closed.set()

    connection = Stuck(ok())
    assert ask(connection) == FETCH
    release.set()
    assert closed.wait(10) and connection.requests == []


def test_no_request_after_the_deadline() -> None:
    connector = Connector(FakeConnection(ok()))
    answer = ScwPublicApi(connect=connector).page(1, monotonic() - 1)
    assert isinstance(answer, Finding) and (answer.code, connector.calls) == (FETCH, [])


# --- the module of the guard's client (S17) ---------------------------------------------------


def bound(tree: ast.Module) -> Counter[str]:
    """How often each name of a module is bound at its top level."""
    names: Counter[str] = Counter()
    for node in tree.body:
        if isinstance(node, ast.Import | ast.ImportFrom):
            names.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, ast.ClassDef | ast.FunctionDef):
            names[node.name] += 1
        else:
            names.update(
                child.id
                for child in ast.walk(node)
                if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store)
            )
    return names


def test_the_module_binds_every_name_once() -> None:
    assert {name for name, times in bound(TREE).items() if times > 1} == set()
    again = "LIMIT: Final = 30.0\ndef f(): pass\nimport f\nLIMIT: Final = 60.0\n"
    assert bound(ast.parse(again)) == {"LIMIT": 2, "f": 2}


def test_the_public_client_uses_nothing_of_the_guard() -> None:
    names = {"_public_exchange", "ScwPublicApi"}
    guard = {"USER_AGENT", "BODY_LIMITS", "ScwRequest", "ScwResponse", "_exchange", "ScwHttpApi"}
    guard |= {"transport_finding", "response_finding", "TOTAL_TIMEOUT_S"}
    for node in TREE.body:
        if isinstance(node, ast.ClassDef | ast.FunctionDef):
            used = {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}
            if node.name in names:
                assert used.isdisjoint(guard), node.name
                names.remove(node.name)
            else:
                assert not {n for n in used if "public" in n.lower()}, node.name
    assert names == set()


# --- the pages (S8) -------------------------------------------------------------------------


class Pages:
    """Stands for ``ScwPublicApi``: the documents of the pages, then empty ones."""

    def __init__(self, *documents: dict[str, Any] | Finding) -> None:
        self.documents = documents
        self.asked: list[tuple[int, float]] = []

    def page(self, number: int, deadline: float) -> bytes | Finding:
        self.asked.append((number, deadline))
        if number > len(self.documents):
            return b'{"total_count": 50, "products": []}'
        document = self.documents[number - 1]
        return document if isinstance(document, Finding) else json.dumps(document).encode()


PRODUCTS = json.loads(RAW)["products"]


def part(products: list[Any], total: int = 50) -> dict[str, Any]:
    return {"total_count": total, "products": products}


def test_the_list_is_put_together_from_its_pages() -> None:
    pages = Pages(part(PRODUCTS[:30]), part(PRODUCTS[30:]))
    offers = ScwPriceList(pages).read()
    assert not isinstance(offers, Finding) and len(offers) == 49
    assert [number for number, _ in pages.asked] == [1, 2]
    assert len({deadline for _, deadline in pages.asked}) == 1  # one limit for the whole list
    assert pages.asked[0][1] - monotonic() <= price_list.LIST_TIMEOUT_S == 60.0


@pytest.mark.parametrize(
    "documents",
    [
        [part(PRODUCTS[:30])],  # the rest is missing
        [part([])],
        [part([], 0)],
        [part(PRODUCTS[:30]), part(PRODUCTS[29:])],  # a product again
        [part([*PRODUCTS, PRODUCTS[0]], 51)],
        [part(PRODUCTS[:30]), part(PRODUCTS[30:], 51)],  # another total
        [part(PRODUCTS[:30], 51), part(PRODUCTS[30:])],  # and one that the products reach
        [part(PRODUCTS, 49)],
        [part([{"sku": f"/x/{n}"}], 21) for n in range(21)],  # more than 20 pages
        [{"products": PRODUCTS}],
    ],
)
def test_a_list_that_is_not_whole_gives_no_price(documents: list[dict[str, Any]]) -> None:
    pages = Pages(*documents)
    answer = ScwPriceList(pages).read()
    assert isinstance(answer, Finding) and answer.code == DATA
    assert len(pages.asked) <= price_list.MAX_PAGES == 20


def test_a_failed_page_ends_the_list() -> None:
    pages = Pages(part(PRODUCTS[:30]), fetch_finding(), part(PRODUCTS[30:]))
    answer = ScwPriceList(pages).read()
    assert isinstance(answer, Finding) and answer.code == FETCH
    assert len(pages.asked) == 2


# --- the real client in a process full of secrets (S3) ------------------------------------------


def test_no_secret_file_or_proxy_reaches_the_request(tmp_path: Path) -> None:
    tls = make_tls_files(tmp_path / "tls", "infra-test-ca")
    config = tmp_path / "home" / ".config" / "scw" / "config.yaml"
    config.parent.mkdir(parents=True)
    config.write_text("secret_key: made-up-file-secret\n", encoding="utf-8")
    secrets = {"SCW_SECRET_KEY": "made-up-secret", "SCW_ACCESS_KEY": "made-up-access"}
    environ = {name: os.environ[name] for name in ("SYSTEMROOT",) if name in os.environ}
    environ |= secrets | dict.fromkeys(("HOME", "USERPROFILE"), str(tmp_path / "home"))
    environ |= {"HTTPS_PROXY": "http://127.0.0.1:9", "SSL_CERT_FILE": str(tls.ca)}
    child = Path(__file__).with_name("scw_public_child.py")
    run = subprocess.run(  # noqa: S603 (constant arguments, made-up values)
        [sys.executable, "-P", "-s", str(child), str(tls.ca), str(tls.cert), str(tls.key)],
        env=environ,
        capture_output=True,
        encoding="utf-8",
        timeout=120,
        check=False,
    )
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    assert {*secrets, "HTTPS_PROXY", "SSL_CERT_FILE"} <= set(report["names"])
    assert "made-up-file-secret" in report["config"]
    assert (report["answers"], report["proxied"]) == ([FETCH, "{}"], 0)
    [head] = report["heads"]
    lines = head.rstrip().split("\r\n")
    assert lines[0] == f"GET {scw_http.PUBLIC_PATH}1 HTTP/1.1"
    # http.client adds Host and the refusal of an encoding, nothing else.
    assert sorted(line.partition(":")[0].lower() for line in lines[1:]) == [
        "accept",
        "accept-encoding",
        "host",
        "user-agent",
    ]
    assert "Accept-Encoding: identity" in lines and "made-up" not in head
