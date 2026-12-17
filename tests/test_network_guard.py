"""Unit tests cannot use the network (plan Z1.1.13, proof 1; review r2 of the plan, W4, D7)."""

import ast
import gc
import socket
import urllib.request
import warnings
from collections.abc import Callable
from pathlib import Path

import pytest

from network_guard import GUARD, GUARDED_FUNCTIONS, MARKER, expected_block

TESTS = Path(__file__).resolve().parent
NETWORK_TESTS = TESTS / "tools" / "lockgen" / "test_network.py"

INNER = """
import socket

import pytest

from infra.cli.main import main
from infra.adapters.tools import doctor


def test_opens_a_socket():
    socket.create_connection(("127.0.0.1", 9), timeout=1)


def _swallow():
    try:
        socket.create_connection(("127.0.0.1", 9), timeout=1)
    except Exception:
        return 1
    return 0


def test_swallows_the_error():
    assert _swallow() == 1


def test_the_cli_swallows_the_error(monkeypatch):
    # main() turns every Exception into CLI-INTERNAL-001 with exit code 1.
    def check_tools(*args, **kwargs):
        socket.create_connection(("127.0.0.1", 9), timeout=1)

    monkeypatch.setattr(doctor, "check_tools", check_tools)
    assert main(["doctor"]) == 1


@pytest.mark.xfail(reason="an expected failure does not hide an attempt")
def test_xfail_swallows_the_error():
    assert _swallow() == 1
    raise AssertionError


def test_skip_after_a_swallowed_attempt():
    _swallow()
    pytest.skip("a skip does not hide an attempt")


def test_after_a_swallowed_attempt():
    pass


@pytest.mark.network
def test_a_marked_test_may_create_a_socket():
    sock = socket.socket()
    sock.close()
"""


def test_the_guard_is_on() -> None:
    assert GUARD.active
    assert socket.socket.__name__ == "_GuardedSocket"


def test_a_unit_test_that_opens_a_socket_fails(pytester: pytest.Pytester) -> None:
    # A copy of the guard in a fresh pytest process (the outer one is already guarded).
    pytester.makeconftest((TESTS / "conftest.py").read_text(encoding="utf-8"))
    pytester.makepyfile(network_guard=(TESTS / "network_guard.py").read_text(encoding="utf-8"))
    pytester.makepyfile(test_inner=INNER)
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-rA")
    result.assert_outcomes(failed=5, passed=2)
    outcomes: dict[str, str] = {}
    for line in result.stdout.lines:  # the -rA summary: "PASSED test_inner.py::name"
        word, _, rest = line.partition(" ")
        if word in {"PASSED", "FAILED"} and "::" in rest:
            outcomes[rest.split("::")[1].split(" ")[0]] = word
    assert outcomes == {
        "test_opens_a_socket": "FAILED",
        "test_swallows_the_error": "FAILED",
        "test_the_cli_swallows_the_error": "FAILED",
        "test_xfail_swallows_the_error": "FAILED",
        "test_skip_after_a_swallowed_attempt": "FAILED",
        "test_after_a_swallowed_attempt": "PASSED",
        "test_a_marked_test_may_create_a_socket": "PASSED",
    }
    # Each failure for its own reason (review r1 of the code, D2): the raised error, or
    # the swallowed attempt with what was tried (the CLI's catch-all included).
    raised = "NetworkBlockedError: unit tests must not use the network"
    swallowed = "The code under test caught the error, but it tried during the test:"
    assert raised in _section(result.stdout.lines, "test_opens_a_socket")
    for name in (
        "test_swallows_the_error",
        "test_the_cli_swallows_the_error",
        "test_xfail_swallows_the_error",
        "test_skip_after_a_swallowed_attempt",
    ):
        section = _section(result.stdout.lines, name)
        assert swallowed in section, name
        assert "socket.getaddrinfo('127.0.0.1', 9)" in section, name


def _section(lines: list[str], name: str) -> str:
    """The failure report of one test in pytest's output."""
    start = next(i for i, line in enumerate(lines) if line.strip("_ ") == name)
    rest = enumerate(lines[start + 1 :], start + 1)
    end = next((i for i, line in rest if line.startswith(("___", "==="))), len(lines))
    return "\n".join(lines[start:end])


SWALLOWS_AT_IMPORT = """
import socket

try:
    socket.gethostbyname("example.com")
except Exception:
    pass


def test_never_runs():
    pass
"""


def _guarded_copy(pytester: pytest.Pytester) -> None:
    pytester.makeconftest((TESTS / "conftest.py").read_text(encoding="utf-8"))
    pytester.makepyfile(network_guard=(TESTS / "network_guard.py").read_text(encoding="utf-8"))


def test_an_attempt_at_collection_blames_its_module(pytester: pytest.Pytester) -> None:
    # Plan Z1.1.14, P6 (D2 of review r2 of Z1.1.13; review r1 of the plan, U2): the module
    # that swallowed the attempt fails to collect, not the first test that runs after it.
    _guarded_copy(pytester)
    pytester.makepyfile(test_innocent="def test_innocent():\n    pass\n")
    pytester.makepyfile(test_swallows_at_import=SWALLOWS_AT_IMPORT)
    going_on = pytester.runpytest_subprocess(
        "-p", "no:cacheprovider", "--continue-on-collection-errors"
    )
    going_on.assert_outcomes(passed=1, errors=1)
    going_on.stdout.fnmatch_lines(["*ERROR collecting test_swallows_at_import.py*"])
    going_on.stdout.fnmatch_lines(
        [
            "*ERROR collecting test_swallows_at_import.py*",
            "*caught the error, but it tried during collection:*",
            "*socket.gethostbyname('example.com')*",
        ]
    )
    # Without the flag the attempt stops the whole session (fail-closed).
    stopped = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    stopped.stdout.fnmatch_lines(["*Interrupted: 1 error during collection*"])
    assert stopped.ret != 0


ENTRY_POINTS: dict[str, Callable[[], object]] = {
    "socket": lambda: socket.socket(),
    "create_connection": lambda: socket.create_connection(("127.0.0.1", 9), timeout=1),
    "getaddrinfo": lambda: socket.getaddrinfo("example.com", 443),
    "socketpair": lambda: socket.socketpair(),
    "fromfd": lambda: socket.fromfd(0, socket.AF_INET, socket.SOCK_STREAM),
    "gethostbyname": lambda: socket.gethostbyname("example.com"),
    "gethostbyname_ex": lambda: socket.gethostbyname_ex("example.com"),
    "gethostbyaddr": lambda: socket.gethostbyaddr("127.0.0.1"),
    "getnameinfo": lambda: socket.getnameinfo(("127.0.0.1", 80), 0),
    "getfqdn": lambda: socket.getfqdn("example.com"),
    "urlopen": lambda: urllib.request.urlopen("http://127.0.0.1:9", timeout=1),
}


def test_every_guarded_function_has_a_case() -> None:
    assert set(GUARDED_FUNCTIONS) <= set(ENTRY_POINTS)


@pytest.mark.parametrize("name", sorted(ENTRY_POINTS))
def test_every_entry_point_is_blocked(name: str) -> None:
    with expected_block():
        ENTRY_POINTS[name]()


@pytest.mark.parametrize("name", ["fromfd", "socketpair"])
def test_a_blocked_call_leaks_no_descriptor(name: str) -> None:
    # On Linux and macOS socketpair() and, everywhere, fromfd() create a descriptor before
    # the socket class; the guard must refuse before that (review r1 of the plan, W1).
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with expected_block():
            ENTRY_POINTS[name]()
        gc.collect()
    assert [w for w in caught if issubclass(w.category, ResourceWarning)] == []


def test_what_was_bound_under_the_guard_works_once_it_is_lifted() -> None:
    # ssl defines `class SSLSocket(socket)` at import; imported during collection it
    # derives from the guarded class, and a network test must still open TLS sockets.
    class Derived(socket.socket):
        pass

    socketpair = socket.socketpair
    with expected_block():
        Derived()
    GUARD.lift()
    try:
        Derived().close()
        for end in socketpair():
            end.close()
    finally:
        GUARD.block()
    with expected_block():
        socketpair()


# --- only the network tests may lift the guard (P3) ----------------------------------


def _marks_network(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute) and node.attr == MARKER:
        base = node.value
        if isinstance(base, ast.Attribute):
            return base.attr == "mark"
        return isinstance(base, ast.Name) and base.id == "mark"
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"add_marker", "applymarker"}
    ):
        return any(isinstance(a, ast.Constant) and a.value == MARKER for a in node.args)
    return False


def network_marker_files(root: Path) -> list[Path]:
    """Files whose code (not their string literals) uses the network marker."""
    return [
        path
        for path in sorted(root.rglob("*.py"))
        if any(_marks_network(node) for node in ast.walk(ast.parse(path.read_bytes())))
    ]


def test_only_the_network_tests_may_use_the_network() -> None:
    assert network_marker_files(TESTS) == [NETWORK_TESTS]


MARKER_FORMS = {
    "decorator": "import pytest\n\n@pytest.mark.network\ndef test_x(): pass\n",
    "pytestmark": "import pytest\n\npytestmark = [pytest.mark.network]\n",
    "bare_mark": "from pytest import mark\n\n@mark.network\ndef test_x(): pass\n",
    "param": (
        "import pytest\n\n"
        "@pytest.mark.parametrize('v', [pytest.param(1, marks=pytest.mark.network)])\n"
        "def test_x(v): pass\n"
    ),
    "add_marker": "def test_x(request):\n    request.node.add_marker('network')\n",
    "applymarker": "def test_x(request):\n    request.applymarker('network')\n",
}


def test_every_form_of_the_marker_is_found(tmp_path: Path) -> None:
    for name, source in MARKER_FORMS.items():
        (tmp_path / f"test_{name}.py").write_text(source, encoding="utf-8", newline="\n")
    (tmp_path / "test_text.py").write_text(
        'SOURCE = "@pytest.mark.network"\n', encoding="utf-8", newline="\n"
    )
    found = {path.stem.removeprefix("test_") for path in network_marker_files(tmp_path)}
    assert found == set(MARKER_FORMS)
