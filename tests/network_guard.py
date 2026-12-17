"""No network in unit tests (plan Z1.1.13, P1-P4, P11).

tests/conftest.py blocks the socket module for the whole pytest session and lifts the
block only for tests marked ``network`` (tests/tools/lockgen/test_network.py, gated by
INFRA_NETWORK_TESTS). The block covers this process only: tools and CLI runs in a
subprocess are not covered.

Every blocked attempt is recorded before the error is raised, so a test still fails when
the code under test swallows NetworkBlockedError (e.g. the CLI turns every Exception into
CLI-INTERNAL-001; review r2 of the plan, W4), also when it ends as skipped or xfailed.

An attempt swallowed while tests are collected (at a module's import, or in the
conftest.py of its directory) fails the collection of that module, not the first test
that runs afterwards (plan Z1.1.14, P6). A collection error stops the whole session
unless pytest gets --continue-on-collection-errors: fail-closed on purpose. An attempt
in a directory's conftest.py is reported on the first module collected there.
"""

import socket
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any, NoReturn, Self

import pytest

MARKER = "network"
MARKER_HELP = f"{MARKER}: may use the network; gate the module with INFRA_NETWORK_TESTS"
MESSAGE = (
    "unit tests must not use the network: mark the test with @pytest.mark.network "
    "and gate its module with INFRA_NETWORK_TESTS (tests/conftest.py)"
)

ATTEMPTS: list[str] = []


class NetworkBlockedError(RuntimeError):
    """A unit test tried to use the network.

    Not an OSError: code under test catches OSError (e.g. _fetch turns it into
    TOOL-DOWNLOAD-001) and would hide the attempt behind an ordinary finding.
    """


def _refuse(attempt: str) -> NoReturn:
    ATTEMPTS.append(attempt)
    raise NetworkBlockedError(f"{MESSAGE}; attempted: {attempt}")


# Every replacement checks the guard when it is called, not when it was installed: a
# module imported while the guard is on keeps what it took from socket. ssl, for one,
# defines `class SSLSocket(socket)` at import, so SSLSocket derives from _GuardedSocket
# and must work again once a network test lifts the guard.


class _GuardedSocket(socket.socket):
    # A subclass, not a function: `class X(socket.socket)` and `socket.socket.<attr>`
    # keep working; only creating a socket fails, before any descriptor exists.
    def __new__(cls, *args: Any, **kwargs: Any) -> Self:
        if GUARD.active:
            _refuse("socket.socket()")
        return super().__new__(cls, *args, **kwargs)


def _guarded(name: str) -> Callable[..., Any]:
    original = getattr(socket, name)

    def replacement(*args: Any, **kwargs: Any) -> Any:
        if GUARD.active:
            _refuse(f"socket.{name}({', '.join(repr(a) for a in args[:2])})")
        return original(*args, **kwargs)

    replacement.__name__ = name
    return replacement


# Name lookups go to DNS without a socket object (getfqdn calls gethostbyaddr). On Linux
# and macOS socketpair() creates both descriptors before it calls the socket class, and
# fromfd() dups the descriptor first on every system: blocking only the class would leak
# them (ResourceWarning, an error under filterwarnings = error).
GUARDED_FUNCTIONS = (
    "fromfd",
    "getaddrinfo",
    "gethostbyaddr",
    "gethostbyname",
    "gethostbyname_ex",
    "getnameinfo",
    "socketpair",
)
_REPLACEMENTS: dict[str, object] = {
    "socket": _GuardedSocket,
    **{name: _guarded(name) for name in GUARDED_FUNCTIONS},
}


class Guard:
    """Replaces the socket module's entry points; ``lift`` and ``block`` nest per test."""

    def __init__(self) -> None:
        self._patch: pytest.MonkeyPatch | None = None

    @property
    def active(self) -> bool:
        return self._patch is not None

    def block(self) -> None:
        if self._patch is not None:
            return
        patch = pytest.MonkeyPatch()
        for name, replacement in _REPLACEMENTS.items():
            patch.setattr(socket, name, replacement)
        self._patch = patch

    def lift(self) -> None:
        if self._patch is None:
            return
        self._patch.undo()
        self._patch = None


GUARD = Guard()


def take_attempts() -> list[str]:
    """The attempts recorded since the last call, and forget them."""
    taken = list(ATTEMPTS)
    ATTEMPTS.clear()
    return taken


def swallowed_message(attempts: list[str], during: str = "the test") -> str:
    listed = "\n".join(f"  {attempt}" for attempt in attempts)
    return (
        f"{MESSAGE}\nThe code under test caught the error, but it tried during {during}:\n{listed}"
    )


@contextmanager
def expected_block() -> Iterator[None]:
    """For the guard's own tests: the block must fire inside, and its attempts are not
    reported as swallowed."""
    before = len(ATTEMPTS)
    with pytest.raises(NetworkBlockedError):
        yield
    assert len(ATTEMPTS) > before
    del ATTEMPTS[before:]
