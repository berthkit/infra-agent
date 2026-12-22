"""Session-wide test setup.

The whole test session runs without the network (plan Z1.1.13, P1-P4) and without the real
cloud subprocess, in an empty home directory (plan Z1.11.7i, D9, F1). The mechanisms are in
network_guard.py and cloud_fuse.py; both are imported without a condition (S13). The marker
is registered here, not in pyproject.toml, so a copy of this file with both modules works on
its own (the pytester proofs in tests/test_network_guard.py).

This is the only conftest.py: mypy checks tests/ as top-level modules, so a second one
(it was tests/cli/conftest.py) would be a duplicate module named conftest.
"""

import importlib
import os
from collections.abc import Callable, Generator

import pytest

import cloud_fuse
from network_guard import GUARD, MARKER, MARKER_HELP, swallowed_message, take_attempts


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", MARKER_HELP)
    # urllib3 (botocore's HTTP client) binds a socket to ::1 when it is imported, to learn
    # whether IPv6 works (urllib3.util.connection.HAS_IPV6): a local probe, not a request.
    # Imported before the block, so the in-process tests of the AWS guard's subprocess
    # count only the attempts of the code under test (plan Z1.2.4, B32, B35).
    importlib.import_module("urllib3.util.connection")
    GUARD.block()
    cloud_fuse.FUSE.install()


def pytest_unconfigure(config: pytest.Config) -> None:
    cloud_fuse.FUSE.remove()
    GUARD.lift()


def _swallowed(during: str = "the test") -> str | None:
    """The report of every attempt of both guards since the last call, or None."""
    network, cloud = take_attempts(), cloud_fuse.take_attempts()
    parts = [swallowed_message(network, during=during)] if network else []
    if cloud:
        parts.append(cloud_fuse.swallowed_message(cloud, during=during))
    return "\n".join(parts) or None


@pytest.hookimpl(wrapper=True)
def pytest_runtest_protocol(
    item: pytest.Item, nextitem: pytest.Item | None
) -> Generator[None, object, object]:
    # Setup, call and teardown, including module-scoped fixtures set up for this item.
    allowed = item.get_closest_marker(MARKER) is not None
    if allowed:
        GUARD.lift()
    try:
        return (yield)
    finally:
        if allowed:
            GUARD.block()


@pytest.hookimpl(wrapper=True)
def pytest_make_collect_report(
    collector: pytest.Collector,
) -> Generator[None, pytest.CollectReport, pytest.CollectReport]:
    # An attempt swallowed while a module (or its directory's conftest.py) is collected
    # fails that collector, not the first test that runs later (plan Z1.1.14, P6).
    report = yield
    swallowed = _swallowed(during="collection")
    if swallowed and not report.failed:
        report.outcome = "failed"
        report.longrepr = swallowed
    return report


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    report = yield
    swallowed = _swallowed()
    if swallowed and not report.failed:
        # The code under test caught NetworkBlockedError or CloudFuseError; the attempt still
        # fails the test, also when it then skipped or was marked xfail (review r1 of the
        # code, D1).
        report.outcome = "failed"
        report.longrepr = swallowed
        if hasattr(report, "wasxfail"):
            del report.wasxfail
    return report


# --- CLI subprocesses ---------------------------------------------------------------

# Typer reads most of these at import time, so they only matter for subprocesses.
_VOLATILE_ENV = (
    "GITHUB_ACTIONS",
    "FORCE_COLOR",
    "PY_COLORS",
    "TERMINAL_WIDTH",
    "COLUMNS",
    "PYTHONIOENCODING",
    "PYTHONUTF8",
    "INFRA_DEBUG",
    "_INFRA_COMPLETE",
)


@pytest.fixture
def subprocess_env() -> Callable[..., dict[str, str]]:
    """Return a builder for a subprocess environment without CI and encoding overrides."""

    def build(**overrides: str) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k not in _VOLATILE_ENV}
        env.update(overrides)
        return env

    return build
