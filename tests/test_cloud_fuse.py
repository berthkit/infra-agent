"""Proofs of the cloud fuse (plan Z1.11.7i, D9; conditions S1, S12, S13, F1, F4, A10, A11).

The fuse refuses a start of the worker module before the process exists, records it, and
fails a test or a collection that swallowed the refusal; the session's home is empty. The
ways through ``main()`` are in tests/cli/test_log_verify_bucket_cli.py.
"""

import os
import sys
from pathlib import Path

import pytest

from cloud_fuse import FUSE, WORKER_MODULE, CloudFuseError, Fuse, expected_refusal
from infra.adapters.tools import runner
from infra.domain.results import Blocked, Failed
from test_network_guard import _guarded_copy


def test_the_session_has_an_empty_home_without_cloud_variables() -> None:
    # F1: neither this process nor a CLI subprocess finds the developer's configuration.
    home = Path.home()
    assert home == FUSE.home
    assert not (home / ".aws").exists() and not (home / ".config").exists()
    cleared = [
        name
        for name in os.environ
        if name.upper().startswith(("AWS_", "SCW_")) or name.upper() == "XDG_CONFIG_HOME"
    ]
    assert cleared == []


def test_the_fuse_removes_the_cloud_variables_that_are_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # F1 where the variables exist: the test above passes also where none are set.
    names = ("AWS_PROFILE", "scw_secret_key", "XDG_CONFIG_HOME")
    for name in names:
        monkeypatch.setenv(name, "x")
    fuse = Fuse()
    fuse.install()
    try:
        assert [name for name in names if name in os.environ] == []
    finally:
        fuse.remove()
    assert [os.environ.get(name) for name in names] == ["x"] * 3


def test_the_fuse_is_on_in_every_test() -> None:
    # S13: installed without a condition, the replaced class in the runner.
    assert FUSE.active
    assert runner._Tree.__name__ == "_FusedTree"


@pytest.mark.parametrize("module", [WORKER_MODULE, f"{WORKER_MODULE}.__main__"])
def test_a_start_of_the_worker_is_refused_before_any_process(tmp_path: Path, module: str) -> None:
    # S12 (b): straight through the runner, as a new adapter or a spy passing a call on would.
    match = f"attempted: {WORKER_MODULE} with request.json"
    with expected_refusal(), pytest.raises(CloudFuseError, match=match):
        runner.run_tool(
            sys.executable, ["-I", "-m", module, "request.json"], cwd=tmp_path, timeout=30
        )
    run = runner.run_tool(sys.executable, ["-I", "-c", "pass"], cwd=tmp_path, timeout=30)
    assert run.returncode == 0  # any other process starts


def test_the_error_of_the_fuse_is_no_finding_of_the_tool() -> None:
    # F4: run_tool turns OSError into TOOL-START-001; Failed and Blocked are findings.
    assert not issubclass(CloudFuseError, OSError | Failed | Blocked)


INNER = """
import sys
from pathlib import Path

import pytest

from cloud_fuse import WORKER_MODULE, expected_refusal
from infra.adapters.tools.runner import run_tool


def start():
    try:
        run_tool(sys.executable, ["-I", "-m", WORKER_MODULE, "r.json"], cwd=Path.cwd(), timeout=30)
    except Exception:
        pass


def test_swallows_the_refusal():
    start()


@pytest.mark.network
def test_the_network_marker_lifts_only_the_network_guard():
    with expected_refusal():
        start()


def test_after_it():
    pass
"""
AT_IMPORT = """
from test_inner import start

start()


def test_never_runs():
    pass
"""


def test_a_swallowed_refusal_fails_its_test_and_its_collection(pytester: pytest.Pytester) -> None:
    # A copy of conftest.py with both modules in a fresh pytest process (A10, A11).
    _guarded_copy(pytester)
    pytester.makepyfile(test_inner=INNER, test_at_import=AT_IMPORT)
    result = pytester.runpytest_subprocess(
        "-p", "no:cacheprovider", "-rA", "--continue-on-collection-errors"
    )
    result.assert_outcomes(failed=1, passed=2, errors=1)
    out = "\n".join(result.stdout.lines)
    assert "FAILED test_inner.py::test_swallows_the_refusal" in out
    # F4: the marker network lifts the network guard, never the cloud fuse.
    assert "PASSED test_inner.py::test_the_network_marker_lifts_only_the_network_guard" in out
    assert "ERROR test_at_import.py" in out
    assert "tests must not start the real cloud subprocess" in out
    assert "it tried during collection:" in out
