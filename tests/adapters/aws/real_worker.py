"""The one way the tests run the guard's real subprocess (plan Z1.2.4, D18; decision 2026-11-18).

The network guard of pytest does not cover a subprocess (F82), so a test with the real
``python -I -m infra.adapters.aws.worker`` must end before the first request. ``probe``
runs ``WorkerIdentitySource`` and fails the test when the subprocess could have reached the
network, instead of trusting each test's own assertion:

- before the start: the home directory of the test (the subprocess inherits it through
  ``AWS_STAGE_ENV``) has no ``.aws`` (no SSO token of the workstation), the generated
  ``credentials`` file is empty (no static keys) and every ``credential_process`` runs
  ``helper_process.py``;
- after the answer: the credentials step did not end (``credentials`` is unset, so the
  subprocess never started the ``caller`` step with GetCallerIdentity), the error is in the
  ``credentials`` step, and no helper issued usable credentials (``helper_process.py``
  leaves ``ISSUED`` in the generated directory, its working directory, when it does; this
  covers an answer without facts, e.g. the total limit, and a request in the credentials
  step itself, e.g. AssumeRole after the helper).

The log mode (plan Z1.11.7g, D12, condition 18) has the same checks in ``run_log``: before
the start as above, after it the marker in the generated directory (the helper's working
directory, also when the request is in a run's ``log-*`` directory) and an answer that ended
in the credentials step. ``CheckedLogRunner`` gives them to the adapter as its ``LogRunner``.

A test that replaces ``identity.run_tool`` (``decision_log.run_tool`` for the log mode) with
a stand-in that never starts the worker module marks it with ``stand_in``; only then are the
checks skipped. Only this file lifts the session's cloud fuse (``cloud_fuse.py``), in the real
branch after ``check_before_start`` and for one run (plan Z1.11.7i, D9, F4); a stand-in never
does. Nothing here is a hook
in the production code (D12): the checks read the files and the answer the test already has.
``test_real_worker.py`` makes every test go through here (static scan) and proves the checks.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

import pytest
from aws_isolated import HELPER

from cloud_fuse import FUSE
from infra.adapters.aws import decision_log, identity
from infra.adapters.aws.decision_log import WorkerLogRunner
from infra.adapters.aws.identity import WorkerIdentitySource
from infra.adapters.aws.protocol import decode_log_answer
from infra.domain.guard.aws_errors import WorkerFailure
from infra.domain.guard.aws_protocol import IdentityFacts, IdentityRequest
from infra.domain.results import Finding
from infra.ports.aws_identity import IsolatedPaths, WorkerAccess

# Left by helper_process.py next to request.json when it prints usable credentials.
ISSUED: Final = "helper-issued"
# The worker module's name for the tests' own assertions (the scan keeps MODULE here).
WORKER_MODULE: Final = identity.MODULE
_STAND_IN: Final = "_d18_stand_in"


def stand_in[F: Callable[..., Any]](run: F) -> F:
    """Mark a replacement of ``identity.run_tool`` that never starts the worker module."""
    setattr(run, _STAND_IN, True)
    return run


def _real(module: Any = identity) -> bool:
    # The runner as the module will look it up (a test may have replaced it).
    return not getattr(vars(module)["run_tool"], _STAND_IN, False)


def check_before_start(paths: IsolatedPaths) -> None:
    """Fail the test when the subprocess could get usable credentials without a helper."""
    # The subprocess inherits HOME and USERPROFILE (AWS_STAGE_ENV), so its ~ is this one.
    home = Path("~").expanduser()
    if (home / ".aws").exists():
        pytest.fail(
            f"D18: the real subprocess would see {home / '.aws'}; use the fixture with an "
            "empty home directory"
        )
    if paths.credentials_file.read_bytes():
        pytest.fail("D18: the generated credentials file is not empty (static keys)")
    for line in paths.config_file.read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        if key.strip() == "credential_process" and str(HELPER) not in value:
            pytest.fail("D18: a credential_process that is not helper_process.py")


def check_before_caller(result: IdentityFacts | Finding, directory: Path) -> None:
    """Fail the test when the subprocess got past the credentials step (D18)."""
    if (directory / ISSUED).exists():
        pytest.fail(
            "D18: a helper issued usable credentials to the real subprocess, which then "
            "goes to the network (AssumeRole or GetCallerIdentity)"
        )
    if isinstance(result, Finding):
        return
    if (
        result.credentials is not None
        or result.caller is not None
        or result.role is not None
        or result.role_skipped
        or result.error_step != "credentials"
    ):
        pytest.fail(
            "D18: the real subprocess reached the caller step (GetCallerIdentity); "
            f"answer: credentials={result.credentials is not None}, "
            f"step={result.error_step}, error={result.error}. Run this case in the pytest "
            "process with moto or Stubber"
        )


def probe(
    paths: IsolatedPaths,
    request: IdentityRequest,
    *,
    timeout: float = identity.TIMEOUT,
    python: Path | None = None,
) -> IdentityFacts | Finding:
    """``WorkerIdentitySource(timeout, python).probe`` with the checks of D18."""
    if not _real():
        return WorkerIdentitySource(timeout, python).probe(paths, request)
    check_before_start(paths)
    with FUSE.lifted():  # one run, after the checks (plan Z1.11.7i, F4)
        result = WorkerIdentitySource(timeout, python).probe(paths, request)
    check_before_caller(result, paths.directory)
    return result


def check_log_answer(out: bytes | WorkerFailure, directory: Path) -> None:
    """Fail the test when the log mode's real subprocess got past the credentials step."""
    if (directory / ISSUED).exists():
        pytest.fail(
            "D18: a helper issued usable credentials to the real subprocess of the log mode, "
            "which then goes to the network (GetCallerIdentity, AssumeRole, S3)"
        )
    answer = out if isinstance(out, str) else decode_log_answer(out)
    if isinstance(answer, str):
        return
    if (
        answer.credentials is not None
        or answer.caller is not None
        or answer.result is not None
        or answer.error_step != "credentials"
    ):
        pytest.fail(
            "D18: the real subprocess of the log mode reached the caller step; "
            f"step={answer.error_step}, error={answer.error}. Run this case in the pytest "
            "process with moto or Stubber"
        )


def run_log(
    access: WorkerAccess,
    request_file: Path,
    *,
    timeout: float = identity.TIMEOUT,
    python: Path | None = None,
) -> bytes | WorkerFailure:
    """``WorkerLogRunner(timeout, python).run`` with the checks of D18 (condition 18)."""
    if not _real(decision_log):
        return WorkerLogRunner(timeout, python).run(access, request_file)
    check_before_start(access.paths)
    with FUSE.lifted():  # one run, after the checks (plan Z1.11.7i, F4)
        out = WorkerLogRunner(timeout, python).run(access, request_file)
    check_log_answer(out, access.paths.directory)
    return out


class CheckedLogRunner:
    """The adapter's ``LogRunner`` with the real subprocess, every run through ``run_log``."""

    def __init__(self, timeout: float = identity.TIMEOUT, python: Path | None = None) -> None:
        self._timeout, self._python = timeout, python

    def run(self, access: WorkerAccess, request_file: Path) -> bytes | WorkerFailure:
        return run_log(access, request_file, timeout=self._timeout, python=self._python)
