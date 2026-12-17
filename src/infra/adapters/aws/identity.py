"""Run the guard's subprocess through the tool runner (plan Z1.2.4, D15, V4).

``sys.executable -I -m infra.adapters.aws.worker <request.json>`` runs in the generated
directory with ``AWS_STAGE_ENV`` and the four variables of ``aws_set_env``; stdin is closed
(the runner's ``DEVNULL``), so a ``credential_process`` helper inherits a closed stdin. The
runner kills the whole process tree when the subprocess ends, also the helper's children
(R17). Its stderr is never read into a message: a traceback could hold a session name.
The log mode's runner (``infra.adapters.aws.decision_log``, plan Z1.11.7g) starts the same
module the same way and maps the runner's failures with ``runner_failure``.
"""

import sys
from pathlib import Path
from typing import Final

from infra.adapters.aws.env import AWS_STAGE_ENV, aws_set_env
from infra.adapters.aws.files import write_new
from infra.adapters.aws.protocol import decode_facts, encode_request
from infra.adapters.tools.runner import run_tool
from infra.domain.guard.aws_errors import (
    WorkerFailure,
    worker_error_finding,
    worker_failure_finding,
)
from infra.domain.guard.aws_protocol import IdentityFacts, IdentityRequest
from infra.domain.results import Failed, Finding
from infra.ports.aws_identity import IsolatedPaths

MODULE: Final = "infra.adapters.aws.worker"
REQUEST_FILE: Final = "request.json"
TIMEOUT: Final = 120.0
OUTPUT_LIMIT: Final = 1 << 20

# The runner's own failures, by code (plan Z1.1.4).
_RUNNER_FAILURES: Final[dict[str, WorkerFailure]] = {
    "TOOL-TIMEOUT-001": "timeout",
    "TOOL-OUTPUT-001": "output-limit",
    # A process that left the tree still holds the output: the answer may be cut short
    # (impl-rv Z1.2.4b r1, note 8).
    "TOOL-OUTPUT-002": "held-output",
}


def runner_failure(code: str) -> WorkerFailure:
    """The failure of a run the tool runner ended itself, by the runner's code."""
    return _RUNNER_FAILURES.get(code, "start-failed")


class WorkerIdentitySource:
    """``AwsIdentitySource`` with a Python subprocess (D15)."""

    def __init__(self, timeout: float = TIMEOUT, python: Path | None = None) -> None:
        self._timeout = timeout
        self._python = python or Path(sys.executable)

    def probe(self, paths: IsolatedPaths, request: IdentityRequest) -> IdentityFacts | Finding:
        request_file = paths.directory / REQUEST_FILE
        try:
            write_new(request_file, encode_request(request))
        except OSError:
            # A write error, or a second probe in the same directory (O_EXCL): a finding,
            # never an exception with a path (impl-rv Z1.2.4b r1, note 8).
            return worker_failure_finding("request-write")
        try:
            run = run_tool(
                self._python,
                ["-I", "-m", MODULE, str(request_file)],
                cwd=paths.directory,
                timeout=self._timeout,
                base_env=AWS_STAGE_ENV,
                set_env=aws_set_env(paths),
                stdout_limit=OUTPUT_LIMIT,
            )
        except Failed as exc:
            return worker_failure_finding(runner_failure(exc.findings[0].code))
        if run.returncode != 0:
            return worker_failure_finding("exit-code")
        facts = decode_facts(run.stdout)
        if isinstance(facts, str):
            return worker_failure_finding(facts)
        step, kind = facts.error_step, facts.error
        if step is not None and kind is not None and worker_error_finding(step, kind) is None:
            return worker_failure_finding("unknown-pair")
        return facts
