"""``WorkerLogRunner``: the start of the log mode's subprocess (plan Z1.11.7g, D1, D12).

The runner is replaced by marked stand-ins (``real_worker.stand_in``), so no process starts;
every run goes through ``real_worker.run_log`` like any test of the real subprocess (D18).
"""

from pathlib import Path
from typing import Any

import pytest
import real_worker
from s3_log import access_in, identity

from infra.adapters.aws import decision_log
from infra.adapters.aws.env import AWS_STAGE_ENV, aws_set_env
from infra.adapters.aws.identity import OUTPUT_LIMIT, TIMEOUT
from infra.adapters.tools.runner import ToolRun
from infra.domain.results import Failed, Finding
from infra.ports.aws_identity import WorkerAccess

PYTHON = Path("/opt/python/bin/python3").resolve()


@pytest.fixture
def access(tmp_path: Path) -> WorkerAccess:
    return access_in(tmp_path / "generated", identity())


def _ran(returncode: int, stdout: bytes = b"") -> ToolRun:
    return ToolRun(PYTHON, (), returncode, stdout, b"", False, None)


def test_the_run_is_the_guards_command_in_the_generated_directory(
    access: WorkerAccess, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[tuple[Path, list[str], dict[str, Any]]] = []

    @real_worker.stand_in
    def runner(executable: Path, args: list[str], **kwargs: Any) -> ToolRun:
        calls.append((executable, list(args), kwargs))
        return _ran(0, b'{"answer": 1}')

    monkeypatch.setattr(decision_log, "run_tool", runner)
    request_file = access.paths.directory / "log-x" / "request.json"
    assert real_worker.run_log(access, request_file, python=PYTHON) == b'{"answer": 1}'
    ((executable, args, kwargs),) = calls
    assert executable == PYTHON
    assert args == ["-I", "-m", real_worker.WORKER_MODULE, str(request_file)]
    assert kwargs == {
        "cwd": access.paths.directory,
        "timeout": TIMEOUT,
        "base_env": AWS_STAGE_ENV,
        "set_env": aws_set_env(access.paths),
        "stdout_limit": OUTPUT_LIMIT,
    }


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        ("TOOL-TIMEOUT-001", "timeout"),
        ("TOOL-OUTPUT-001", "output-limit"),
        ("TOOL-OUTPUT-002", "held-output"),
        ("TOOL-START-001", "start-failed"),
        ("TOOL-OTHER-999", "start-failed"),
    ],
)
def test_the_runners_failures(
    access: WorkerAccess, monkeypatch: pytest.MonkeyPatch, code: str, reason: str
) -> None:
    @real_worker.stand_in
    def runner(executable: Path, args: list[str], **kwargs: Any) -> ToolRun:
        raise Failed(Finding(source="tool", severity="error", code=code, message="m"))

    monkeypatch.setattr(decision_log, "run_tool", runner)
    assert real_worker.run_log(access, access.paths.directory / "request.json") == reason


def test_an_exit_code_is_a_failure_without_the_output(
    access: WorkerAccess, monkeypatch: pytest.MonkeyPatch
) -> None:
    @real_worker.stand_in
    def runner(executable: Path, args: list[str], **kwargs: Any) -> ToolRun:
        return _ran(1, b'{"result": {"exists": false}}')

    monkeypatch.setattr(decision_log, "run_tool", runner)
    assert real_worker.run_log(access, access.paths.directory / "request.json") == "exit-code"
