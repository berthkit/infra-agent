"""``infra log verify-bucket`` through ``main`` (plan Z1.11.7i, acceptance; A3, A5, A8, A16, A17,
S4, S8-S12, F5).

The command runs on a copy of tests/fixtures/tenancy/valid/s3 with the lock of its bootstrap,
behind the real AWS guard on the stand-in ports of test_cloud_command.py, and on the real
``AwsLogBackendAdapter`` whose runner answers here: ``runs`` is the number of its calls. The
guard's stand-in store hands out ``./generated``, the directory of the lock, for the runs.
The last tests take the real ports on every way through ``main()``, in a home whose only
source of credentials is helper_process.py in a scenario that issues none (F5): the cloud
fuse refuses the start of the worker, and a broken fuse would still reach no request.
"""

import json
import re
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest
from test_cloud_command import BackendFiles, Files, both_guards, codes, repo, scw_repo

import aws_guard_fixtures
from aws_guard_fixtures import ROLE_ID, Source, Store, aws_guards, facts, profile
from cloud_fuse import expected_refusal
from infra.adapters.aws import identity
from infra.adapters.aws.decision_log import AwsLogBackendAdapter
from infra.adapters.aws.protocol import encode_log_answer
from infra.adapters.catalog import load_catalogs
from infra.adapters.fs import discovery
from infra.adapters.tools import runner
from infra.app.guard import AwsGuardPorts
from infra.cli import main as cli_main
from infra.cli.cloud import CloudPorts, Guards
from infra.cli.context_options import CONTEXT_OPTIONS
from infra.cli.main import build_app, main
from infra.domain.catalog.models import Platform
from infra.domain.guard.aws_log_protocol import (
    LISTING,
    LISTING_FILE,
    ListResult,
    LockResult,
    LogAnswer,
    LogRequest,
)
from infra.domain.naming import (
    LogicalName,
    Placement,
    ResourceName,
    merged_lock,
    names_lock_bytes,
    resource_name,
)
from infra.ports.account_guard import AccountGuard
from infra.ports.aws_identity import WorkerAccess
from log_fakes import BOOT, approval, chain_bytes
from scw_guard_fixtures import BACKEND, backend_facts

__all__ = ["repo", "scw_repo"]  # fixtures of test_cloud_command.py

BUCKET = f"acme-shop-project-log-{BACKEND}-eu-central-1-an"
LOCK = Path("generated", "names.lock.yaml")
QUEUED = Path(".infra", "pending-log", "shop", "_bootstrap", "00000001.json")
RULE = LockResult(enabled=True, mode="GOVERNANCE", days=1)
HASH = "ab" * 32
HELPER = Path(__file__).resolve().parents[1] / "adapters" / "aws" / "helper_process.py"
PYTHON = Path(getattr(sys, "_base_executable", sys.executable))
NO_CREDENTIALS = f"{PYTHON} -I {HELPER} fail"  # the helper's scenario that issues none


class Runner:
    """``LogRunner`` of an empty chain: ``lock`` answers ``lock``, ``list`` nothing."""

    def __init__(self) -> None:
        self.lock = RULE
        self.requests: list[LogRequest] = []

    def run(self, access: WorkerAccess, request_file: Path) -> bytes:
        request = LogRequest.model_validate_json(request_file.read_bytes())
        self.requests.append(request)
        if request.operation.op == "lock":
            return encode_log_answer(LogAnswer(result=self.lock))
        assert request.operation.op == "list", "an empty chain has nothing to read"
        (request_file.parent / LISTING_FILE).write_bytes(LISTING.dump_json(()))
        return encode_log_answer(LogAnswer(result=ListResult(file=LISTING_FILE, versions=0)))

    @property
    def ops(self) -> list[str]:
        return [request.operation.op for request in self.requests]


class Ports:
    """The ``CloudPorts`` of one test: records which factory was called."""

    def __init__(
        self,
        files: Any = None,
        source: Source | None = None,
        guards: Callable[[AwsGuardPorts], Mapping[Platform, AccountGuard]] = aws_guards,
    ) -> None:
        self.runner, self.built = Runner(), list[str]()
        self.source = source or Source(backend_facts())
        self._files, self._guards = files or BackendFiles(), guards

    def guards(self) -> Guards:
        self.built.append("guards")
        return self._guards(AwsGuardPorts(self._files, Store(), self.source))

    def backend(self) -> AwsLogBackendAdapter:
        self.built.append("backend")
        return AwsLogBackendAdapter(self.runner)

    def run(self, capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict[str, Any]]:
        app = build_app(cloud=CloudPorts(guards=self.guards, log_backend=self.backend))
        code = main(["--json", "log", "verify-bucket", "--aws-profile", "dev", *args], app=app)
        envelope: dict[str, Any] = json.loads(capsys.readouterr().out)
        return code, envelope


def hidden(ports: Ports) -> list[str]:
    """S10: the role's id and ARNs, the log's role, op_id, the session name, the anchor."""
    op_id = ports.runner.requests[0].target.op_id
    return [ROLE_ID, "arn:", "infra-log-writer", op_id, f"infra-{op_id}", HASH]


@pytest.fixture
def stage(repo: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The bootstrap of the project, with the lock of its log bucket, as the directory."""
    logical = LogicalName("acme", "shop", "project", "log")
    named = resource_name(
        logical, "bucket", Placement("aws", BACKEND, "eu-central-1"), load_catalogs()["aws"]
    )
    assert isinstance(named, ResourceName) and named.name == BUCKET
    directory = repo / "projects" / "shop" / "bootstrap"
    (directory / LOCK).parent.mkdir(parents=True)
    lock = merged_lock(None, "acme", "shop", [("project", "log", named)])
    (directory / LOCK).write_bytes(names_lock_bytes(lock))
    monkeypatch.chdir(directory)
    monkeypatch.setenv("PWD", str(directory))
    return directory


def test_the_help_has_exactly_the_options_of_the_interface(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # S8: no repo_context; A2: the real ports are only built, with the fuse on.
    assert main(["log", "verify-bucket", "--help"]) == 0
    options = set(re.findall(r"^\s+(--[a-z-]+)", capsys.readouterr().out, re.MULTILINE))
    assert options == {"--anchor", *CONTEXT_OPTIONS, "--help"}


def test_a_clean_empty_chain_in_json_and_in_text(
    stage: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ports, real = Ports(), discovery.LocalRepoContext.tenancy

    def tenancy(self: discovery.LocalRepoContext, project: str) -> Any:
        # S4: once the guard asked its source, the body runs; the tenancy is the session's.
        assert ports.source.requests == [], "the body read the repository's tenancy"
        return real(self, project)

    monkeypatch.setattr(discovery.LocalRepoContext, "tenancy", tenancy)
    code, envelope = ports.run(capsys)
    assert (code, envelope["status"], envelope["findings"]) == (0, "ok", [])
    assert envelope["data"] == {
        "project": "shop",
        "environment": None,
        "stage": "bootstrap",
        "bucket": BUCKET,
        "entries": 0,
        "anchor": False,
        "runs": 2,
        "object_lock": {"enabled": True, "mode": "GOVERNANCE", "days": 1, "event_hold": False},
        "expectation": "unchecked",
    }
    assert (ports.runner.ops, ports.built) == (["lock", "list"], ["guards", "backend"])  # A5
    assert [value for value in hidden(ports) if value in json.dumps(envelope)] == []  # S10
    ports.built.clear()
    ports.source.requests.clear()
    text_app = build_app(cloud=CloudPorts(guards=ports.guards, log_backend=ports.backend))
    assert main(["log", "verify-bucket", "--aws-profile", "dev"], app=text_app) == 0
    text = capsys.readouterr().out
    assert f"log bucket {BUCKET}\n" in text and "0 entries, 2 runs" in text
    assert "GOVERNANCE, 1 day" in text and "were not checked" in text
    assert "Without --anchor" in text


@pytest.mark.parametrize(
    ("lock", "args", "expected"),
    [
        pytest.param(LockResult(enabled=True), [], "GUARD-LOG-002", id="no-default-rule"),
        pytest.param(RULE, ["--anchor", f"1:{HASH}"], "GUARD-LOG-001", id="empty-with-anchor"),
    ],
)
def test_a_finding_blocks_with_the_whole_data(
    stage: Path,
    capsys: pytest.CaptureFixture[str],
    lock: LockResult,
    args: list[str],
    expected: str,
) -> None:
    ports = Ports()
    ports.runner.lock = lock
    code, envelope = ports.run(capsys, *args)
    assert (code, envelope["status"], codes(envelope)) == (2, "blocked", [expected])
    data = envelope["data"]
    assert (data["bucket"], data["anchor"], data["runs"]) == (BUCKET, bool(args), 2)
    assert (data["expectation"], len(data)) == ("unchecked", 9)  # A17: never a part
    assert [value for value in hidden(ports) if value in json.dumps(envelope)] == []  # S10


def remove_lock(stage: Path) -> None:
    (stage / LOCK).unlink()


def queue_an_entry(stage: Path) -> None:
    queued = stage.parents[2] / QUEUED
    queued.parent.mkdir(parents=True)
    queued.write_bytes(chain_bytes([approval(BOOT)], queued=True)[0])


@pytest.mark.parametrize(
    ("change", "expected"),
    [(remove_lock, "NAMES-LOCK-004"), (queue_an_entry, "LOG-QUEUE-001")],
)
def test_a_stop_before_the_first_run_of_the_log_has_no_data(
    stage: Path,
    capsys: pytest.CaptureFixture[str],
    change: Callable[[Path], None],
    expected: str,
) -> None:
    # A17 and the acceptance: no lock is a block of the command, and the backend never runs.
    change(stage)
    ports = Ports()
    code, envelope = ports.run(capsys)
    assert (code, codes(envelope), envelope["data"]) == (2, [expected], None)
    assert (ports.runner.ops, len(ports.source.requests)) == ([], 1)


@pytest.mark.parametrize("value", ["01:" + "1" * 64, "1:" + "A" * 64, f"1:{HASH}x"])
def test_a_malformed_anchor_stops_before_the_guard(
    stage: Path, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    # S11, A16: Typer parses it while it reads the options, with the text of log verify.
    ports = Ports()
    code, envelope = ports.run(capsys, "--anchor", value)
    assert (code, codes(envelope)) == (1, ["CLI-USAGE-001"])
    assert (ports.built, ports.source.requests) == ([], [])
    assert main(["--json", "log", "verify", "bootstrap", "--anchor", value]) == 1
    (local,) = json.loads(capsys.readouterr().out)["findings"]
    message = envelope["findings"][0]["message"]
    assert message == local["message"].replace("'infra log verify ", "'infra log verify-bucket ")
    assert value not in message


@pytest.mark.parametrize(
    ("where", "expected", "built"),
    [
        pytest.param("projects/shop", "GUARD-CONTEXT-001", ["guards"], id="project"),
        pytest.param("projects/shop/envs/dev", "LOG-VERIFY-001", ["guards", "backend"], id="env"),
    ],
)
def test_a_directory_without_a_stage_is_an_error_without_a_run_of_the_log(
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    where: str,
    expected: str,
    built: list[str],
) -> None:
    # A8: the guard refuses a directory without an environment; the body one without a stage.
    monkeypatch.chdir(repo / where)
    monkeypatch.setenv("PWD", str(repo / where))
    ports = Ports(Files(), Source(facts()))
    code, envelope = ports.run(capsys)
    assert (code, codes(envelope), envelope["data"]) == (1, [expected], None)
    assert (ports.built, ports.runner.ops) == (built, [])


@pytest.mark.parametrize(
    ("where", "args"),
    [
        pytest.param("", ["--project", "shop", "--env", "eu"], id="scaleway-env"),
        pytest.param("projects/shop/bootstrap", [], id="bootstrap-with-scaleway-identities"),
    ],
)
def test_a_scaleway_stage_never_reaches_the_body(
    scw_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    where: str,
    args: list[str],
) -> None:
    # The acceptance: the real ScalewayAccountGuard on stand-in ports (plan Z1.2.5a).
    monkeypatch.chdir(scw_repo / where)
    monkeypatch.setenv("PWD", str(scw_repo / where))
    ports = Ports(guards=both_guards)
    code, envelope = ports.run(capsys, *args, "--scw-profile", "plan")
    assert (code, codes(envelope), envelope["data"]) == (2, ["GUARD-INCOMPLETE-001"], None)
    assert (ports.built, ports.runner.ops) == (["guards"], [])


# --- the real ports on every way through main() (A3, S12 a, F5) ------------------------------

ARGV = ["--json", "log", "verify-bucket", "--project", "shop", "--env", "dev"]
ARGV += ["--aws-profile", "dev"]


@pytest.fixture
def helper_home(repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "helper-home"
    (home / ".aws").mkdir(parents=True)
    config = profile().replace(aws_guard_fixtures.HELPER, NO_CREDENTIALS)
    (home / ".aws" / "config").write_text(config, encoding="utf-8", newline="\n")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    return home


def spied_main(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> int:
    """S12 (a): a spy that passes the call on to the real runner."""
    real = runner.run_tool
    monkeypatch.setattr(identity, "run_tool", lambda *a, **k: real(*a, **k))
    return main(argv)


WAYS: dict[str, Callable[[list[str], pytest.MonkeyPatch], int]] = {
    "main": lambda argv, _: main(argv),
    "build_app": lambda argv, _: main(argv, app=build_app()),
    "module": lambda argv, _: main(argv, app=cli_main.app),
    "spy": spied_main,
}


@pytest.mark.usefixtures("helper_home")
@pytest.mark.parametrize("way", WAYS)
def test_every_way_with_the_real_ports_meets_the_fuse(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], way: str
) -> None:
    with expected_refusal():
        code = WAYS[way](ARGV, monkeypatch)
    envelope = json.loads(capsys.readouterr().out)
    assert (code, codes(envelope)) == (1, ["CLI-INTERNAL-001"])
