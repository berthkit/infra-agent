"""A Scaleway stage never reaches the sending of the queue (plan Z1.11.7f, P10 A; condition 6).

The real guards of both platforms on stand-in ports, a client repository with a queue that is
not sent and a body that opens the log of ``bootstrap`` for writing, as a command that changes
the status does. Until part f of Z1.2.5 the Scaleway guard hands out no access to the log, so
the body does not run. The same arrangement on the AWS stage ``bootstrap`` sends the queue:
the test sees a sending where there is one. The log of a Scaleway stage belongs to Z1.2.5d.
"""

from pathlib import Path

import pytest

from aws_guard_fixtures import Source, Store, context, valid_tenancy
from infra.adapters.fs.decision_queue import LocalDecisionQueue
from infra.adapters.fs.paths import RepoRoot
from infra.app.guard import AwsAccountGuard, AwsGuardPorts, GuardedRun, GuardedSession, run_guarded
from infra.app.log_backend import log_target, open_log_for_write
from infra.app.scw_guard import ScalewayAccountGuard
from infra.domain.catalog.models import Platform
from infra.domain.context import Context
from infra.domain.guard.aws_log_protocol import LockResult, LogTarget
from infra.domain.tenancy.check import Tenancy
from infra.ports.account_guard import AccountGuard
from infra.ports.aws_identity import WorkerAccess
from infra.ports.aws_log import LockedLog
from infra.ports.decision_log import DecisionLog
from log_fakes import BOOT, MemoryDecisionLog, approval, chain_bytes
from scw_guard_fixtures import (
    ScwApiStub,
    ScwFiles,
    ScwStore,
    backend_facts,
    backend_files,
    bootstrap_context,
    eu_context,
    scw_tenancy,
)

QUEUE = ".infra/pending-log/shop/_bootstrap"


class Backend:
    """``AwsLogBackend`` with the bucket in memory; counts every call."""

    def __init__(self) -> None:
        self.calls = 0
        self.bucket = MemoryDecisionLog()

    def probe_bucket(self, access: WorkerAccess, target: LogTarget) -> bool:
        self.calls += 1
        return True

    def open_log(
        self, access: WorkerAccess, target: LogTarget, client: str, project: str
    ) -> DecisionLog:
        self.calls += 1
        return self.bucket

    def bucket_lock(self, access: WorkerAccess, target: LogTarget) -> LockResult:
        self.calls += 1
        return LockResult(enabled=True, mode="GOVERNANCE", days=1)

    def open_locked(
        self, access: WorkerAccess, target: LogTarget, client: str, project: str
    ) -> LockedLog:
        raise NotImplementedError


class Command:
    """A guarded command that changes the status of ``bootstrap``, on a queue of two entries."""

    def __init__(self, root: Path) -> None:
        self.root = RepoRoot.resolve(root)
        self.backend = Backend()
        self.data = chain_bytes([approval(op=1), approval(op=2)], queued=True)
        self.directory = root / QUEUE
        self.directory.mkdir(parents=True)
        for seq, data in enumerate(self.data, start=1):
            (self.directory / f"{seq:08d}.json").write_bytes(data)

    def body(self, session: GuardedSession) -> int:
        def queue(client: str, project: str) -> LocalDecisionQueue:
            return LocalDecisionQueue(self.root, client, project)

        target = log_target(session.tenancy, session.worker, "acme-shop-log", "0" * 16)
        return open_log_for_write(
            session.worker, target, BOOT, self.backend, queue, anchor=None
        ).removed

    def run(self, ctx: Context, tenancy: Tenancy) -> GuardedRun[int]:
        ports = AwsGuardPorts(backend_files(), Store(), Source(backend_facts()))
        guards: dict[Platform, AccountGuard] = {
            "aws": AwsAccountGuard(ports),
            "scaleway": ScalewayAccountGuard(ports, ScwFiles(), ScwApiStub(), ScwStore()),
        }
        home = {"HOME": "/home/user"}
        return run_guarded(ctx, tenancy, home, guards, self.body, windows=False)

    def files(self) -> list[bytes]:
        return [path.read_bytes() for path in sorted(self.directory.iterdir())]


@pytest.mark.parametrize("ctx", [eu_context(), bootstrap_context()], ids=["env", "bootstrap"])
def test_a_scaleway_stage_never_reaches_the_sending(tmp_path: Path, ctx: Context) -> None:
    command = Command(tmp_path)
    result = command.run(ctx, scw_tenancy())
    assert [finding.code for finding in result.findings] == ["GUARD-INCOMPLETE-001"]
    assert (result.ran, result.value, command.backend.calls) == (False, None, 0)
    assert (command.files(), command.backend.bucket.objects) == (command.data, {})


def test_the_same_command_on_the_aws_bootstrap_sends(tmp_path: Path) -> None:
    command = Command(tmp_path)
    result = command.run(context(environment=None, stage="bootstrap"), valid_tenancy())
    assert (result.findings, result.ran, result.value) == ((), True, 2)
    assert (command.files(), command.backend.calls) == ([], 2)  # open and the lock
    assert [command.backend.bucket.read(BOOT, seq) for seq in (1, 2)] == command.data
