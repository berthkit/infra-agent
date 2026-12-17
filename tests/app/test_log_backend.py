"""The choice between the bucket and the local queue, and the log's target (plan Z1.11.7g,
D8, D9, conditions 11 and 19; plan Z1.11.7f, D3, D7, D8, R1, R2, R6), on a stand-in of the
port ``AwsLogBackend`` with the fake of the log as the bucket, and the real queue."""

import ast
import inspect
from pathlib import Path
from typing import Literal

import pytest

from aws_guard_fixtures import valid_tenancy
from infra.adapters.fs.decision_queue import LocalDecisionQueue
from infra.adapters.fs.paths import RepoRoot
from infra.app import log_backend
from infra.app.decision_log import Independent, append_entry
from infra.app.log_backend import log_target, open_log_for_read, open_log_for_write
from infra.cli.exit_codes import exit_code_for
from infra.domain.guard.aws_log_errors import LogErrorKind, LogStep, log_error_finding
from infra.domain.guard.aws_log_protocol import LockResult, LogTarget
from infra.domain.guard.aws_protocol import IdentityRequest
from infra.domain.log.chain import Anchor
from infra.domain.log.codec import entry_hash
from infra.domain.log.keys import ChainRef
from infra.domain.results import Blocked, Failed, Location
from infra.domain.tenancy.check import Tenancy
from infra.ports.aws_identity import IsolatedPaths, WorkerAccess
from infra.ports.aws_log import LockedLog
from infra.ports.decision_log import DecisionLog, DecisionLogReader, DecisionQueue
from log_fakes import (
    BOOT,
    CLIENT,
    PROD,
    PROJECT,
    MemoryDecisionLog,
    approval,
    chain_bytes,
    transition,
)

Mode = Literal["plan", "human-bootstrap"]
How = Literal["write", "read"]
MODES: list[Mode] = ["plan", "human-bootstrap"]
QUEUE = ".infra/pending-log/shop/_bootstrap"
OP_ID = "0123456789abcdef"
BOOT_ENV = ChainRef(CLIENT, PROJECT, "prod", "bootstrap-prod")


def access(mode: Mode, partition: str = "aws") -> WorkerAccess:
    request = IdentityRequest(
        region="eu-west-1" if partition == "aws" else "cn-north-1",
        stage_account="123456789012",
        stage_partition=partition,
        mode=mode,
        bootstrap_role_names=("infra-bootstrap",) if mode == "human-bootstrap" else (),
        expected_sections={"profiles": {}, "sso_sessions": {}},
    )
    directory = Path("generated")
    paths = IsolatedPaths(directory, directory / "config", directory / "credentials")
    return WorkerAccess(paths, request, "AROAEXAMPLEPLAN00001")


class Backend:
    """``AwsLogBackend`` that answers the probe with ``answer`` and records the calls."""

    def __init__(self, answer: bool | Failed) -> None:
        self.answer = answer
        self.calls: list[str] = []
        self.opened = MemoryDecisionLog()
        self.lock: LockResult | Failed = LockResult(enabled=True, mode="GOVERNANCE", days=1)

    def probe_bucket(self, access: WorkerAccess, target: LogTarget) -> bool:
        self.calls.append("probe")
        if isinstance(self.answer, Failed):
            raise self.answer
        return self.answer

    def open_log(
        self, access: WorkerAccess, target: LogTarget, client: str, project: str
    ) -> DecisionLog:
        self.calls.append(f"open {client}/{project}")
        return self.opened

    def bucket_lock(self, access: WorkerAccess, target: LogTarget) -> LockResult:
        self.calls.append("lock")
        if isinstance(self.lock, Failed):
            raise self.lock
        return self.lock

    def open_locked(
        self, access: WorkerAccess, target: LogTarget, client: str, project: str
    ) -> LockedLog:
        raise NotImplementedError


class Queue:
    """The factory of the local queue: the real one in ``root`` with ``count`` entries."""

    def __init__(self, root: Path, count: int = 0) -> None:
        self.calls: list[tuple[str, str]] = []
        self.made = LocalDecisionQueue(RepoRoot.resolve(root), CLIENT, PROJECT)
        self.data = chain_bytes([approval(op=n) for n in range(1, count + 1)], queued=True)
        self.directory = root / QUEUE
        self.directory.mkdir(parents=True, exist_ok=True)
        for seq, data in enumerate(self.data, start=1):
            (self.directory / f"{seq:08d}.json").write_bytes(data)

    def __call__(self, client: str, project: str) -> DecisionQueue:
        self.calls.append((client, project))
        return self.made

    def files(self) -> list[bytes]:
        return [path.read_bytes() for path in sorted(self.directory.iterdir())]


def target_of(mode: Mode) -> LogTarget:
    return log_target(valid_tenancy(), access(mode), "acme-shop-log", OP_ID)


# --- the two openings (plan Z1.11.7f, D3; the table in "Interfejsy") -----------------------


def opened(
    how: How, mode: Mode, chain: ChainRef, backend: Backend, queue: Queue, anchor: Anchor | None
) -> tuple[DecisionLogReader, int]:
    """The log and the number of removed files; reading has no such number."""
    if how == "read":
        return open_log_for_read(access(mode), target_of(mode), chain, backend, queue), 0
    found = open_log_for_write(access(mode), target_of(mode), chain, backend, queue, anchor=anchor)
    return found.log, found.removed


@pytest.mark.parametrize("how", ["write", "read"])
@pytest.mark.parametrize("count", [0, 2])
def test_only_404_of_the_bootstrap_probe_leads_to_the_queue(
    tmp_path: Path, how: How, count: int
) -> None:
    backend, queue = Backend(False), Queue(tmp_path, count)
    found, removed = opened(how, "human-bootstrap", BOOT, backend, queue, None)
    assert (found, removed) == (queue.made, 0)
    assert backend.calls == ["probe"]
    assert queue.calls == [(CLIENT, PROJECT)]
    assert queue.files() == queue.data


@pytest.mark.parametrize("how", ["write", "read"])
@pytest.mark.parametrize("mode", MODES)
def test_with_an_empty_queue_the_bucket_opens(tmp_path: Path, how: How, mode: Mode) -> None:
    backend, queue = Backend(True), Queue(tmp_path)
    found, removed = opened(how, mode, BOOT, backend, queue, None)
    assert (found, removed) == (backend.opened, 0)
    probe = ["probe"] if mode == "human-bootstrap" else []
    assert backend.calls == [*probe, f"open {CLIENT}/{PROJECT}"]
    assert (backend.opened.reads, backend.opened.creates) == (0, 0)


@pytest.mark.parametrize("mode", MODES)
def test_opening_for_writing_sends_the_queue_first(tmp_path: Path, mode: Mode) -> None:
    backend, queue = Backend(True), Queue(tmp_path, 2)
    anchor = Anchor(2, entry_hash(queue.data[1]))
    found, removed = opened("write", mode, BOOT, backend, queue, anchor)
    assert (found, removed) == (backend.opened, 2)
    assert [found.read(BOOT, seq) for seq in (1, 2, 3)] == [*queue.data, None]
    assert queue.files() == []


@pytest.mark.parametrize("mode", MODES)
def test_eval_scenario_opening_for_reading_never_sends_or_removes(
    tmp_path: Path, mode: Mode
) -> None:
    # Z1.12.3: reading the status of bootstrap with a queue that is not sent.
    backend, queue = Backend(True), Queue(tmp_path, 2)
    with pytest.raises(Blocked) as raised:
        opened("read", mode, BOOT, backend, queue, None)
    (finding,) = raised.value.findings
    assert (finding.code, exit_code_for([finding])) == ("LOG-QUEUE-001", 2)
    assert finding.location == Location(path=QUEUE)
    assert "update your branch" in finding.message and "infra verify" in finding.message
    # In the mode plan nothing starts at all, not even for the probe.
    assert backend.calls == (["probe"] if mode == "human-bootstrap" else [])
    assert (backend.opened.creates, queue.files()) == (0, queue.data)


@pytest.mark.parametrize("count", [0, 2])
def test_a_foreign_name_in_the_queue_is_reported_with_its_own_advice(
    tmp_path: Path, count: int
) -> None:
    # R6: sending would stop at the name too, so "run the operation that sends" is not enough.
    backend, queue = Backend(True), Queue(tmp_path, count)
    (queue.directory / ".DS_Store").write_bytes(b"x")
    with pytest.raises(Blocked) as raised:
        opened("read", "plan", BOOT, backend, queue, None)
    codes = ["GUARD-LOG-001", "LOG-QUEUE-001"] if count else ["GUARD-LOG-001"]
    assert sorted(finding.code for finding in raised.value.findings) == codes
    assert exit_code_for(raised.value.findings) == 2
    (foreign,) = [f for f in raised.value.findings if f.code == "GUARD-LOG-001"]
    assert foreign.location == Location(path=QUEUE, address=".DS_Store")
    assert "remove it" in foreign.message
    with pytest.raises(Blocked) as raised:
        opened("write", "plan", BOOT, backend, queue, None)
    assert raised.value.findings == (foreign,)
    assert backend.opened.creates == 0 and len(queue.files()) == count + 1


@pytest.mark.parametrize("stored", [0, 2])
@pytest.mark.parametrize("anchor", [Anchor(3, "7" * 64), Anchor(2, "7" * 64)])
def test_a_queue_without_the_callers_anchor_is_not_sent(
    tmp_path: Path, anchor: Anchor, stored: int
) -> None:
    # R2, also when every entry is in the bucket already.
    backend, queue = Backend(True), Queue(tmp_path, 2)
    for seq, data in enumerate(queue.data[:stored], start=1):
        backend.opened.put(BOOT, seq, data)
    with pytest.raises(Blocked) as raised:
        opened("write", "plan", BOOT, backend, queue, anchor)
    assert [finding.code for finding in raised.value.findings] == ["GUARD-LOG-001"]
    assert (backend.opened.creates, queue.files()) == (0, queue.data)


def lose(queue: Queue, count: int) -> None:
    """The last ``count`` files of the queue are gone."""
    for seq in range(len(queue.data), len(queue.data) - count, -1):
        (queue.directory / f"{seq:08d}.json").unlink()


@pytest.mark.parametrize("lost", [1, 2, 3])
def test_eval_scenario_without_a_bucket_the_queue_must_hold_the_anchor(
    tmp_path: Path, lost: int
) -> None:
    # Plan Z1.11.7h, D5; Z1.12.3: 404 and a queue cut short or gone. An own entry would take
    # the number of a lost one.
    backend, queue = Backend(False), Queue(tmp_path, 3)
    anchor = Anchor(3, entry_hash(queue.data[2]))
    found = opened("write", "human-bootstrap", BOOT, backend, queue, anchor)
    assert found == (queue.made, 0)
    lose(queue, lost)
    with pytest.raises(Blocked) as raised:
        opened("write", "human-bootstrap", BOOT, backend, queue, anchor)
    (finding,) = raised.value.findings
    assert (finding.code, exit_code_for([finding])) == ("GUARD-LOG-001", 2)
    assert finding.location == Location(path=f"{QUEUE}/00000003.json")
    assert "Restore the files of the queue from the history" in finding.message
    assert backend.calls == ["probe", "probe"]
    assert queue.files() == queue.data[: 3 - lost]


def test_without_a_bucket_another_entry_at_the_anchor_stops_too(tmp_path: Path) -> None:
    backend, queue = Backend(False), Queue(tmp_path, 2)
    with pytest.raises(Blocked) as raised:
        opened("write", "human-bootstrap", BOOT, backend, queue, Anchor(2, "7" * 64))
    assert "differs from the anchor" in raised.value.findings[0].message


@pytest.mark.parametrize("mode", MODES)
def test_with_an_empty_queue_the_anchor_is_looked_for_in_the_bucket(
    tmp_path: Path, mode: Mode
) -> None:
    backend, queue = Backend(True), Queue(tmp_path)
    entry = chain_bytes([approval(op=1)], queued=True)[0]
    with pytest.raises(Blocked):
        opened("write", mode, BOOT, backend, queue, Anchor(1, entry_hash(entry)))
    backend.opened.put(BOOT, 1, entry)
    found = opened("write", mode, BOOT, backend, queue, Anchor(1, entry_hash(entry)))
    assert found == (backend.opened, 0)
    assert "lock" not in backend.calls and backend.opened.creates == 0


@pytest.mark.parametrize("chain", [BOOT_ENV, PROD], ids=["bootstrap-env", "stage"])
def test_an_anchor_of_another_chain_is_a_value_error_before_any_call(
    tmp_path: Path, chain: ChainRef
) -> None:
    backend, queue = Backend(True), Queue(tmp_path, 1)
    with pytest.raises(ValueError, match="belongs to the chain bootstrap"):
        opened("write", "human-bootstrap", chain, backend, queue, Anchor(1, "7" * 64))
    assert (backend.calls, queue.calls) == ([], [])


@pytest.mark.parametrize("mode", MODES)
def test_a_bucket_without_object_lock_keeps_the_queue(tmp_path: Path, mode: Mode) -> None:
    backend, queue = Backend(True), Queue(tmp_path, 2)
    backend.lock = LockResult(enabled=False)
    with pytest.raises(Blocked) as raised:
        opened("write", mode, BOOT, backend, queue, None)
    assert [finding.code for finding in raised.value.findings] == ["GUARD-LOG-002"]
    assert backend.calls[-1] == "lock"
    assert (backend.opened.creates, queue.files()) == (0, queue.data)


def test_the_anchor_must_be_given() -> None:
    parameter = inspect.signature(open_log_for_write).parameters["anchor"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


@pytest.mark.parametrize("how", ["write", "read"])
@pytest.mark.parametrize(
    ("step", "kind"),
    [("bucket", "bucket-forbidden"), ("bucket", "bucket-region"), ("gate", "identity-mismatch")],
)
def test_a_failed_probe_is_failed_and_never_the_queue(
    tmp_path: Path, step: LogStep, kind: LogErrorKind, how: How
) -> None:
    found = log_error_finding(step, kind)
    assert found is not None
    backend, queue = Backend(Failed(found)), Queue(tmp_path, 1)
    with pytest.raises(Failed) as raised:
        opened(how, "human-bootstrap", BOOT, backend, queue, None)
    assert raised.value.findings == (found,)
    assert (backend.calls, queue.calls) == (["probe"], [])


@pytest.mark.parametrize("how", ["write", "read"])
@pytest.mark.parametrize(
    ("mode", "chain"),
    [("human-bootstrap", BOOT_ENV), ("human-bootstrap", PROD), ("plan", PROD)],
    ids=["bootstrap-env", "bootstrap-mode-stage", "plan-stage"],
)
def test_another_chain_opens_the_bucket_and_never_looks_at_the_queue(
    tmp_path: Path, mode: Mode, chain: ChainRef, how: How
) -> None:
    backend, queue = Backend(False), Queue(tmp_path, 1)
    found, removed = opened(how, mode, chain, backend, queue, None)
    assert backend.calls == [f"open {CLIENT}/{PROJECT}"]
    assert (queue.calls, removed, queue.files()) == ([], 0, queue.data)
    assert not found.local_queue and found.list_project() == found.list_chain(chain)


def test_a_log_of_another_chain_never_writes_to_the_chain_of_the_queue(tmp_path: Path) -> None:
    # R1: an entry in the bucket before the queue is sent would take a number of the queue.
    backend, queue = Backend(True), Queue(tmp_path, 1)
    log = open_log_for_write(
        access("plan"), target_of("plan"), PROD, backend, queue, anchor=None
    ).log
    with pytest.raises(ValueError, match="open the log of the stage bootstrap"):
        log.create(BOOT, 1, b"x\n")
    assert backend.opened.creates == 0
    recorded = append_entry(log, transition(PROD, op=1), Independent())
    assert backend.opened.read(PROD, 1) == recorded.data
    assert log.read(BOOT, 1) is None  # reading stays open: the bucket is the source of truth


def senders(tree: ast.AST) -> list[str]:
    """The functions (or ``<module>``) that name ``send_queue`` other than in an import."""
    return [
        owner
        for node in ast.iter_child_nodes(tree)
        for owner in [node.name if isinstance(node, ast.FunctionDef) else "<module>"]
        for inner in ast.walk(node)
        if (isinstance(inner, ast.Name) and inner.id == "send_queue")
        or (isinstance(inner, ast.Attribute) and inner.attr == "send_queue")
        or (
            isinstance(inner, ast.ImportFrom)
            and any(alias.name == "send_queue" and alias.asname for alias in inner.names)
        )
    ]


def test_only_the_opening_for_writing_sends_the_queue() -> None:
    src = Path(log_backend.__file__).parents[1]
    found = {
        path.relative_to(src).as_posix(): owners
        for path in sorted(src.rglob("*.py"))
        if (owners := senders(ast.parse(path.read_text(encoding="utf-8"))))
    }
    assert found == {"app/log_backend.py": ["open_log_for_write"]}
    hits = {
        "def f():\n    return log_queue.send_queue(q, l, c, None)": ["f"],
        "from infra.app.log_queue import send_queue as s": ["<module>"],
        "from infra.app.log_queue import send_queue\nx = 'send_queue'": [],
    }
    for source, expected in hits.items():
        assert senders(ast.parse(source)) == expected, source


# --- log_target (D9; condition 19) -------------------------------------------------------


def test_the_mode_plan_writes_through_the_writer_chain() -> None:
    target = target_of("plan")
    assert target.model_dump() == {
        "bucket": "acme-shop-log",
        "backend_account": "012345678901",
        "backend_region": "eu-central-1",
        "partition": "aws",
        "shape": "writer",
        "plan_account": None,
        "op_id": OP_ID,
    }


def test_the_bootstrap_writes_through_infra_plan_of_the_backend_account() -> None:
    target = target_of("human-bootstrap")
    assert (target.shape, target.plan_account) == ("plan-writer", "012345678901")


def _backend(**changes: str) -> Tenancy:
    tenancy = valid_tenancy()
    backend = tenancy.project.backend.model_copy(update=changes)
    project = tenancy.project.model_copy(update={"backend": backend})
    return Tenancy(tenancy.client, project, tenancy.project_dir)


@pytest.mark.parametrize(
    ("tenancy", "worker", "bucket", "op_id", "message"),
    [
        (valid_tenancy(), access("plan"), "Acme_Log", OP_ID, "bucket"),
        (valid_tenancy(), access("plan"), "acme-shop-log", "not-hex", "op_id"),
        (valid_tenancy(), access("plan", "aws-cn"), "acme-shop-log", OP_ID, "target"),
        (_backend(type="gcs"), access("plan"), "acme-shop-log", OP_ID, "S3 backend, not gcs"),
    ],
    ids=["bucket-name", "op-id", "region-outside-the-partition", "backend-not-s3"],
)
def test_a_target_out_of_its_rules_is_a_value_error(
    tenancy: Tenancy, worker: WorkerAccess, bucket: str, op_id: str, message: str
) -> None:
    with pytest.raises(ValueError, match=message) as raised:
        log_target(tenancy, worker, bucket, op_id)
    assert raised.type is ValueError  # not pydantic's error with the input in its text
