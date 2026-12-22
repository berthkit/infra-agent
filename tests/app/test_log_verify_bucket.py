"""``verify_log_bucket``: the chain of one stage in the log bucket and its protection (plan
Z1.11.7i, D4, D5, D7, D8; conditions A13, A17, S5-S7, S10), on a stand-in of the port
``AwsLogBackend`` that is also the log it opens, with the fake of the log as the bucket."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path, PurePosixPath

import pytest
from test_log_backend import Queue
from test_log_bucket import LOG, NAME, lock

from aws_guard_fixtures import TOOL_ENV, WORKER, context, valid_tenancy
from infra.adapters.catalog import load_catalogs
from infra.app.guard import GuardedSession
from infra.app.log_verify_bucket import BucketVerifyResult, verify_log_bucket
from infra.domain.guard.aws_log_lock import EntryLock
from infra.domain.guard.aws_log_protocol import LockResult, LogTarget
from infra.domain.guard.aws_rules import GuardData
from infra.domain.log.chain import Anchor, Listing
from infra.domain.log.codec import entry_hash
from infra.domain.log.keys import ChainRef, object_key
from infra.domain.naming import names_lock_bytes
from infra.domain.results import Blocked, Failed, Finding
from infra.ports.aws_identity import WorkerAccess
from infra.ports.aws_log import LockedEntry, LockedLog
from infra.ports.decision_log import DecisionLog
from log_fakes import (
    BOOT,
    PROD,
    STORED_AT,
    MemoryDecisionLog,
    approval,
    chain_bytes,
    port_failure,
    transition,
)

AWS = load_catalogs()["aws"]
RULE = LockResult(enabled=True, mode="GOVERNANCE", days=30)
FAR = EntryLock("GOVERNANCE", STORED_AT + timedelta(days=400), False)
SHORT = EntryLock("GOVERNANCE", STORED_AT + timedelta(days=1), False)
UNCHECKED = "The expected mode and period were not checked"


class Backend:
    """``AwsLogBackend`` whose ``open_locked`` is itself: the bucket is ``memory``, every
    entry is locked by ``locks`` (``FAR`` otherwise), ``gone`` reads as no object, and the
    ``fail_at``-th read fails. Records the calls; one run per call, as a stand-in."""

    def __init__(self, count: int = 0, chain: ChainRef = BOOT) -> None:
        self.memory = MemoryDecisionLog()
        draft = approval if chain.environment is None else transition
        for seq, data in enumerate(chain_bytes([draft(chain, op=n) for n in range(count)]), 1):
            self.memory.put(chain, seq, data)
        self.lock: LockResult | Failed = RULE
        self.locks: dict[int, EntryLock] = {}
        self.gone: set[int] = set()
        self.fail_at = 0
        self.calls: list[str] = []
        self.targets: list[LogTarget] = []

    @property
    def runs(self) -> int:
        return len([call for call in self.calls if call.split()[0] in ("lock", "list", "read")])

    @property
    def local_queue(self) -> bool:
        return False

    def probe_bucket(self, access: WorkerAccess, target: LogTarget) -> bool:
        self.calls.append("probe")
        return True

    def bucket_lock(self, access: WorkerAccess, target: LogTarget) -> LockResult:
        self.calls.append("lock")
        if isinstance(self.lock, Failed):
            raise self.lock
        return self.lock

    def open_log(
        self, access: WorkerAccess, target: LogTarget, client: str, project: str
    ) -> DecisionLog:
        self.calls.append("open_log")
        return self.memory

    def open_locked(
        self, access: WorkerAccess, target: LogTarget, client: str, project: str
    ) -> LockedLog:
        self.calls.append("open_locked")
        self.targets.append(target)
        return self

    def list_chain(self, chain: ChainRef) -> Listing:
        self.calls.append("list")
        return self.memory.list_chain(chain)

    def list_project(self) -> Listing:
        raise AssertionError("the check lists one chain")

    def read(self, chain: ChainRef, seq: int) -> bytes | None:
        raise AssertionError("the check reads with the retention")

    def read_locked(self, chain: ChainRef, seq: int) -> LockedEntry | None:
        self.calls.append(f"read {seq}")
        if self.fail_at and self.runs - 2 == self.fail_at:
            raise Failed(port_failure())
        data = None if seq in self.gone else self.memory.read(chain, seq)
        return None if data is None else LockedEntry(data, self.locks.get(seq, FAR))


class Locks:
    """``NamesLockFiles`` with the bytes of one lock for any stage; keeps the stages asked."""

    def __init__(self, data: bytes | None = names_lock_bytes(lock(LOG))) -> None:
        self.data = data
        self.asked: list[PurePosixPath] = []

    def names_lock(self, stage: PurePosixPath) -> bytes | None:
        self.asked.append(stage)
        return self.data


def session(chain: ChainRef = BOOT, worker: WorkerAccess = WORKER) -> GuardedSession:
    found = context(environment=chain.environment, stage=chain.stage)
    return GuardedSession(found, valid_tenancy(), GuardData(), TOOL_ENV, worker, None)


def verify(
    backend: Backend,
    tmp_path: Path,
    *,
    chain: ChainRef = BOOT,
    anchor: Anchor | None = None,
    queued: int = 0,
    locks: Locks | None = None,
) -> BucketVerifyResult:
    queue = Queue(tmp_path, queued)
    found = verify_log_bucket(session(chain), locks or Locks(), queue, backend, AWS, anchor)
    return found


def blocked(backend: Backend, tmp_path: Path, **kwargs: object) -> Blocked:
    with pytest.raises(Blocked) as raised:
        verify(backend, tmp_path, **kwargs)  # type: ignore[arg-type]
    return raised.value


def found(error: Blocked) -> list[tuple[str, str | None, str]]:
    return [(f.code, f.location.address if f.location else None, f.message) for f in error.findings]


def test_a_clean_chain_is_read_from_its_end_after_the_configuration(tmp_path: Path) -> None:
    backend = Backend(3)
    result = verify(backend, tmp_path)
    assert backend.calls == ["open_locked", "lock", "list", "read 3", "read 2", "read 1"]
    (target,) = backend.targets
    assert (target.bucket, target.shape) == (NAME, "writer")
    assert result.data() == {
        "project": "shop",
        "environment": None,
        "stage": "bootstrap",
        "bucket": NAME,
        "entries": 3,
        "anchor": False,
        "runs": 5,
        "object_lock": {"enabled": True, "mode": "GOVERNANCE", "days": 30, "event_hold": False},
        "expectation": "unchecked",
    }
    text = result.text()
    assert NAME in text and "3 entries" in text and "5 runs" in text
    assert "GOVERNANCE, 30 days" in text and UNCHECKED in text
    assert "Without --anchor" in text


def test_a_chain_of_an_environment_skips_the_queue(tmp_path: Path) -> None:
    backend = Backend(2, PROD)
    result = verify(backend, tmp_path, chain=PROD, queued=1)
    assert (result.data()["environment"], result.data()["stage"]) == ("prod", "data")
    assert backend.calls[:3] == ["open_locked", "lock", "list"]


def test_every_finding_at_once_with_the_whole_data(tmp_path: Path) -> None:
    backend = Backend(3)
    backend.lock = LockResult(enabled=True, mode="GOVERNANCE", days=30, event_hold=True)
    backend.memory.put(BOOT, 2, b"{}\n")  # a second version with other bytes
    backend.locks[3] = SHORT  # shorter than the bucket's own 30 days (the reference)
    error = blocked(backend, tmp_path)
    codes = {(code, address) for code, address, _ in found(error)}
    assert codes == {
        ("GUARD-LOG-001", object_key(BOOT, 2)),
        ("GUARD-LOG-001", object_key(BOOT, 3)),
        ("GUARD-LOG-002", None),
        ("GUARD-LOG-002", object_key(BOOT, 3)),
    }
    assert error.data is not None and error.data["entries"] == 3
    assert error.data["object_lock"] == {
        "enabled": True,
        "mode": "GOVERNANCE",
        "days": 30,
        "event_hold": True,
    }


def test_the_findings_of_the_listing_and_the_retention_are_cut_to_ten(tmp_path: Path) -> None:
    # S6: 30 entries with two versions and a short retention; ascending, then the rest.
    backend = Backend(30)
    for seq in range(1, 31):
        backend.memory.put(BOOT, seq, backend.memory.objects[object_key(BOOT, seq)][-1])
        backend.locks[seq] = SHORT
    error = blocked(backend, tmp_path)
    for code in ("GUARD-LOG-001", "GUARD-LOG-002"):
        mine = [(address, message) for c, address, message in found(error) if c == code]
        assert [a for a, _ in mine[:10]] == [object_key(BOOT, seq) for seq in range(1, 11)]
        assert mine[10][0] is None and mine[10][1].startswith("20 more")
        assert len(mine) == 11


def test_an_anchor_holds_or_blocks(tmp_path: Path) -> None:
    backend = Backend(3)
    data = backend.memory.objects[object_key(BOOT, 2)][-1]
    assert data is not None
    result = verify(backend, tmp_path, anchor=Anchor(2, entry_hash(data)))
    assert result.data()["anchor"] is True and "Without --anchor" not in result.text()
    error = blocked(Backend(3), tmp_path, anchor=Anchor(2, "a" * 64))
    assert [(c, a) for c, a, _ in found(error)] == [("GUARD-LOG-001", object_key(BOOT, 2))]
    assert "a" * 64 not in str(error.data) + "".join(m for *_, m in found(error))


def test_an_empty_chain_passes_only_without_an_anchor(tmp_path: Path) -> None:
    result = verify(Backend(0), tmp_path)
    assert (result.data()["entries"], result.data()["runs"]) == (0, 2)
    assert "0 entries" in result.text() and "GOVERNANCE, 30 days" in result.text()
    error = blocked(Backend(0), tmp_path, anchor=Anchor(1, "b" * 64))
    assert [c for c, *_ in found(error)] == ["GUARD-LOG-001"]


def test_an_anchor_on_a_delete_marker_blocks_with_both_findings(tmp_path: Path) -> None:
    # D4, S7: never ValueError from verify_chain, and the entry is not read.
    backend = Backend(3)
    backend.memory.put(BOOT, 3, None)
    error = blocked(backend, tmp_path, anchor=Anchor(3, "c" * 64))
    assert "read 3" not in backend.calls
    messages = [m for c, a, m in found(error) if a == object_key(BOOT, 3)]
    assert any("delete marker" in m for m in messages)
    assert any("anchor" in m for m in messages)


def test_a_listed_entry_without_an_object_blocks(tmp_path: Path) -> None:
    # A13: the text of the walk back in app/decision_log.py.
    backend = Backend(3)
    backend.gone.add(2)
    error = blocked(backend, tmp_path)
    assert ("GUARD-LOG-001", object_key(BOOT, 2), "the listed entry has no object") in found(error)
    assert error.data is not None and error.data["entries"] == 3  # the listing, not the reads
    error = blocked(backend, tmp_path, anchor=Anchor(2, "d" * 64))  # S7: never ValueError
    assert [a for _, a, m in found(error) if "anchor" in m] == [object_key(BOOT, 2)]


def test_a_rule_in_years_is_counted_in_days(tmp_path: Path) -> None:
    backend = Backend(1)
    backend.lock = LockResult(enabled=True, mode="GOVERNANCE", years=1)
    assert "GOVERNANCE, 365 days" in verify(backend, tmp_path).text()


def test_a_delete_marker_is_never_cut(tmp_path: Path) -> None:
    # Ten foreign names and ten second versions come before it; the cut leaves it out.
    backend = Backend(12)
    for seq in range(1, 11):
        backend.memory.put(BOOT, seq, backend.memory.objects[object_key(BOOT, seq)][-1])
        backend.memory.put_raw(f"{object_key(BOOT, seq)}.x", b"")
    backend.memory.put(BOOT, 12, None)
    error = blocked(backend, tmp_path)
    assert ("GUARD-LOG-001", object_key(BOOT, 12), "the entry's key has a delete marker") in found(
        error
    )


def test_a_failure_of_the_third_read_or_of_the_lock_is_an_error(tmp_path: Path) -> None:
    # S7: exit code 1, never a result.
    backend = Backend(5)
    backend.fail_at = 3
    with pytest.raises(Failed):
        verify(backend, tmp_path)
    assert backend.calls[-1] == "read 3"
    backend = Backend(1)
    backend.lock = Failed(port_failure())
    with pytest.raises(Failed):
        verify(backend, tmp_path)
    assert backend.calls == ["open_locked", "lock"]


def test_a_queue_not_sent_stops_before_anything_runs(tmp_path: Path) -> None:
    # D5, S5, A17: LOG-QUEUE-001 without the data of the command.
    backend = Backend(1)
    error = blocked(backend, tmp_path, queued=1)
    assert [f.code for f in error.findings] == ["LOG-QUEUE-001"]
    assert (error.data, backend.calls) == (None, [])


def test_without_the_name_of_the_bucket_nothing_runs(tmp_path: Path) -> None:
    backend = Backend(1)
    error = blocked(backend, tmp_path, locks=Locks(None))
    assert [f.code for f in error.findings] == ["NAMES-LOCK-004"]
    assert (error.data, backend.calls) == (None, [])


def test_a_directory_of_an_environment_without_a_stage_is_an_error(tmp_path: Path) -> None:
    backend, locks = Backend(1), Locks()
    without = GuardedSession(
        context(environment="prod", stage=None),
        valid_tenancy(),
        GuardData(),
        TOOL_ENV,
        WORKER,
        None,
    )
    with pytest.raises(Failed) as raised:
        verify_log_bucket(without, locks, Queue(tmp_path), backend, AWS, None)
    (finding,) = raised.value.findings
    assert isinstance(finding, Finding)
    assert (finding.code, "change to the directory of the stage" in finding.message) == (
        "LOG-VERIFY-001",
        True,
    )
    assert (backend.calls, locks.asked) == ([], [])


def test_a_backend_outside_the_partition_of_the_stage_is_an_error(tmp_path: Path) -> None:
    # Review r1 of the code, Security 2: Failed with advice, not ValueError; nothing runs.
    request = WORKER.request.model_copy(update={"stage_partition": "aws-us-gov"})
    other = session(worker=replace(WORKER, request=request))
    backend = Backend(1)
    with pytest.raises(Failed, match="the region of the backend in project") as raised:
        verify_log_bucket(other, Locks(), Queue(tmp_path), backend, AWS, None)
    assert ([f.code for f in raised.value.findings], backend.calls) == (["LOG-VERIFY-001"], [])
