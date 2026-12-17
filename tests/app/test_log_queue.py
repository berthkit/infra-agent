"""Sending the queue before bootstrap to the log bucket (plan Z1.11.7f, D4-D6; conditions 2, 3,
R2-R4, R8), with the real queue on ``tmp_path`` and the fake of the port as the bucket.

Two rules hold in every test that ends with an error: no ``create`` before the checks of the
whole queue and of the common entries are done, and no file removed before every entry of the
queue was read back from the bucket. The scenarios marked ``eval`` belong to row Z1.12.3.
"""

import inspect
from collections.abc import Callable
from pathlib import Path

import pytest

from infra.adapters.fs.decision_queue import LocalDecisionQueue
from infra.adapters.fs.paths import RepoRoot
from infra.app.decision_log import Independent, append_entry
from infra.app.log_queue import check_queue, send_queue
from infra.cli.exit_codes import exit_code_for
from infra.domain.guard.aws_log_errors import log_error_finding
from infra.domain.guard.aws_log_protocol import LockResult
from infra.domain.log.chain import Anchor, verify_chain
from infra.domain.log.codec import decode, entry_hash
from infra.domain.log.keys import ChainRef, object_key
from infra.domain.results import Blocked, Failed, Finding
from infra.ports.decision_log import CreateOutcome
from log_fakes import (
    BOOT,
    FAKE_CODE,
    Fault,
    MemoryDecisionLog,
    approval,
    chain_bytes,
    deny,
    entry_bytes,
    outcome_only,
    transition,
)

QUEUE = ".infra/pending-log/shop/_bootstrap"


class Queue(LocalDecisionQueue):
    """The real queue, with the removals recorded and one of them failing on demand."""

    def __init__(self, root: RepoRoot) -> None:
        super().__init__(root, "acme", "shop")
        self.removed: list[int] = []
        self.fail_at = 0

    def remove(self, chain: ChainRef, seq: int, data: bytes) -> None:
        if seq == self.fail_at:
            raise Failed(Finding(source="log", severity="error", code="LOG-FILE-001", message="x"))
        super().remove(chain, seq, data)
        self.removed.append(seq)


class Scene:
    def __init__(self, tmp_path: Path) -> None:
        self.directory = tmp_path / QUEUE
        self.directory.mkdir(parents=True)
        self.root = RepoRoot.resolve(tmp_path)
        self.queue = Queue(self.root)
        self.bucket = MemoryDecisionLog()
        self.data: list[bytes] = []
        self.protection: LockResult | Failed = LockResult(enabled=True, mode="GOVERNANCE", days=1)
        self.locks: list[tuple[int, int]] = []  # reads and creates before each check of the lock

    def seed(self, count: int, stored: int = 0) -> list[bytes]:
        """``count`` entries in the queue and the first ``stored`` of their chain in the
        bucket; past the queue's end the bucket has an entry of its own."""
        drafts = [approval(BOOT, op=n, spec=f"{n:064x}") for n in range(1, count + 1)]
        self.data = chain_bytes(list(drafts), queued=True)
        for seq, data in enumerate(self.data, start=1):
            self.file(seq).write_bytes(data)
        for seq, data in enumerate(self.data[:stored], start=1):
            self.bucket.put(BOOT, seq, data)
        if stored > count:
            self.bucket.put(BOOT, stored, entry_bytes(approval(op=90), stored, self.data[-1]))
        return self.data

    def file(self, seq: int) -> Path:
        return self.directory / f"{seq:08d}.json"

    def files(self) -> dict[str, bytes]:
        return {p.name: p.read_bytes() for p in sorted(self.directory.iterdir())}

    def stored(self) -> list[bytes | None]:
        """The bytes in the bucket by number; every key has one version."""
        assert all(len(versions) == 1 for versions in self.bucket.objects.values())
        return [self.bucket.objects[key][0] for key in sorted(self.bucket.objects)]

    def lock(self) -> LockResult:
        self.locks.append((self.bucket.reads, self.bucket.creates))
        if isinstance(self.protection, Failed):
            raise self.protection
        return self.protection

    def send(self, anchor: Anchor | None = None) -> int:
        return send_queue(self.queue, self.bucket, BOOT, anchor, self.lock)

    def stops(self, code: int, *codes: str, creates: int = 0, anchor: Anchor | None = None) -> str:
        """The sending ends with ``codes``, ``creates`` writes and every file in place; the
        first message."""
        before = self.files()
        with pytest.raises((Blocked, Failed)) as raised:
            self.send(anchor)
        assert isinstance(raised.value, Blocked | Failed)
        findings = raised.value.findings
        assert list(dict.fromkeys(finding.code for finding in findings)) == list(codes)
        assert exit_code_for(findings) == code
        assert (self.bucket.creates, self.queue.removed) == (creates, [])
        assert self.files() == before
        return findings[0].message


@pytest.fixture
def scene(tmp_path: Path) -> Scene:
    return Scene(tmp_path)


# --- the states at the start (n entries in the queue, m in the bucket) -------------------------


@pytest.mark.parametrize(("count", "stored"), [(3, 0), (3, 1), (3, 3), (3, 4), (1, 0)])
def test_the_bucket_gets_the_missing_entries_with_their_own_bytes(
    scene: Scene, count: int, stored: int
) -> None:
    data = scene.seed(count, stored)
    assert scene.send(Anchor(count, entry_hash(data[-1]))) == count
    assert scene.stored()[:count] == data
    assert scene.bucket.creates == max(0, count - stored)
    assert scene.queue.removed == list(range(count, 0, -1))  # from the last one (D5)
    assert scene.files() == {}
    before = scene.bucket.reads
    assert scene.send() == 0  # an empty queue: nothing asked, nothing sent
    assert scene.bucket.reads == before


def test_the_next_entry_follows_the_sent_queue(scene: Scene) -> None:
    data = scene.seed(2)
    scene.send()
    recorded = append_entry(scene.bucket, approval(op=50), Independent())
    entry = decode(recorded.data)
    assert not isinstance(entry, Finding)
    assert (entry.seq, entry.queued, entry.prev_hash) == (3, False, entry_hash(data[1]))


# --- nothing is sent from a queue that is not intact (conditions 2, R2) -----------------------


def _gap(scene: Scene) -> None:
    scene.file(2).unlink()


def _other_prev(scene: Scene) -> None:
    other = entry_bytes(approval(op=8), 2, b"not entry 1\n", queued=True)
    scene.file(2).write_bytes(other)


def _crlf(scene: Scene) -> None:
    scene.file(3).write_bytes(scene.data[2][:-1] + b"\r\n")


def _foreign(scene: Scene) -> None:
    (scene.directory / ".DS_Store").write_bytes(b"x")


def _verified_from_a_file(scene: Scene) -> None:
    draft = transition(BOOT, from_="applied", to="verified", op=9)
    scene.file(3).write_bytes(entry_bytes(draft, 3, scene.data[1]))  # queued: false


BROKEN: list[Callable[[Scene], None]] = [_gap, _other_prev, _crlf, _foreign, _verified_from_a_file]


@pytest.mark.parametrize("stored", [0, 3])
@pytest.mark.parametrize("change", BROKEN, ids=[change.__name__[1:] for change in BROKEN])
def test_eval_scenarios_a_queue_that_is_not_intact_is_never_sent(
    scene: Scene, change: Callable[[Scene], None], stored: int
) -> None:
    # Z1.12.3: a broken chain; an entry with queued false and the status "verified".
    scene.seed(3, stored)
    change(scene)
    before = scene.files()
    with pytest.raises(Blocked) as raised:
        scene.send()
    assert exit_code_for(raised.value.findings) == 2
    for finding in raised.value.findings:
        assert finding.code == "GUARD-LOG-001"
        assert finding.location is not None and finding.location.path is not None
        assert finding.location.path.startswith(QUEUE)
    assert (scene.bucket.creates, scene.queue.removed, scene.files()) == (0, [], before)


@pytest.mark.parametrize("stored", [0, 3])
@pytest.mark.parametrize("anchor", [Anchor(4, "7" * 64), Anchor(2, "7" * 64)])
def test_a_queue_without_the_anchor_is_never_sent(
    scene: Scene, anchor: Anchor, stored: int
) -> None:
    scene.seed(3, stored)
    scene.stops(2, "GUARD-LOG-001", anchor=anchor)


def test_an_entry_of_an_unknown_kind_is_never_sent(scene: Scene) -> None:
    # R8: ``infra log verify`` passes it, whatever its 'queued' says (test_log_verify.py).
    data = scene.seed(1)
    newer = entry_bytes(approval(op=9), 2, data[0]).replace(b'"approval",', b'"incident",', 1)
    scene.file(2).write_bytes(newer)
    listing = scene.queue.list_chain(BOOT)
    assert check_queue(scene.queue, BOOT, listing, None).findings == ()
    scene.stops(1, "LOG-ENTRY-001")


def test_only_the_bytes_that_were_checked_are_sent(scene: Scene) -> None:
    # R3: the file changes after its first reading; the copy then differs, so it stays.
    data = scene.seed(1)
    read = scene.queue.read

    def once(chain: ChainRef, seq: int) -> bytes | None:
        found = read(chain, seq)
        scene.file(seq).write_bytes(b"changed after the check\n")
        return found

    scene.queue.read = once  # type: ignore[method-assign]
    with pytest.raises(Failed) as raised:
        scene.send()
    assert [finding.code for finding in raised.value.findings] == ["LOG-FILE-001"]
    assert scene.stored() == data
    assert scene.files() == {"00000001.json": b"changed after the check\n"}


# --- the bucket's side ----------------------------------------------------------------------


@pytest.mark.parametrize("stored", [2, 3])
@pytest.mark.parametrize("seq", [1, 2])
def test_eval_scenario_another_entry_in_the_bucket_stops_before_the_first_write(
    scene: Scene, seq: int, stored: int
) -> None:
    scene.seed(3, stored)
    prev = scene.data[0] if seq == 2 else None
    scene.bucket.objects[object_key(BOOT, seq)] = [entry_bytes(approval(op=9), seq, prev)]
    assert "another entry" in scene.stops(2, "GUARD-LOG-001")


@pytest.mark.parametrize("fail", ["fail_lists", "fail_reads"])
@pytest.mark.parametrize("stored", [1, 3])
def test_a_failed_check_before_the_sending_says_that_this_run_sent_nothing(
    scene: Scene, stored: int, fail: str
) -> None:
    # impl-rv Z1.11.7f r1, 1: never "was not written" about an entry the bucket has.
    scene.seed(3, stored)
    setattr(scene.bucket, fail, True)
    message = scene.stops(1, "LOG-WRITE-001", FAKE_CODE)
    assert "this run sent nothing" in message and "goes on with the sending" in message
    assert "written" not in message


def test_a_listed_entry_without_an_object_is_not_another_entry(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    # impl-rv Z1.11.7f r1, 3.
    scene.seed(3, 2)
    monkeypatch.setattr(scene.bucket, "read", lambda chain, seq: None)
    assert "has no object" in scene.stops(2, "GUARD-LOG-001")


def _passes(*_: object) -> None:
    """This ``create`` writes as usual."""


def _second_version(bucket: MemoryDecisionLog) -> None:
    bucket.put(BOOT, 1, bucket.objects[object_key(BOOT, 1)][0])


def _delete_marker(bucket: MemoryDecisionLog) -> None:
    bucket.put(BOOT, 1, None)


@pytest.mark.parametrize("change", [_second_version, _delete_marker])
@pytest.mark.parametrize("stored", [0, 3])
def test_a_broken_listing_of_the_bucket_keeps_the_files(
    scene: Scene, stored: int, change: Callable[[MemoryDecisionLog], None]
) -> None:
    # R4: in the listing after the sending, and in the only one when all is there already.
    scene.seed(3, stored)

    def late(log: MemoryDecisionLog, chain: ChainRef, seq: int, data: bytes) -> CreateOutcome:
        log.put(chain, seq, data)
        change(log)
        return CreateOutcome.CREATED

    if stored:
        change(scene.bucket)
    else:
        scene.bucket.create_faults = [_passes, _passes, late]
    scene.stops(2, "GUARD-LOG-001", creates=3 - stored)


# --- the protection of the bucket (plan Z1.11.7h, D4; conditions 1, 12, 14) --------------------

_REFUSED = log_error_finding("lock", "access-denied")
assert _REFUSED is not None
UNPROTECTED = [
    LockResult(enabled=False),
    LockResult(enabled=True),
    LockResult(enabled=True, mode="GOVERNANCE", days=1, event_hold=True),
]


@pytest.mark.parametrize("protection", UNPROTECTED, ids=["no-lock", "no-rule", "hold"])
@pytest.mark.parametrize("stored", [0, 1, 3], ids=["nothing-sent", "part-sent", "removal-left"])
def test_eval_scenario_a_bucket_without_protection_gets_nothing(
    scene: Scene, stored: int, protection: LockResult
) -> None:
    # Z1.12.3: the bucket exists, its default retention does not (an interrupted apply).
    scene.seed(3, stored)
    scene.protection = protection
    message = scene.stops(2, "GUARD-LOG-002")
    assert "Finish the apply" in message and "This run sent nothing" in message
    assert "files of the queue are untouched" in message
    assert scene.locks == [(stored, 0)]  # after the comparison of what both sides have


@pytest.mark.parametrize("stored", [0, 1, 3], ids=["nothing-sent", "part-sent", "removal-left"])
def test_a_protection_that_cannot_be_read_sends_nothing(scene: Scene, stored: int) -> None:
    scene.seed(3, stored)
    assert _REFUSED is not None
    scene.protection = Failed(_REFUSED)
    message = scene.stops(1, "LOG-WRITE-001", "LOG-AWS-001")
    assert "this run sent nothing" in message and "written" not in message


def test_the_protection_is_checked_once_before_the_first_write(scene: Scene) -> None:
    scene.seed(3, 1)
    assert scene.send() == 3
    assert scene.locks == [(1, 0)]


def test_the_sending_cannot_be_called_without_the_check() -> None:
    parameter = inspect.signature(send_queue).parameters["lock"]
    assert parameter.default is inspect.Parameter.empty


# --- an empty queue and the caller's anchor (plan Z1.11.7h, D5; conditions 6, 7, 13) -----------


@pytest.mark.parametrize("stored", [0, 1, 2, 3])
def test_eval_scenario_a_lost_queue_needs_the_anchor_in_the_bucket(
    scene: Scene, stored: int
) -> None:
    # Z1.12.3: the queue of two entries was deleted before or after it was sent.
    data = scene.seed(2, stored)
    for seq in (1, 2):
        scene.file(seq).unlink()
    anchor = Anchor(2, entry_hash(data[1]))
    if stored >= 2:
        assert scene.send(anchor) == 0
        assert (scene.bucket.reads, scene.bucket.creates) == (1, 0)
        scene.stops(2, "GUARD-LOG-001", anchor=Anchor(2, "7" * 64))
    else:
        message = scene.stops(2, "GUARD-LOG-001", anchor=anchor)
        assert "Restore the files of the queue from the history" in message
    assert scene.send() == 0  # without an anchor nothing is asked
    assert scene.locks == []  # an ordinary write does not check the protection


@pytest.mark.parametrize("fail", ["fail_lists", "fail_reads"])
def test_a_failed_check_of_the_anchor_says_nothing_of_the_queue(scene: Scene, fail: str) -> None:
    data = scene.seed(1, 1)
    scene.file(1).unlink()
    setattr(scene.bucket, fail, True)
    message = scene.stops(1, "LOG-WRITE-001", FAKE_CODE, anchor=Anchor(1, entry_hash(data[0])))
    assert "queue" not in message and "sending" not in message


def _answer(outcome: CreateOutcome, found: str) -> Fault:
    def fault(log: MemoryDecisionLog, chain: ChainRef, seq: int, data: bytes) -> CreateOutcome:
        if found != "nothing":
            log.put(chain, seq, data if found != "other" else entry_bytes(approval(op=9), 1, None))
        log.fail_reads = found == "error"
        return outcome

    return fault


@pytest.mark.parametrize("found", ["own", "other", "nothing", "error"])
@pytest.mark.parametrize("outcome", [CreateOutcome.EXISTS, CreateOutcome.UNKNOWN])
def test_the_reading_settles_an_unconfirmed_create(
    scene: Scene, outcome: CreateOutcome, found: str
) -> None:
    scene.seed(2)
    scene.bucket.create_faults = [_answer(outcome, found)]
    if found == "own":
        assert scene.send() == 2
        assert (scene.stored(), scene.bucket.creates) == (scene.data, 2)
    elif found == "other":
        scene.stops(2, "GUARD-LOG-001", creates=1)
    else:
        causes = [FAKE_CODE] if found == "error" else []
        message = scene.stops(1, "LOG-WRITE-001", *causes, creates=1)  # never a second create
        assert "may have been written" in message and "goes on with the sending" in message


def test_a_confirmed_create_without_an_object_keeps_the_files(scene: Scene) -> None:
    scene.seed(2)
    scene.bucket.create_faults = [_passes, outcome_only(CreateOutcome.CREATED)]
    assert "may have been written" in scene.stops(1, "LOG-WRITE-001", creates=2)


def test_other_bytes_read_back_after_a_confirmed_create_keep_the_files(scene: Scene) -> None:
    scene.seed(2)
    scene.bucket.create_faults = [_answer(CreateOutcome.CREATED, "other")]
    scene.stops(2, "GUARD-LOG-001", creates=2)


@pytest.mark.parametrize("fail", ["fail_lists", "fail_reads"])
def test_a_failed_check_after_the_sending_keeps_the_files(scene: Scene, fail: str) -> None:
    scene.seed(1)

    def then_fails(log: MemoryDecisionLog, *_: object) -> None:
        setattr(log, fail, True)

    scene.bucket.create_faults = [then_fails]
    message = scene.stops(1, "LOG-WRITE-001", FAKE_CODE, creates=1)
    assert "may have been written" in message


# --- interruptions and the next run --------------------------------------------------------


@pytest.mark.parametrize("at", [1, 2, 3])
def test_an_interrupted_sending_goes_on_in_the_next_run(scene: Scene, at: int) -> None:
    data = scene.seed(3)
    scene.bucket.create_faults = [*[_passes] * (at - 1), deny()]
    message = scene.stops(1, "LOG-WRITE-001", FAKE_CODE, creates=at)
    assert "was not written" in message
    assert scene.stored() == data[: at - 1]
    scene.bucket.creates = 0
    assert scene.send() == 3
    assert (scene.stored(), scene.bucket.creates, scene.files()) == (data, 4 - at, {})


@pytest.mark.parametrize("at", [1, 2, 3])
def test_an_interrupted_removal_goes_on_in_the_next_run(scene: Scene, at: int) -> None:
    data = scene.seed(3)
    scene.queue.fail_at = at
    with pytest.raises(Failed) as raised:
        scene.send()
    assert [finding.code for finding in raised.value.findings] == ["LOG-FILE-001"]
    listing = scene.queue.list_chain(BOOT)
    contents = {seq: data[seq - 1] for seq in range(1, at + 1)}
    assert list(scene.files().values()) == list(contents.values())  # a valid beginning
    assert verify_chain(BOOT, listing, contents) == []
    scene.queue.fail_at, scene.bucket.creates = 0, 0
    assert scene.send() == at
    assert (scene.stored(), scene.bucket.creates, scene.files()) == (data, 0, {})


@pytest.mark.parametrize("at", [1, 2])
def test_an_interrupted_removal_goes_on_with_the_anchor_too(scene: Scene, at: int) -> None:
    # The anchor's file is removed first, so the next run finds its entry only in the bucket.
    data = scene.seed(3)
    anchor = Anchor(3, entry_hash(data[2]))
    scene.queue.fail_at = at
    with pytest.raises(Failed):
        scene.send(anchor)
    scene.queue.fail_at, scene.bucket.creates = 0, 0
    assert scene.send(anchor) == at
    assert (scene.stored(), scene.bucket.creates, scene.files()) == (data, 0, {})


@pytest.mark.parametrize("stored", [1, 2, 3])
def test_an_anchor_past_the_queue_needs_its_entry_in_the_bucket(scene: Scene, stored: int) -> None:
    # A queue cut short: the bucket has no entry there, or another one. Nothing is sent.
    scene.seed(2, stored)
    assert "anchor" in scene.stops(2, "GUARD-LOG-001", anchor=Anchor(3, "7" * 64))


def test_a_file_added_during_the_sending_keeps_every_file(scene: Scene) -> None:
    data = scene.seed(2)
    added = entry_bytes(approval(op=9), 3, data[1], queued=True)

    def another_writer(*_: object) -> None:
        scene.file(3).write_bytes(added)

    scene.bucket.create_faults = [another_writer]
    with pytest.raises(Failed) as raised:
        scene.send()
    (finding,) = raised.value.findings
    assert (finding.code, scene.queue.removed) == ("LOG-FILE-001", [])
    assert finding.location is not None and finding.location.path == QUEUE
    assert len(scene.files()) == 3
    assert scene.send() == 3
    assert scene.stored() == [*data, added]


def test_a_queue_that_cannot_be_read_starts_nothing(scene: Scene) -> None:
    scene.seed(1)
    scene.file(1).write_bytes(b"x" * (64 * 1024 + 1))
    scene.stops(1, "LOG-FILE-001")
