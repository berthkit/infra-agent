"""Sending the queue from a client repository to S3, end to end with moto (plan Z1.11.7f; the
acceptance of the task).

The real queue on ``tmp_path``, the real ``AwsLogBackendAdapter`` and the subprocess's logic
in this process; the bucket has versioning and Object Lock. ``moto`` gives no 409 and ignores
``ExpectedBucketOwner``: those are in the Stubber tests and in Z1.5.8c.
"""

import errno
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from aws_isolated import BOTOCORE_READS_IN_LOCALE
from log_worker import BUCKET, aws_client, isolate, make_bucket
from moto import mock_aws
from s3_log import BACKEND, Mode, Scene

import network_guard
from infra.app.decision_log import Independent, append_entry
from infra.cli.exit_codes import exit_code_for
from infra.domain.log.chain import Anchor
from infra.domain.log.codec import decode, entry_hash
from infra.domain.log.keys import object_key
from infra.domain.results import Blocked, Failed, Finding
from log_fakes import BOOT, approval, chain_bytes, entry_bytes

pytestmark = BOTOCORE_READS_IN_LOCALE
QUEUE = Path(".infra", "pending-log", "shop", "_bootstrap")
MODES: list[Mode] = ["plan", "human-bootstrap"]


@pytest.fixture(autouse=True)
def moto(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    isolate(tmp_path, monkeypatch)
    with mock_aws():
        yield
    assert network_guard.ATTEMPTS == []


class Sending(Scene):
    def __init__(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: Mode, count: int
    ) -> None:
        super().__init__(tmp_path, monkeypatch, mode)
        self.directory = self.repo.path / QUEUE
        self.directory.mkdir(parents=True)
        drafts = [approval(op=n, spec=f"{n:064x}") for n in range(1, count + 1)]
        self.data = chain_bytes(list(drafts), queued=True)
        for seq, data in enumerate(self.data, start=1):
            self.file(seq).write_bytes(data)

    def file(self, seq: int) -> Path:
        return self.directory / f"{seq:08d}.json"

    def files(self) -> list[bytes]:
        return [path.read_bytes() for path in sorted(self.directory.iterdir())]

    def put(self, seq: int, data: bytes) -> None:
        s3: Any = aws_client("s3", account=BACKEND)
        s3.put_object(Bucket=BUCKET, Key=object_key(BOOT, seq), Body=data)

    def stored(self) -> list[bytes]:
        """The bytes of the bucket's objects by key, each with exactly one version."""
        s3: Any = aws_client("s3", account=BACKEND)
        answer = s3.list_object_versions(Bucket=BUCKET)
        assert "DeleteMarkers" not in answer
        keys = [item["Key"] for item in answer.get("Versions", [])]
        assert keys == [object_key(BOOT, seq) for seq in range(1, len(keys) + 1)]
        return [s3.get_object(Bucket=BUCKET, Key=key)["Body"].read() for key in keys]

    def creates(self) -> int:
        return self.runner.operations.count("create")

    def anchor(self) -> Anchor:
        """The last entry of the queue, as the bootstrap package's manifest will have it."""
        return Anchor(len(self.data), entry_hash(self.data[-1]))

    def fails(self, *codes: str) -> None:
        with pytest.raises((Failed, Blocked)) as raised:
            self.open(self.anchor())
        assert isinstance(raised.value, Failed | Blocked)
        assert [finding.code for finding in raised.value.findings] == list(codes)
        assert exit_code_for(raised.value.findings) == (2 if codes[0].startswith("GUARD") else 1)


@pytest.mark.parametrize("mode", MODES)
def test_the_queue_goes_to_the_bucket_with_its_own_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: Mode
) -> None:
    make_bucket()
    scene = Sending(tmp_path, monkeypatch, mode, 3)
    log, removed = scene.open(scene.anchor())
    assert (removed, scene.files()) == (3, [])
    assert scene.stored() == scene.data
    recorded = append_entry(log, approval(op=50), Independent())
    entry = decode(recorded.data)
    assert not isinstance(entry, Finding)
    assert (entry.seq, entry.queued, entry.prev_hash) == (4, False, entry_hash(scene.data[2]))
    assert scene.stored() == [*scene.data, recorded.data]
    assert scene.open_for_read().read(BOOT, 1) == scene.data[0]  # nothing holds it back now
    scene.assert_clean()


@pytest.mark.parametrize(("count", "reads"), [(1, 1), (16, 1), (17, 2)])
def test_the_number_of_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int, reads: int
) -> None:
    # R7: n + 3 + ceil(n / 16) for an empty bucket; no create when all is there already.
    make_bucket()
    scene = Sending(tmp_path, monkeypatch, "plan", count)
    scene.open()
    sent = ["list", "lock", *["create"] * count, "list", *["read"] * reads]
    assert scene.runner.operations == sent
    for seq, data in enumerate(scene.data, start=1):
        scene.file(seq).write_bytes(data)  # the files come back with another branch
    scene.runner.operations.clear()
    assert scene.open()[1] == count
    assert scene.runner.operations == ["list", *["read"] * reads, "lock"]


@pytest.mark.parametrize("at", [1, 3])
def test_a_sending_that_was_interrupted_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, at: int
) -> None:
    make_bucket()
    scene = Sending(tmp_path, monkeypatch, "plan", 3)
    scene.runner.fail_at = at
    scene.fails("LOG-WRITE-001")
    assert scene.stored() == scene.data[: at - 1]
    assert scene.files() == scene.data
    scene.runner.operations.clear()
    scene.runner.fail_at = 0
    assert scene.open(scene.anchor())[1] == 3
    assert (scene.creates(), scene.stored(), scene.files()) == (4 - at, scene.data, [])


def test_a_removal_that_was_interrupted_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_bucket()
    scene = Sending(tmp_path, monkeypatch, "plan", 3)
    real = Path.unlink

    def held(self: Path, missing_ok: bool = False) -> None:
        if self.name == "00000002.json":
            raise PermissionError(errno.EACCES, "in use")
        real(self, missing_ok=missing_ok)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", held)
        scene.fails("LOG-FILE-001")
    assert scene.files() == scene.data[:2]  # a valid beginning of the chain
    assert scene.stored() == scene.data  # no entry of the operation itself
    scene.runner.operations.clear()
    log, removed = scene.open(scene.anchor())
    assert (removed, scene.creates(), scene.files()) == (2, 0, [])
    assert append_entry(log, approval(op=50), Independent()).seq == 4


def _gap(scene: Sending) -> None:
    scene.file(2).unlink()


def _link(scene: Sending) -> None:
    scene.file(2).write_bytes(entry_bytes(approval(op=8), 2, b"other\n", queued=True))


def _crlf(scene: Sending) -> None:
    scene.file(3).write_bytes(scene.data[2][:-1] + b"\r\n")


def _bucket(scene: Sending) -> None:
    scene.put(1, entry_bytes(approval(op=8), 1, None))


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("change", "count"),
    [(_gap, 1), (_link, 2), (_crlf, 2), (_bucket, 1)],
    ids=["gap", "link", "crlf", "bucket"],
)
def test_other_bytes_or_a_broken_chain_send_and_remove_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: Mode, change: Any, count: int
) -> None:
    make_bucket()
    scene = Sending(tmp_path, monkeypatch, mode, 3)
    change(scene)
    files, stored = scene.files(), scene.stored()
    scene.fails(*["GUARD-LOG-001"] * count)
    assert scene.creates() == 0
    assert (scene.files(), scene.stored()) == (files, stored)


@pytest.mark.parametrize("stored", [0, 1, 3], ids=["nothing-sent", "part-sent", "removal-left"])
@pytest.mark.parametrize("lock", [True, False], ids=["no-rule", "no-object-lock"])
def test_a_bucket_without_protection_gets_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lock: bool, stored: int
) -> None:
    # Plan Z1.11.7h, acceptance: GUARD-LOG-002 before the first write, the files untouched.
    s3 = make_bucket(lock=lock, retention=None)
    versioning = {"Status": "Enabled"}
    s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration=versioning)
    scene = Sending(tmp_path, monkeypatch, "plan", 3)
    for seq in range(1, stored + 1):
        scene.put(seq, scene.data[seq - 1])
    scene.fails("GUARD-LOG-002")
    assert (scene.creates(), scene.runner.operations[-1]) == (0, "lock")
    assert (scene.files(), scene.stored()) == (scene.data, scene.data[:stored])
    scene.assert_clean()


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("found", ["nothing", "other", "own"])
def test_a_lost_queue_with_an_anchor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: Mode, found: str
) -> None:
    # Plan Z1.11.7h, acceptance: the queue of three entries is deleted.
    make_bucket()
    scene = Sending(tmp_path, monkeypatch, mode, 3)
    if found == "own":
        scene.open(scene.anchor())
    for path in scene.directory.iterdir():
        path.unlink()
    if found == "other":
        for seq in (1, 2, 3):
            scene.put(seq, entry_bytes(approval(op=9), seq, b"x" if seq > 1 else None))
    scene.runner.operations.clear()
    probe = [] if mode == "plan" else ["bucket"]
    if found == "own":
        log, removed = scene.open(scene.anchor())
        assert (removed, scene.runner.operations) == (0, [*probe, "list", "read"])
        assert append_entry(log, approval(op=50), Independent()).seq == 4
        return
    scene.fails("GUARD-LOG-001")
    assert scene.creates() == 0
    assert scene.runner.operations == [*probe, "list", *(["read"] if found == "other" else [])]
    scene.runner.operations.clear()
    scene.open()  # without an anchor nothing is asked
    assert scene.runner.operations == probe


@pytest.mark.parametrize("lost", [1, 3])
def test_without_the_bucket_a_queue_cut_short_stops_at_the_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lost: int
) -> None:
    scene = Sending(tmp_path, monkeypatch, "human-bootstrap", 3)
    for seq in range(3, 3 - lost, -1):
        scene.file(seq).unlink()
    scene.fails("GUARD-LOG-001")
    assert scene.runner.operations == ["bucket"]
    assert scene.files() == scene.data[: 3 - lost]


@pytest.mark.parametrize("mode", MODES)
def test_opening_for_reading_sends_and_removes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: Mode
) -> None:
    make_bucket()
    scene = Sending(tmp_path, monkeypatch, mode, 2)
    with pytest.raises(Blocked) as raised:
        scene.open_for_read()
    assert [finding.code for finding in raised.value.findings] == ["LOG-QUEUE-001"]
    assert scene.runner.operations == ([] if mode == "plan" else ["bucket"])
    assert (scene.files(), scene.stored()) == (scene.data, [])


def test_a_missing_bucket_in_the_mode_plan_keeps_the_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scene = Sending(tmp_path, monkeypatch, "plan", 2)
    scene.fails("LOG-WRITE-001", "LOG-BUCKET-003")
    assert (scene.runner.operations, scene.files()) == (["list"], scene.data)
