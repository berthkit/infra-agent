"""``S3DecisionLog`` with a stand-in for the start of the subprocess (plan Z1.11.7g, D1, D2,
D4-D7, D13; conditions 2, 4-6, 11-14, 16, 17).

``FakeRunner`` answers each run; the adapter's own code writes the run's directory and
request, decodes the answer and reads the result files. The contract of the port on moto is
in test_s3_contract.py.
"""

import json
import sys
from pathlib import Path
from typing import get_args

import pytest
from s3_log import (
    BUCKET,
    OP_ID,
    ROLE_ID,
    T0,
    FakeRunner,
    Gone,
    Handler,
    access_in,
    answered,
    entry,
    error,
    failure,
    identity,
    listed,
    raw,
    reads,
    result,
    stored,
    target,
)

from infra.adapters.aws import decision_log
from infra.adapters.aws.decision_log import (
    WRITE_REFUSALS,
    AwsLogBackendAdapter,
    S3DecisionLog,
    bucket_lock,
    probe_bucket,
    read_result,
)
from infra.adapters.aws.protocol import encode_log_answer
from infra.adapters.aws.worker import log as worker_log
from infra.app.log_backend import open_log_for_read, open_log_for_write
from infra.domain.guard.aws_errors import WorkerFailure
from infra.domain.guard.aws_log_errors import known_log_pairs
from infra.domain.guard.aws_log_lock import EntryLock
from infra.domain.guard.aws_log_protocol import (
    LISTING_FILE,
    READ_BATCH,
    BucketResult,
    CreateResult,
    ListResult,
    LockResult,
    LogAnswer,
    LogRequest,
)
from infra.domain.log.chain import Listed
from infra.domain.log.codec import MAX_ENTRY_BYTES
from infra.domain.log.keys import object_key
from infra.domain.results import Failed, sanitize_text
from infra.ports.aws_identity import WorkerAccess
from infra.ports.aws_log import LockedEntry, LockedLog
from infra.ports.decision_log import CreateOutcome, DecisionQueue
from log_fakes import BOOT, PROD

FAILURES: tuple[WorkerFailure, ...] = get_args(WorkerFailure)
WORKER = "GUARD-WORKER-001"
K1, K2, K3 = (object_key(PROD, n) for n in (1, 2, 3))


@pytest.fixture
def access(tmp_path: Path) -> WorkerAccess:
    return access_in(tmp_path / "generated", identity())


def adapter(access: WorkerAccess, *handlers: Handler) -> tuple[S3DecisionLog, FakeRunner]:
    runner = FakeRunner(*handlers)
    return S3DecisionLog(access, target(), "acme", "shop", runner), runner


def code(raised: pytest.ExceptionInfo[Failed]) -> str:
    return raised.value.findings[0].code


# --- runs: directory, request, removal (D1, condition 13) ------------------------------------


def test_each_run_has_its_own_directory_removed_after_it(access: WorkerAccess) -> None:
    log, runner = adapter(access, listed(), result(CreateResult(outcome="created")))
    log.list_chain(PROD)
    assert log.create(PROD, 1, b"entry\n") is CreateOutcome.CREATED
    first, second = runner.directories
    assert first != second
    assert {first.parent, second.parent} == {access.paths.directory}
    assert first.name.startswith("log-") and second.name.startswith("log-")
    assert not first.exists() and not second.exists()


def test_the_request_is_the_guards_with_the_target(access: WorkerAccess) -> None:
    seen: list[bytes] = []

    def create(request: LogRequest, directory: Path) -> bytes | WorkerFailure:
        seen.append((directory / "body.bin").read_bytes())
        return result(CreateResult(outcome="created"))(request, directory)

    log, runner = adapter(access, create)
    log.create(PROD, 1, b"entry\n")
    (request,) = runner.requests
    assert request.identity == access.request
    assert (request.expected_role_id, request.target, request.max_entry_bytes) == (
        ROLE_ID,
        target(),
        MAX_ENTRY_BYTES,
    )
    assert request.operation.model_dump() == {"op": "create", "key": K1}
    assert seen == [b"entry\n"]


def test_after_the_guards_block_nothing_starts(access: WorkerAccess) -> None:
    # Assumption 6: the directory is gone after the with block of guard_aws.
    log, runner = adapter(access)
    access.paths.directory.rmdir()
    for call in (lambda: log.list_chain(PROD), lambda: log.read(PROD, 1)):
        with pytest.raises(Failed) as raised:
            call()
        assert code(raised) == WORKER
        assert "request file" in raised.value.findings[0].message
    with pytest.raises(Failed) as raised:
        log.create(PROD, 1, b"entry\n")
    assert code(raised) == WORKER
    assert runner.requests == []


def test_caller_bugs_are_value_errors_before_a_run(access: WorkerAccess) -> None:
    log, runner = adapter(access)
    with pytest.raises(ValueError, match="another project"):
        S3DecisionLog(access, target(), "acme", "other", runner).list_chain(PROD)
    with pytest.raises(ValueError, match="MAX_ENTRY_BYTES"):
        log.create(PROD, 1, b"x" * (MAX_ENTRY_BYTES + 1))
    assert runner.requests == []


# --- listing (D6, D7; conditions 6, 17) ------------------------------------------------------


def test_a_listing_over_runs_groups_the_versions_of_a_key(access: WorkerAccess) -> None:
    notes = f"{PROD.prefix()}notes\x01.txt"
    log, runner = adapter(
        access,
        listed(entry(K1), entry(K2, "a", age=1, latest=False), markers=(K2, "a")),
        listed(entry(K2, "b", marker=True, age=2), entry(notes), entry(K3, "c", age=3)),
    )
    listing = log.list_chain(PROD)
    assert listing.entries == (
        Listed(PROD, 1, 1, False, T0),
        Listed(PROD, 2, 2, True, T0.replace(minute=1)),
        Listed(PROD, 3, 1, False, T0.replace(minute=3)),
    )
    assert listing.foreign == (sanitize_text(notes),)
    markers = [(r.operation.key_marker, r.operation.version_id_marker) for r in runner.requests]  # type: ignore[union-attr]
    assert markers == [(None, None), (K2, "a")]
    assert {r.operation.prefix for r in runner.requests} == {PROD.prefix()}  # type: ignore[union-attr]


def test_stored_at_is_the_newest_version_and_none_for_markers_only(
    access: WorkerAccess,
) -> None:
    log, _ = adapter(
        access,
        listed(entry(K1, "a"), entry(K1, "b", age=5), entry(K2, "c", marker=True)),
    )
    assert log.list_chain(PROD).entries == (
        Listed(PROD, 1, 2, False, T0.replace(minute=5)),
        Listed(PROD, 2, 1, True, None),
    )


def test_foreign_names_of_the_project_are_full_keys_sorted(access: WorkerAccess) -> None:
    log, runner = adapter(access, listed(entry("acme/shop/z.txt"), entry("acme/shop/a.txt")))
    assert log.list_project().foreign == ("acme/shop/a.txt", "acme/shop/z.txt")
    assert runner.requests[0].operation.prefix == "acme/shop/"  # type: ignore[union-attr]


def _runs(count: int) -> list[Handler]:
    keys = [object_key(PROD, n) for n in range(1, count + 1)]
    return [
        listed(entry(key), markers=None if index == count - 1 else (key, "v1"))
        for index, key in enumerate(keys)
    ]


def test_the_limit_of_runs(access: WorkerAccess, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(decision_log, "LIST_MAX_RUNS", 3)
    log, runner = adapter(access, *_runs(3))
    assert len(log.list_chain(PROD).entries) == 3
    log, runner = adapter(access, *_runs(4))
    with pytest.raises(Failed) as raised:
        log.list_chain(PROD)
    assert code(raised) == "LOG-LIST-001"
    assert raised.value.findings[0].location is not None
    assert raised.value.findings[0].location.address == PROD.prefix()
    assert len(runner.requests) == 3


def test_markers_that_do_not_move_on_end_the_listing(access: WorkerAccess) -> None:
    log, runner = adapter(
        access,
        listed(entry(K1), markers=(K1, "v1")),
        listed(entry(K2), markers=(K2, "v1")),
        listed(entry(K3), markers=(K1, "v1")),
    )
    with pytest.raises(Failed) as raised:
        log.list_chain(PROD)
    assert code(raised) == "LOG-LIST-001"
    assert len(runner.requests) == 3


def _loose_listing(**fields: object) -> Handler:
    """One list run whose ``listing.json`` has an entry of K1 with ``fields`` as written."""

    def handle(request: LogRequest, directory: Path) -> bytes:
        item = entry(K1).model_dump(mode="json") | fields
        (directory / LISTING_FILE).write_bytes(json.dumps([item]).encode())
        return encode_log_answer(LogAnswer(result=ListResult(file=LISTING_FILE, versions=1)))

    return handle


@pytest.mark.parametrize(
    "handlers",
    [
        pytest.param([listed(entry(K1), markers=(K1, "v1")), listed(entry(K1))], id="twice"),
        pytest.param([listed(entry(K1), entry(K1))], id="twice-in-a-run"),
        pytest.param([listed(entry("acme/shop/prod/web/00000001.json"))], id="outside"),
        pytest.param([listed(entry(K1), versions=2)], id="count"),
        pytest.param([_loose_listing(delete_marker="no")], id="marker-not-a-boolean"),
        pytest.param([_loose_listing(delete_marker=0)], id="marker-a-number"),
        pytest.param([_loose_listing(is_latest="yes")], id="latest-not-a-boolean"),
        pytest.param([result(BucketResult(exists=True))], id="other-result"),
        pytest.param([raw(b"not json")], id="undecodable"),
    ],
)
def test_a_bad_listing_is_failed(access: WorkerAccess, handlers: list[Handler]) -> None:
    log, _ = adapter(access, *handlers)
    with pytest.raises(Failed) as raised:
        log.list_chain(PROD)
    assert code(raised) == WORKER


# --- the result files (D2, conditions 4 and 14) ----------------------------------------------


def _bad_file(make: str) -> Handler:
    def handle(request: LogRequest, directory: Path) -> bytes | WorkerFailure:
        path = directory / LISTING_FILE
        if make == "directory":
            path.mkdir()
        elif make == "link":
            (directory / "real.json").write_bytes(b"[]")
            path.symlink_to(directory / "real.json")
        elif make == "missing":
            pass
        return answered(LogAnswer(result=ListResult(file=LISTING_FILE, versions=0)))(
            request,
            directory,
        )

    return handle


@pytest.mark.parametrize("make", ["directory", "link", "missing"])
def test_a_result_file_that_is_no_regular_file_is_failed(access: WorkerAccess, make: str) -> None:
    if make == "link" and sys.platform == "win32":
        probe = access.paths.directory / "probe"
        try:
            probe.symlink_to(access.paths.directory)
        except OSError:
            pytest.skip("creating a symbolic link needs a privilege on Windows")
        probe.unlink()
    log, _ = adapter(access, _bad_file(make))
    with pytest.raises(Failed) as raised:
        log.list_chain(PROD)
    assert code(raised) == WORKER


@pytest.mark.parametrize("name", ["../x", "absolute", "a/b", "./plain", "", ".", ".."])
def test_only_a_plain_name_is_read(tmp_path: Path, name: str) -> None:
    # The run's directory exists and every name leads to a readable file or directory, so only
    # the check of the name refuses it (impl-rv Z1.11.7g, rerun, note 2).
    run = tmp_path / "run"
    (run / "a").mkdir(parents=True)
    for path in (tmp_path / "x", run / "a" / "b", run / "plain"):
        path.write_bytes(b"x")
    given = str(tmp_path / "x") if name == "absolute" else name
    assert read_result(run, given, 10) is None
    assert read_result(run, "plain", 10) == b"x"


def test_a_result_file_within_the_limit_only(tmp_path: Path) -> None:
    (tmp_path / "exact").write_bytes(b"x" * 10)
    (tmp_path / "over").write_bytes(b"x" * 11)
    assert read_result(tmp_path, "exact", 10) == b"x" * 10
    assert read_result(tmp_path, "over", 10) is None


@pytest.mark.parametrize(
    "answer",
    [
        b'{"result": {"file": "../listing.json", "versions": 0}}',
        b'{"result": {"items": [{"status": "ok", "file": "/tmp/read-000.bin"}]}}',
        b'{"result": {"items": [{"status": "ok", "file": "read-001.bin"}]}}',
    ],
)
def test_a_file_name_outside_the_model_is_a_bad_answer(access: WorkerAccess, answer: bytes) -> None:
    log, _ = adapter(access, raw(answer), raw(answer))
    with pytest.raises(Failed) as raised:
        log.list_chain(PROD)
    assert code(raised) == WORKER
    with pytest.raises(Failed) as raised:
        log.read(PROD, 1)
    assert code(raised) == WORKER


# --- reading (D4, D13; conditions 5, 16) ------------------------------------------------------


def _chain(count: int) -> tuple[Handler, dict[str, bytes]]:
    keys = [object_key(PROD, n) for n in range(1, count + 1)]
    return listed(*(entry(key, f"v{n}") for n, key in enumerate(keys, 1))), {
        key: f"entry {n}\n".encode() for n, key in enumerate(keys, 1)
    }


def test_a_batch_serves_reads_back_along_the_chain(access: WorkerAccess) -> None:
    listing, objects = _chain(20)
    log, runner = adapter(access, listing, stored(objects), stored(objects))
    log.list_chain(PROD)
    for seq in range(20, 0, -1):
        assert log.read(PROD, seq) == objects[object_key(PROD, seq)]
    first, second = (r.operation for r in runner.requests[1:])
    assert [(i.key, i.version_id) for i in first.items] == [  # type: ignore[union-attr]
        (object_key(PROD, n), f"v{n}") for n in range(20, 20 - READ_BATCH, -1)
    ]
    assert [i.key for i in second.items] == [object_key(PROD, n) for n in range(4, 0, -1)]  # type: ignore[union-attr]
    assert len(runner.requests) == 3


def test_a_key_outside_the_listing_is_read_fresh_and_never_kept(access: WorkerAccess) -> None:
    log, runner = adapter(
        access,
        listed(entry(K1, "a"), entry(K1, "b")),
        reads(b"one\n"),
        reads(b"one\n"),
        reads(b"three\n"),
    )
    log.list_chain(PROD)
    assert log.read(PROD, 1) == b"one\n"  # two versions: no version id
    assert log.read(PROD, 1) == b"one\n"
    assert log.read(PROD, 3) == b"three\n"  # not listed
    items = [r.operation.items for r in runner.requests[1:]]  # type: ignore[union-attr]
    assert [[(i.key, i.version_id) for i in batch] for batch in items] == [
        [(K1, None)],
        [(K1, None)],
        [(K3, None)],
    ]


def test_an_entry_and_its_retention_come_from_one_run(access: WorkerAccess) -> None:
    # Plan Z1.11.7h, D3: both readings share the batch, where each entry has its own retention
    # (impl-rv r1, 1); an unlisted entry is read fresh.
    locks = [
        {"lock_mode": "GOVERNANCE", "retain_until": T0, "event_hold": True},
        {"lock_mode": "COMPLIANCE", "retain_until": T0.replace(year=2030)},
    ]
    batch = reads(b"2\n", b"1\n", locks=locks)
    runner = FakeRunner(_chain(2)[0], batch, reads(b"3\n"), reads("missing"))
    log = AwsLogBackendAdapter(runner).open_locked(access, target(), "acme", "shop")
    assert runner.requests == [] and "create" not in dir(LockedLog)
    # Plan Z1.11.7i, D6, S5: no way to write, also not through a public attribute.
    assert not hasattr(log, "create")
    public = [getattr(log, name) for name in dir(log) if not name.startswith("_")]
    assert [value for value in public if hasattr(value, "create")] == []
    log.list_chain(PROD)
    assert log.read_locked(PROD, 2) == LockedEntry(b"2\n", EntryLock("GOVERNANCE", T0, True))
    assert log.read(PROD, 2) == b"2\n"
    assert log.read(PROD, 1) == b"1\n"
    older = EntryLock("COMPLIANCE", T0.replace(year=2030), False)
    assert log.read_locked(PROD, 1) == LockedEntry(b"1\n", older)
    assert len(runner.requests) == 2  # the listing and one batch
    assert log.read_locked(PROD, 3) == LockedEntry(b"3\n", EntryLock(None, None, False))
    assert log.read_locked(PROD, 4) is None


@pytest.mark.parametrize(("count", "runs"), [(0, 2), (3, 3), (17, 4)])
def test_one_counter_of_runs_for_the_lock_and_the_reading_from_the_end(
    access: WorkerAccess, count: int, runs: int
) -> None:
    # Plan Z1.11.7i, D6, A5: the configuration, the listing and a batch per 16 entries.
    listing, objects = _chain(count)
    lock = result(LockResult(enabled=True, mode="GOVERNANCE", days=1))
    runner = FakeRunner(lock, listing, stored(objects), stored(objects))
    backend = AwsLogBackendAdapter(runner)
    log = backend.open_locked(access, target(), "acme", "shop")
    backend.bucket_lock(access, target())
    log.list_chain(PROD)
    for seq in range(count, 0, -1):
        assert log.read_locked(PROD, seq) is not None
    if count:
        assert log.read_locked(PROD, 1) is not None  # in the memory: no run
    assert log.runs == runs == len(runner.requests)


@pytest.mark.parametrize("status", get_args(Gone))
def test_an_unread_item_of_the_batch_changes_nothing(access: WorkerAccess, status: Gone) -> None:
    listing, _ = _chain(2)
    log, runner = adapter(access, listing, reads(b"two\n", status), reads(b"one\n"))
    log.list_chain(PROD)
    assert log.read(PROD, 2) == b"two\n"
    assert log.read(PROD, 1) == b"one\n"  # not kept: read again
    assert len(runner.requests) == 3


@pytest.mark.parametrize("status", ["missing", "deleted"])
def test_no_object_is_none(access: WorkerAccess, status: Gone) -> None:
    log, _ = adapter(access, reads(status))
    assert log.read(PROD, 1) is None


def test_an_entry_above_the_limit_is_failed_without_a_retry_advice(access: WorkerAccess) -> None:
    log, _ = adapter(access, reads("too-large"))
    with pytest.raises(Failed) as raised:
        log.read(PROD, 1)
    (found,) = raised.value.findings
    assert found.code == "LOG-AWS-001"
    assert "size limit" in found.message
    assert "again" not in found.message
    assert found.location is not None
    assert found.location.address == K1


@pytest.mark.parametrize(
    "handler",
    [
        pytest.param(reads(b"x" * (MAX_ENTRY_BYTES + 1)), id="file-over-limit"),
        pytest.param(reads(b"one\n", b"two\n"), id="more-items"),
        pytest.param(result(CreateResult(outcome="created")), id="other-result"),
        pytest.param(error("list", "throttled"), id="error"),
    ],
)
def test_a_bad_read_is_failed(access: WorkerAccess, handler: Handler) -> None:
    log, _ = adapter(access, handler)
    with pytest.raises(Failed):
        log.read(PROD, 1)


# --- create (D5; conditions 2 and 12) --------------------------------------------------------


@pytest.mark.parametrize("reason", FAILURES)
def test_every_failure_of_a_run_is_unknown_but_an_unwritten_request(
    access: WorkerAccess, reason: WorkerFailure
) -> None:
    log, _ = adapter(access, failure(reason))
    if reason == "request-write":
        with pytest.raises(Failed) as raised:
            log.create(PROD, 1, b"entry\n")
        assert code(raised) == WORKER
    else:
        assert log.create(PROD, 1, b"entry\n") is CreateOutcome.UNKNOWN


WRITE_PAIRS = sorted(p for p in known_log_pairs() if p[0] == "write")
NOT_WRITTEN = [
    *sorted(p for p in known_log_pairs() if p[0] in ("gate", "chain", "bucket")),
    ("credentials", "sso-token-missing"),
    ("caller", "network"),
    *WRITE_PAIRS,
]
# Outside the table since Z1.11.7f (D1 e); such an answer is still never "not written".
MAYBE_WRITTEN = [("write", kind) for kind in ("network", "tls-verify", "throttled", "bad-data")]


def test_the_refusals_of_the_write_are_the_subprocess_closed_list() -> None:
    assert set(worker_log._WRITE_REFUSED.values()) == WRITE_REFUSALS
    assert {kind for _, kind in WRITE_PAIRS} == WRITE_REFUSALS


@pytest.mark.parametrize(("step", "kind"), NOT_WRITTEN)
def test_an_error_before_the_write_or_a_refusal_is_failed(
    access: WorkerAccess, step: str, kind: str
) -> None:
    log, _ = adapter(access, error(step, kind))
    with pytest.raises(Failed) as raised:
        log.create(PROD, 1, b"entry\n")
    assert code(raised) != WORKER


@pytest.mark.parametrize(("step", "kind"), MAYBE_WRITTEN)
def test_any_other_pair_of_the_write_is_unknown(access: WorkerAccess, step: str, kind: str) -> None:
    log, _ = adapter(access, error(step, kind))
    assert log.create(PROD, 1, b"entry\n") is CreateOutcome.UNKNOWN


@pytest.mark.parametrize(
    "handler",
    [
        pytest.param(error("list", "throttled"), id="list-step"),
        pytest.param(error("read", "access-denied"), id="read-step"),
        pytest.param(error("bucket", "access-denied"), id="unknown-pair"),
        pytest.param(result(ListResult(file=LISTING_FILE, versions=0)), id="other-result"),
        pytest.param(result(CreateResult(outcome="unknown", cause="conflict")), id="unknown"),
        pytest.param(raw(b"{}"), id="bad-response"),
    ],
)
def test_any_other_answer_of_a_create_is_unknown(access: WorkerAccess, handler: Handler) -> None:
    log, _ = adapter(access, handler)
    assert log.create(PROD, 1, b"entry\n") is CreateOutcome.UNKNOWN


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [("created", CreateOutcome.CREATED), ("exists", CreateOutcome.EXISTS)],
)
def test_the_outcomes_of_a_create(
    access: WorkerAccess, outcome: str, expected: CreateOutcome
) -> None:
    log, _ = adapter(access, result(CreateResult.model_validate({"outcome": outcome})))
    assert log.create(BOOT, 1, b"entry\n") is expected


# --- the bootstrap's probe (D8; condition 11) -------------------------------------------------


@pytest.fixture
def bootstrap(tmp_path: Path) -> WorkerAccess:
    return access_in(tmp_path / "generated", identity("human-bootstrap"))


def test_the_probe_says_whether_the_bucket_exists(bootstrap: WorkerAccess) -> None:
    for exists in (True, False):
        runner = FakeRunner(result(BucketResult(exists=exists)))
        assert probe_bucket(runner, bootstrap, target("plan-writer")) is exists
        assert runner.requests[0].operation.op == "bucket"


def test_the_facts_of_the_lock_are_passed_on_unjudged(access: WorkerAccess) -> None:
    for facts in (LockResult(enabled=False), LockResult(enabled=True, mode="COMPLIANCE", years=1)):
        runner = FakeRunner(result(facts))
        assert bucket_lock(runner, access, target()) == facts
        assert runner.requests[0].operation.model_dump() == {"op": "lock"}
    with pytest.raises(Failed) as raised:
        bucket_lock(FakeRunner(result(BucketResult(exists=True))), access, target())
    assert code(raised) == WORKER


PROBE_FAILURES = [
    *(pytest.param(failure(reason), id=reason) for reason in FAILURES),
    *(
        pytest.param(error(step, kind), id=f"{step}-{kind}")
        for step, kind in sorted(known_log_pairs())
    ),
    pytest.param(error("bucket", "access-denied"), id="pair-outside-the-tables"),
    pytest.param(result(ListResult(file=LISTING_FILE, versions=0)), id="other-result"),
    pytest.param(raw(b'{"result": {"exists": "no"}}'), id="answer-not-valid"),
    pytest.param(raw(b"\xff"), id="answer-not-utf8"),
]


@pytest.mark.parametrize("handler", PROBE_FAILURES)
def test_anything_but_a_valid_answer_of_the_probe_is_failed(
    bootstrap: WorkerAccess, handler: Handler
) -> None:
    with pytest.raises(Failed):
        probe_bucket(FakeRunner(handler), bootstrap, target("plan-writer"))
    with pytest.raises(Failed):
        bucket_lock(FakeRunner(handler), bootstrap, target("plan-writer"))

    # Through the application too: neither opening asks for the queue (condition 11).
    def no_queue(client: str, project: str) -> DecisionQueue:
        raise AssertionError("a failed probe asked for the local queue")

    backend = AwsLogBackendAdapter(FakeRunner(handler, handler))
    with pytest.raises(Failed):
        open_log_for_write(bootstrap, target("plan-writer"), BOOT, backend, no_queue, anchor=None)
    with pytest.raises(Failed):
        open_log_for_read(bootstrap, target("plan-writer"), BOOT, backend, no_queue)


def test_the_target_is_checked_before_a_run(bootstrap: WorkerAccess) -> None:
    runner = FakeRunner()
    with pytest.raises(ValueError, match="needs the mode"):
        probe_bucket(runner, bootstrap, target())
    assert runner.requests == []
    assert (target().bucket, target().op_id) == (BUCKET, OP_ID)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_a_run_directory_is_for_its_owner_only(access: WorkerAccess) -> None:
    modes: list[int] = []

    def create(request: LogRequest, directory: Path) -> bytes | WorkerFailure:
        modes.append(directory.stat().st_mode & 0o777)
        return result(CreateResult(outcome="created"))(request, directory)

    log, _ = adapter(access, create)
    log.create(PROD, 1, b"entry\n")
    assert modes == [0o700]
