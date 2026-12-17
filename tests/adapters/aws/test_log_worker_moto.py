"""The log mode of the subprocess against moto (plan Z1.11.7b, D4-D6, D5', D16, D17).

``infra.adapters.aws.worker.log`` runs in this process, where moto answers STS, IAM and S3,
and the network guard of pytest counts every socket: each test ends with zero attempts. The
startup session is the generated profile: ``infra`` assumes a role with the helper's fake
keys. moto ignores ``ExpectedBucketOwner`` (F28); test_log_worker_stubber.py checks it.
"""

import datetime
import io
import itertools
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from aws_isolated import BOTOCORE_READS_IN_LOCALE, REGION
from botocore.awsrequest import AWSResponse
from botocore.compat import HTTPHeaders
from log_worker import (
    BACKEND,
    BUCKET,
    KEY,
    OTHER,
    OTHER_REGION,
    SESSION,
    STAGE,
    aws_client,
    calls,
    create_role,
    isolate,
    log_calls,
    make_bucket,
    pair,
    request,
    role_profile,
    run,
    startup,
)
from moto import mock_aws

import network_guard
from infra.adapters.aws.protocol import decode_log_answer, encode_log_request
from infra.adapters.aws.worker import log, logic
from infra.domain.guard.aws_log_protocol import (
    LISTING,
    BucketResult,
    CreateResult,
    ListingEntry,
    ListResult,
    LockResult,
    LogAnswer,
    ReadResult,
    listing_order,
)
from infra.domain.log.codec import MAX_ENTRY_BYTES

pytestmark = BOTOCORE_READS_IN_LOCALE

LIST = {"op": "list", "prefix": "acme/shop/"}
CREATE = {"op": "create", "key": KEY}
Calls = list[tuple[str, dict[str, Any]]]


@pytest.fixture
def seen(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Calls]:
    isolate(tmp_path, monkeypatch)
    recorded = calls(monkeypatch)
    with mock_aws():
        yield recorded
    assert network_guard.ATTEMPTS == []


def plan_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, account: str = STAGE) -> str:
    """The stage's infra-plan as the startup session; returns its RoleId."""
    role_id = create_role("infra-plan")
    startup(tmp_path, monkeypatch, role_profile(f"arn:aws:iam::{account}:role/infra-plan"))
    return role_id


def assumed(seen: Calls) -> list[tuple[str, str, int]]:
    return [
        (p["RoleArn"], p["RoleSessionName"], p["DurationSeconds"])
        for name, p in log_calls(seen)
        if name == "AssumeRole"
    ]


# --- the chains (D4, D17) --------------------------------------------------------------------


def test_the_writer_chain(seen: Calls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    role_id = plan_session(tmp_path, monkeypatch)
    config = role_profile(f"arn:aws:iam::{STAGE}:role/infra-plan")
    answer = run(request(config, LIST, role_id), tmp_path / "run")
    # No bucket yet: the chain ran, HeadBucket of infra-log-writer answered 404.
    assert pair(answer) == ("bucket", "bucket-missing")
    assert assumed(seen) == [
        (f"arn:aws:iam::{BACKEND}:role/infra-log-writer", SESSION, 900),
    ]
    assert [name for name, _ in log_calls(seen)] == ["AssumeRole", "HeadBucket"]
    assert answer.caller is not None
    assert answer.caller.role_id_prefix == role_id


def test_the_plan_writer_chain(
    seen: Calls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    role_id = create_role("infra-bootstrap")
    config = role_profile(f"arn:aws:iam::{STAGE}:role/infra-bootstrap")
    startup(tmp_path, monkeypatch, config)
    answer = run(request(config, LIST, role_id, "plan-writer"), tmp_path / "run")
    assert pair(answer) == ("bucket", "bucket-missing")
    assert assumed(seen) == [
        (f"arn:aws:iam::{STAGE}:role/infra-plan", SESSION, 900),
        (f"arn:aws:iam::{BACKEND}:role/infra-log-writer", SESSION, 900),
    ]


# --- the gate with RoleId (D6) ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("role_arn", "role_id"),
    [
        (f"arn:aws:iam::{OTHER}:role/infra-plan", None),
        (f"arn:aws:iam::{STAGE}:role/Admin", None),
        (f"arn:aws:iam::{STAGE}:role/infra-plan", "AROAOTHERROLE0000001"),
    ],
)
def test_another_session_never_reaches_assume_role_or_s3(
    seen: Calls,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    role_arn: str,
    role_id: str | None,
) -> None:
    plan_id = create_role("infra-plan")
    create_role("Admin")
    config = role_profile(role_arn)
    startup(tmp_path, monkeypatch, config)
    make_bucket()
    answer = run(request(config, LIST, role_id or plan_id), tmp_path / "run")
    assert pair(answer) == ("gate", "identity-mismatch")
    assert answer.caller is not None
    assert log_calls(seen) == []
    assert [name for name, _ in seen].count("AssumeRole") == 1  # the profile's own


# --- the bucket and its region (D5') ---------------------------------------------------------


@pytest.mark.parametrize(
    ("region", "outcome"),
    [(REGION, True), (None, False), (OTHER_REGION, ("bucket", "bucket-region"))],
)
def test_the_bootstraps_probe(
    seen: Calls,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    region: str | None,
    outcome: bool | tuple[str, str],
) -> None:
    role_id = create_role("infra-bootstrap")
    config = role_profile(f"arn:aws:iam::{STAGE}:role/infra-bootstrap")
    startup(tmp_path, monkeypatch, config)
    if region is not None:
        make_bucket(region)
    answer = run(request(config, {"op": "bucket"}, role_id, "plan-writer"), tmp_path / "run")
    if isinstance(outcome, bool):
        assert answer.result == BucketResult(exists=outcome)
    else:
        assert pair(answer) == outcome
    # The human's session, no AssumeRole of the log (D5').
    assert [(name, p["Bucket"]) for name, p in log_calls(seen)] == [("HeadBucket", BUCKET)]


def test_a_bucket_in_another_region_stops_before_any_object(
    seen: Calls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    role_id = plan_session(tmp_path, monkeypatch)
    make_bucket(OTHER_REGION)
    config = role_profile(f"arn:aws:iam::{STAGE}:role/infra-plan")
    answer = run(request(config, LIST, role_id), tmp_path / "run")
    assert pair(answer) == ("bucket", "bucket-region")
    assert [name for name, _ in log_calls(seen)] == ["AssumeRole", "HeadBucket"]


# --- the operations (D2, D3', D10', D16) -----------------------------------------------------

Go = Callable[..., tuple[LogAnswer, Path]]
NOTES = "acme/shop/prod/app/notes.txt"  # a foreign name, sorted after KEY
WEB = "acme/shop/prod/web/00000001.json"


@pytest.fixture
def go(seen: Calls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Go:
    """The writer chain on an existing bucket; each run in a directory of its own."""
    role_id = plan_session(tmp_path, monkeypatch)
    config = role_profile(f"arn:aws:iam::{STAGE}:role/infra-plan")
    make_bucket()
    count = itertools.count()

    def one(operation: dict[str, Any], body: bytes | None = None) -> tuple[LogAnswer, Path]:
        directory = tmp_path / f"run-{next(count)}"
        directory.mkdir()
        if body is not None:
            (directory / "body.bin").write_bytes(body)
        return run(request(config, operation, role_id), directory), directory

    return one


def put(key: str, body: bytes = b"{}") -> str:
    return str(
        aws_client("s3", account=BACKEND).put_object(Bucket=BUCKET, Key=key, Body=body)["VersionId"]
    )


def test_create_writes_once_then_exists(go: Go, seen: Calls) -> None:
    body = b'{"entry": 1}'
    assert go(CREATE, body)[0].result == CreateResult(outcome="created")
    stored = aws_client("s3", account=BACKEND).get_object(Bucket=BUCKET, Key=KEY)
    assert stored["Body"].read() == body
    # 412 (F29): the second create of the key stores nothing.
    assert go(CREATE, b'{"entry": 2}')[0].result == CreateResult(outcome="exists")
    s3 = aws_client("s3", account=BACKEND)
    assert len(s3.list_object_versions(Bucket=BUCKET)["Versions"]) == 1


class _Raw:
    def stream(self, **kwargs: Any) -> Iterator[bytes]:
        yield b"<Error><Code>InternalError</Code><Message>retry</Message></Error>"


def test_a_retried_put_that_finds_its_own_write_is_exists(
    go: Go, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Condition 9: botocore's own retry; the first answer is lost as a 500, the retry meets
    # the object (here written before) with 412.
    put(KEY)
    sends: list[str] = []

    def fail_once(request: Any, **kwargs: Any) -> AWSResponse | None:
        sends.append(request.url)
        return AWSResponse(request.url, 500, HTTPHeaders(), _Raw()) if len(sends) == 1 else None

    real = logic.build_session

    def failing(req: Any) -> Any:
        session = real(req)
        events = session.get_component("event_emitter")
        events.register_first("before-send.s3.PutObject", fail_once)
        return session

    monkeypatch.setattr(logic, "build_session", failing)
    assert go(CREATE, b"{}")[0].result == CreateResult(outcome="exists")
    assert len(sends) == 2


def listing(directory: Path) -> tuple[ListingEntry, ...]:
    return LISTING.validate_json((directory / "listing.json").read_bytes())


def test_the_listing_holds_versions_delete_markers_and_foreign_names(go: Go) -> None:
    put(KEY)
    put(KEY)
    put(NOTES)
    aws_client("s3", account=BACKEND).delete_object(Bucket=BUCKET, Key=NOTES)
    answer, directory = go(LIST)
    assert answer.result == ListResult(file="listing.json", versions=4)
    entries = listing(directory)
    assert entries == tuple(sorted(entries, key=listing_order))
    # moto's times tie within a second; then the version id orders them (still stable).
    assert sorted((e.key, e.delete_marker, e.is_latest) for e in entries) == [
        (KEY, False, False),
        (KEY, False, True),
        (NOTES, False, False),
        (NOTES, True, True),
    ]
    # Condition 16: the same state gives the same bytes.
    again = go(LIST)[1]
    assert (again / "listing.json").read_bytes() == (directory / "listing.json").read_bytes()


def test_a_long_listing_continues_in_the_next_run(go: Go, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(log, "LIST_PAGE", 2)
    monkeypatch.setattr(log, "LIST_RUN_VERSIONS", 3)
    put(KEY)
    put(KEY)
    put(NOTES)
    # Exactly the limit: one run, no markers (condition 4 with D16).
    answer, _ = go(LIST)
    assert answer.result == ListResult(file="listing.json", versions=3)
    put(WEB)
    first, one = go(LIST)
    assert isinstance(first.result, ListResult)
    # The run ends on a page boundary at a foreign name, with S3's markers (condition 15).
    assert (first.result.versions, first.result.next_key_marker) == (3, NOTES)
    marker = {
        "key_marker": first.result.next_key_marker,
        "version_id_marker": first.result.next_version_id_marker,
    }
    second, two = go({**LIST, **marker})
    assert second.result == ListResult(file="listing.json", versions=1)
    both = [(e.key, e.version_id) for e in listing(one) + listing(two)]
    assert len(both) == len(set(both)) == 4
    assert {key for key, _ in both} == {KEY, NOTES, WEB}


def test_a_batch_reads_each_item_into_its_file(go: Go) -> None:
    first = put(KEY, b'{"v": 1}')
    put(KEY, b'{"v": 2}')
    exact = "acme/shop/prod/app/00000002.json"
    over = "acme/shop/prod/app/00000003.json"
    put(exact, b"x" * MAX_ENTRY_BYTES)
    put(over, b"x" * (MAX_ENTRY_BYTES + 1))
    keys = [
        {"key": KEY, "version_id": first},
        {"key": KEY},
        {"key": "acme/shop/prod/app/00000009.json"},
        {"key": exact},
        {"key": over},
    ]
    answer, directory = go({"op": "read", "items": keys})
    assert isinstance(answer.result, ReadResult)
    assert [(item.status, item.file, item.lock_mode) for item in answer.result.items] == [
        ("ok", "read-000.bin", "GOVERNANCE"),
        ("ok", "read-001.bin", "GOVERNANCE"),
        ("missing", None, None),
        ("ok", "read-003.bin", "GOVERNANCE"),
        ("too-large", None, None),
    ]
    assert (directory / "read-000.bin").read_bytes() == b'{"v": 1}'
    assert (directory / "read-001.bin").read_bytes() == b'{"v": 2}'
    assert len((directory / "read-003.bin").read_bytes()) == MAX_ENTRY_BYTES
    assert sorted(p.name for p in directory.iterdir()) == [
        "read-000.bin",
        "read-001.bin",
        "read-003.bin",
    ]


@pytest.mark.parametrize(
    ("lock", "retention", "outcome"),
    [
        (
            True,
            {"Mode": "GOVERNANCE", "Days": 1},
            LockResult(enabled=True, mode="GOVERNANCE", days=1),
        ),
        (
            True,
            {"Mode": "COMPLIANCE", "Years": 1},
            LockResult(enabled=True, mode="COMPLIANCE", years=1),
        ),
        (True, None, LockResult(enabled=True)),
        (False, None, LockResult(enabled=False)),
    ],
)
def test_the_object_lock_configuration_and_the_retention_of_an_entry(
    seen: Calls,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    lock: bool,
    retention: dict[str, Any] | None,
    outcome: LockResult,
) -> None:
    role_id = plan_session(tmp_path, monkeypatch)
    config = role_profile(f"arn:aws:iam::{STAGE}:role/infra-plan")
    s3 = make_bucket(lock=lock, retention=retention)
    assert run(request(config, {"op": "lock"}, role_id), tmp_path / "run").result == outcome
    names = [name for name, _ in log_calls(seen)]
    assert names == ["AssumeRole", "HeadBucket", "GetObjectLockConfiguration"]
    s3.put_object(Bucket=BUCKET, Key=KEY, Body=b"{}")
    written = s3.head_object(Bucket=BUCKET, Key=KEY)["LastModified"]
    read = run(
        request(config, {"op": "read", "items": [{"key": KEY}]}, role_id), tmp_path / "run"
    ).result
    assert isinstance(read, ReadResult)
    (item,) = read.items
    assert item.lock_mode == outcome.mode
    if outcome.mode is None:
        assert item.retain_until is None
    else:
        days = outcome.days or 365
        assert item.retain_until is not None
        # moto rounds one of the two times to a second.
        assert abs(item.retain_until - written - datetime.timedelta(days=days)) <= (
            datetime.timedelta(seconds=1)
        )


def test_main_answers_on_stdout_without_secrets(
    seen: Calls, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    role_id = plan_session(tmp_path, monkeypatch)
    config = role_profile(f"arn:aws:iam::{STAGE}:role/infra-plan")
    make_bucket()
    secrets: list[str] = []
    real_keys = log._keys

    def keeping(answer: dict[str, Any]) -> dict[str, str]:
        keys = real_keys(answer)
        secrets.extend(keys.values())
        return keys

    monkeypatch.setattr(log, "_keys", keeping)
    produced: list[bytes] = []
    operations: list[dict[str, Any]] = [CREATE, LIST, {"op": "read", "items": [{"key": KEY}]}]
    for index, operation in enumerate(operations):
        directory = tmp_path / f"main-{index}"
        directory.mkdir()
        (directory / "body.bin").write_bytes(b'{"entry": 1}')
        path = directory / "request.json"
        path.write_bytes(encode_log_request(request(config, operation, role_id)))
        out = io.BytesIO()
        assert logic.main([str(path)], out) == 0
        answer = decode_log_answer(out.getvalue())
        assert isinstance(answer, LogAnswer)
        assert answer.result is not None
        produced.append(out.getvalue())
        produced += [p.read_bytes() for p in directory.iterdir() if p.name != "request.json"]
    assert len(secrets) == 9  # three values of one AssumeRole per run
    for data in produced:
        for value in [*secrets, SESSION, "SecretAccessKey", "SessionToken"]:
            assert value.encode() not in data
