"""Refusals, statuses and parameters of the log mode with botocore's Stubber (plan Z1.11.7b,
D4, D5', D10', D14; conditions 6, 8, 9, 14, 18, 20, 22).

``infra.adapters.aws.worker.log`` runs in this process; the n-th client of a stubbed service
answers from the n-th queue (log_worker.stub_clients), and the Stubber checks the parameters
moto ignores (``ExpectedBucketOwner``, F28). The Stubber never retries: a 5xx here proves
the classification of the final error only (condition 9). The startup session is the
helper's fake keys; its caller answers from the stub.
"""

import base64
import datetime
import hashlib
import io
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from aws_isolated import BOTOCORE_READS_IN_LOCALE
from botocore.httpchecksum import Sha256Checksum, StreamingChecksumBody
from botocore.response import StreamingBody
from botocore.stub import ANY, Stubber
from log_worker import (
    BACKEND,
    BUCKET,
    KEY,
    OTHER,
    SESSION,
    Configure,
    isolate,
    pair,
    request,
    role_profile,
    run,
    startup,
    stub_clients,
)

import network_guard
from infra.adapters.aws.worker import log
from infra.domain.guard.aws_log_protocol import (
    LISTING,
    BucketResult,
    CreateResult,
    ListResult,
    LockResult,
    LogAnswer,
    ReadResult,
    ReadResultItem,
)
from infra.domain.log.codec import MAX_ENTRY_BYTES

pytestmark = BOTOCORE_READS_IN_LOCALE

ROLE_ID = "AROAEXAMPLEPLAN00001"
LIST = {"op": "list", "prefix": "acme/shop/"}
OWNER = {"Bucket": BUCKET, "ExpectedBucketOwner": BACKEND}


@pytest.fixture
def run_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    directory = isolate(tmp_path, monkeypatch)
    startup(tmp_path, monkeypatch, role_profile(None))
    yield directory
    assert network_guard.ATTEMPTS == []


def caller(role: str = "infra-plan") -> Configure:
    answer = {
        "UserId": f"{ROLE_ID}:jan.kowalski",
        "Account": OTHER,
        "Arn": f"arn:aws:sts::{OTHER}:assumed-role/{role}/jan.kowalski",
    }
    return lambda s: s.add_response("get_caller_identity", answer)


def assume(account: str, name: str) -> Configure:
    answer = {
        "Credentials": {
            "AccessKeyId": "ASIAEXAMPLEEXAMPLE01",
            "SecretAccessKey": "fake-secret-for-tests",
            "SessionToken": "fake-token-for-tests",
            "Expiration": datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC),
        }
    }
    params = {
        "RoleArn": f"arn:aws:iam::{account}:role/{name}",
        "RoleSessionName": SESSION,
        "DurationSeconds": 900,
    }
    return lambda s: s.add_response("assume_role", answer, params)


def refuse(code: str) -> Configure:
    return lambda s: s.add_client_error("assume_role", code, "x", 403)


def head(**answer: Any) -> Configure:
    return lambda s: s.add_response("head_bucket", answer, OWNER)


def head_status(status: int, code: str = "") -> Configure:
    return lambda s: s.add_client_error(
        "head_bucket", code or str(status), "", status, expected_params=OWNER
    )


def writer_chain() -> list[Configure]:
    return [caller(), assume(BACKEND, "infra-log-writer")]


def go(
    monkeypatch: pytest.MonkeyPatch,
    run_dir: Path,
    stubs: dict[str, list[Configure]],
    operation: dict[str, Any] = LIST,
    shape: str = "writer",
) -> tuple[LogAnswer, list[Stubber]]:
    made = stub_clients(monkeypatch, stubs)
    answer = run(request(role_profile(None), operation, ROLE_ID, shape, OTHER), run_dir)
    assert all(not queue for queue in stubs.values())
    for stubber in made:
        stubber.assert_no_pending_responses()
    return answer, made


# --- HeadBucket: the status decides (D5', condition 6) ---------------------------------------


@pytest.mark.parametrize(
    ("configure", "outcome"),
    [
        (head(BucketRegion="eu-west-1"), True),
        (head_status(404), False),
        (head(), ("bucket", "bucket-region")),
        (head(BucketRegion="eu-central-1"), ("bucket", "bucket-region")),
        (head_status(403), ("bucket", "bucket-forbidden")),
        (head_status(400), ("bucket", "bucket-forbidden")),
        (head_status(301), ("bucket", "bucket-forbidden")),
        (head_status(500), ("bucket", "service-error")),
        # impl-rv Z1.11.7b r2, 1: a 5xx with the code AccessDenied is no refusal
        (head_status(503, "AccessDenied"), ("bucket", "service-error")),
    ],
)
def test_the_probe_decides_by_the_status(
    monkeypatch: pytest.MonkeyPatch,
    run_dir: Path,
    configure: Configure,
    outcome: bool | tuple[str, str],
) -> None:
    stubs = {"sts": [caller("infra-bootstrap")], "s3": [configure]}
    answer, _ = go(monkeypatch, run_dir, stubs, {"op": "bucket"}, "plan-writer")
    if isinstance(outcome, bool):
        assert answer.result == BucketResult(exists=outcome)
    else:
        assert pair(answer) == outcome


def test_a_pair_outside_the_table_is_no_answer(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path
) -> None:
    # impl-rv r1, remark 6: no step gives such a pair today; one that did would end the run
    # with exit 1 instead of an answer the parent cannot read.
    def outside(*_args: Any) -> None:
        raise log.LogError("bucket", "access-denied")

    monkeypatch.setattr(log, "operate", outside)
    stub_clients(monkeypatch, {"sts": [caller("infra-bootstrap")], "s3": []})
    req = request(role_profile(None), {"op": "bucket"}, ROLE_ID, "plan-writer", OTHER)
    with pytest.raises(log.LogError) as raised:
        run(req, run_dir)
    assert (raised.value.step, raised.value.kind) == ("bucket", "access-denied")


@pytest.mark.parametrize(
    ("configure", "outcome"),
    [(head_status(404), "bucket-missing"), (head_status(403), "bucket-forbidden")],
)
def test_head_bucket_of_infra_log_writer(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, configure: Configure, outcome: str
) -> None:
    answer, _ = go(monkeypatch, run_dir, {"sts": writer_chain(), "s3": [configure]})
    assert pair(answer) == ("bucket", outcome)


# --- the chain's refusals (D4, condition 20) -------------------------------------------------


@pytest.mark.parametrize(
    ("code", "kind"),
    [
        ("AccessDenied", "role-denied"),
        ("RegionDisabledException", "auth-rejected"),
        ("RegionDisabled", "auth-rejected"),
        ("InvalidClientTokenId", "auth-rejected"),
        ("ExpiredToken", "credentials-expired"),
        ("Throttling", "throttled"),
        ("MalformedPolicyDocument", "service-error"),
    ],
)
@pytest.mark.parametrize(
    ("shape", "links"),
    [
        ("writer", [refuse]),
        ("plan-writer", [refuse]),
        ("plan-writer", [lambda code: assume(OTHER, "infra-plan"), refuse]),
    ],
)
def test_each_link_of_the_chain_refused(
    monkeypatch: pytest.MonkeyPatch,
    run_dir: Path,
    code: str,
    kind: str,
    shape: str,
    links: list[Any],
) -> None:
    first = caller("infra-plan" if shape == "writer" else "infra-bootstrap")
    stubs = {"sts": [first, *(link(code) for link in links)], "s3": []}
    answer, _ = go(monkeypatch, run_dir, stubs, LIST, shape)
    assert pair(answer) == ("chain", kind)


# --- create: PutObject's parameters and the closed classification (D10', conditions 8, 9) -----

CREATE = {"op": "create", "key": KEY}
PUT = {
    **OWNER,
    "Key": KEY,
    "Body": ANY,
    "IfNoneMatch": "*",
    "ChecksumAlgorithm": "SHA256",
    "ContentType": "application/json",
}


def after_head(configure: Configure) -> dict[str, list[Configure]]:
    """The writer chain, HeadBucket in the backend's region, then ``configure``."""

    def both(s: Stubber) -> None:
        head(BucketRegion="eu-west-1")(s)
        configure(s)

    return {"sts": writer_chain(), "s3": [both]}


def put_error(code: str, status: int) -> Configure:
    return lambda s: s.add_client_error("put_object", code, "", status, expected_params=PUT)


def create(monkeypatch: pytest.MonkeyPatch, run_dir: Path, configure: Configure) -> LogAnswer:
    (run_dir / "body.bin").write_bytes(b'{"entry": 1}')
    return go(monkeypatch, run_dir, after_head(configure), CREATE)[0]


def test_put_object_carries_the_condition_and_the_owner(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path
) -> None:
    answer = create(
        monkeypatch, run_dir, lambda s: s.add_response("put_object", {"VersionId": "v1"}, PUT)
    )
    assert answer.result == CreateResult(outcome="created")


@pytest.mark.parametrize(
    ("code", "status", "result"),
    [
        ("PreconditionFailed", 412, CreateResult(outcome="exists")),
        ("ConditionalRequestConflict", 409, CreateResult(outcome="unknown", cause="conflict")),
        ("InternalError", 500, CreateResult(outcome="unknown", cause="service-error")),
        ("SlowDown", 503, CreateResult(outcome="unknown", cause="service-error")),
        ("SomethingNew", 400, CreateResult(outcome="unknown", cause="service-error")),
        ("AccessDenied", 500, CreateResult(outcome="unknown", cause="service-error")),
    ],
)
def test_the_final_error_of_a_put_classified(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, code: str, status: int, result: CreateResult
) -> None:
    # The Stubber does not retry: this is the error that remains after botocore's retries.
    assert create(monkeypatch, run_dir, put_error(code, status)).result == result


@pytest.mark.parametrize(("code", "kind"), sorted(log._WRITE_REFUSED.items()))
def test_a_refused_put_wrote_nothing(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, code: str, kind: str
) -> None:
    status = 404 if code == "NoSuchBucket" else 403
    assert pair(create(monkeypatch, run_dir, put_error(code, status))) == ("write", kind)


def test_body_bin_of_exactly_the_limit_is_written(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path
) -> None:
    # Condition 4: the limit of body.bin, the only path of a write.
    (run_dir / "body.bin").write_bytes(b"x" * MAX_ENTRY_BYTES)
    put = after_head(lambda s: s.add_response("put_object", {}, PUT))
    assert go(monkeypatch, run_dir, put, CREATE)[0].result == CreateResult(outcome="created")


def test_body_bin_over_the_limit_ends_the_run_before_put_object(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path
) -> None:
    (run_dir / "body.bin").write_bytes(b"x" * (MAX_ENTRY_BYTES + 1))
    # No PutObject in the queue: a call would fail the Stubber with another error.
    made = stub_clients(monkeypatch, after_head(lambda s: None))
    with pytest.raises(ValueError, match=r"body\.bin is over"):
        run(request(role_profile(None), CREATE, ROLE_ID, "writer", OTHER), run_dir)
    for stubber in made:
        stubber.assert_no_pending_responses()


# --- list: markers, IsTruncated and data from the cloud (D16, conditions 14, 15, 17, 22) -----

VERSION = "3/L4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY+MTRCxf3vjVBH40Nr8X8gdRQBpUMLUo"


def version(key: str, version_id: str = VERSION) -> dict[str, Any]:
    when = datetime.datetime(2026, 12, 3, tzinfo=datetime.UTC)
    return {"Key": key, "VersionId": version_id, "IsLatest": True, "LastModified": when}


def listed(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, page: dict[str, Any], **op: Any
) -> LogAnswer:
    params = {**OWNER, "Prefix": "acme/shop/", "MaxKeys": 1000}
    params.update({k: v for k, v in op.items() if k in ("KeyMarker", "VersionIdMarker")})
    markers = {"key_marker": op.get("KeyMarker"), "version_id_marker": op.get("VersionIdMarker")}
    operation = {**LIST, **{k: v for k, v in markers.items() if v is not None}}
    stubs = after_head(lambda s: s.add_response("list_object_versions", page, params))
    return go(monkeypatch, run_dir, stubs, operation)[0]


def test_markers_go_to_s3_and_a_control_character_comes_back(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path
) -> None:
    # Condition 22: botocore asks for EncodingType=url and decodes the keys.
    page = {"IsTruncated": False, "EncodingType": "url", "Versions": [version("acme/x%01y")]}
    answer = listed(monkeypatch, run_dir, page, KeyMarker="acme/a b", VersionIdMarker=VERSION)
    assert answer.result == ListResult(file="listing.json", versions=1)
    entries = LISTING.validate_json((run_dir / "listing.json").read_bytes())
    assert [(e.key, e.version_id) for e in entries] == [("acme/x\x01y", VERSION)]


@pytest.mark.parametrize(
    "page",
    [
        {"IsTruncated": True, "NextKeyMarker": KEY},
        {"IsTruncated": True, "NextVersionIdMarker": VERSION},
        {"IsTruncated": True},
        {"Versions": [version(KEY)]},
        {"IsTruncated": False, "Versions": [version(KEY, "null")]},
        {"IsTruncated": False, "Versions": [version(KEY, "a b")]},
    ],
)
def test_a_listing_that_cannot_be_trusted_is_bad_data(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, page: dict[str, Any]
) -> None:
    assert pair(listed(monkeypatch, run_dir, page)) == ("list", "bad-data")
    assert not (run_dir / "listing.json").exists()


@pytest.mark.parametrize(
    ("code", "status", "kind"),
    [("SlowDown", 503, "throttled"), ("AccessDenied", 403, "access-denied")],
)
def test_a_refused_listing(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, code: str, status: int, kind: str
) -> None:
    stubs = after_head(lambda s: s.add_client_error("list_object_versions", code, "", status))
    assert pair(go(monkeypatch, run_dir, stubs)[0]) == ("list", kind)


def test_listing_json_is_never_overwritten(monkeypatch: pytest.MonkeyPatch, run_dir: Path) -> None:
    # Condition 10: result files are created with O_EXCL.
    (run_dir / "listing.json").write_bytes(b"earlier")
    page = {"IsTruncated": False, "Versions": [version(KEY)]}
    params = {**OWNER, "Prefix": "acme/shop/", "MaxKeys": 1000}
    stub_clients(
        monkeypatch, after_head(lambda s: s.add_response("list_object_versions", page, params))
    )
    with pytest.raises(FileExistsError):
        run(request(role_profile(None), LIST, ROLE_ID, "writer", OTHER), run_dir)
    assert (run_dir / "listing.json").read_bytes() == b"earlier"


# --- read: statuses of an item, the stream limit (conditions 13, 18) ------------------------


class _Unread(io.BytesIO):
    def read(self, size: int | None = -1) -> bytes:
        raise AssertionError("the body of a too large entry is never read")


def read_one(monkeypatch: pytest.MonkeyPatch, run_dir: Path, configure: Configure) -> LogAnswer:
    operation = {"op": "read", "items": [{"key": KEY, "version_id": VERSION}]}
    return go(monkeypatch, run_dir, after_head(configure), operation)[0]


GET = {**OWNER, "Key": KEY, "VersionId": VERSION}


@pytest.mark.parametrize(
    ("status", "headers", "result"),
    [
        (405, {}, "deleted"),
        (404, {"x-amz-delete-marker": "true"}, "deleted"),
        (404, {}, "missing"),
    ],
)
def test_a_version_that_cannot_be_read_has_its_status(
    monkeypatch: pytest.MonkeyPatch,
    run_dir: Path,
    status: int,
    headers: dict[str, str],
    result: str,
) -> None:
    meta = {"HTTPHeaders": headers}
    answer = read_one(
        monkeypatch,
        run_dir,
        lambda s: s.add_client_error("get_object", "x", "", status, None, GET, meta),
    )
    assert answer.result == ReadResult(items=(ReadResultItem(status=result),))


def test_a_too_large_entry_is_not_read(monkeypatch: pytest.MonkeyPatch, run_dir: Path) -> None:
    size = MAX_ENTRY_BYTES + 1
    got = {"Body": StreamingBody(_Unread(), size), "ContentLength": size}
    answer = read_one(monkeypatch, run_dir, lambda s: s.add_response("get_object", got, GET))
    assert answer.result == ReadResult(items=(ReadResultItem(status="too-large"),))
    assert list(run_dir.iterdir()) == []


@pytest.mark.parametrize("length", [None, 2])
def test_a_stream_over_the_limit_is_too_large_whatever_its_length_says(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, length: Any
) -> None:
    # Condition 13: without ContentLength, or with one below the body, the stream decides
    # (botocore itself passes None for a response without the header).
    data = b"x" * (MAX_ENTRY_BYTES + 1)
    got: dict[str, Any] = {"Body": StreamingBody(io.BytesIO(data), length)}
    if length is not None:
        got["ContentLength"] = length
    answer = read_one(monkeypatch, run_dir, lambda s: s.add_response("get_object", got, GET))
    assert answer.result == ReadResult(items=(ReadResultItem(status="too-large"),))
    assert list(run_dir.iterdir()) == []


class _Short(io.BytesIO):
    """A stream that gives less than it was asked for before its end."""

    def read(self, size: int | None = -1) -> bytes:
        return super().read(3 if size is None or size < 0 else min(size, 3))


def _summed(data: bytes, expected: bytes) -> StreamingChecksumBody:
    digest = base64.b64encode(hashlib.sha256(expected).digest()).decode()
    return StreamingChecksumBody(io.BytesIO(data), len(data), Sha256Checksum(), digest)


ENTRY = b'{"entry":1}\n'


@pytest.mark.parametrize(
    "body",
    [
        StreamingBody(io.BytesIO(ENTRY[:5]), len(ENTRY)),  # ends before ContentLength
        StreamingBody(io.BytesIO(b""), len(ENTRY)),  # fails at the first read (FP6)
        _summed(ENTRY, b"other"),
        _summed(b"", b"other"),
        StreamingBody(_Short(ENTRY), len(ENTRY)),  # not at its end after the first read
    ],
    ids=["short", "empty", "checksum", "checksum-of-empty", "more-data"],
)
def test_a_body_that_fails_its_length_or_checksum_is_bad_data(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, body: StreamingBody
) -> None:
    # impl-rv Z1.11.7b r1, 4: never the bytes of a damaged answer as another entry.
    got = {"Body": body, "ContentLength": len(ENTRY)}
    answer = read_one(monkeypatch, run_dir, lambda s: s.add_response("get_object", got, GET))
    assert pair(answer) == ("read", "bad-data")
    assert list(run_dir.iterdir()) == []


@pytest.mark.parametrize(
    "data", [ENTRY, b"", b"x" * MAX_ENTRY_BYTES], ids=["entry", "empty", "max"]
)
def test_a_body_with_its_length_and_checksum_is_read(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, data: bytes
) -> None:
    got = {"Body": _summed(data, data), "ContentLength": len(data)}
    answer = read_one(monkeypatch, run_dir, lambda s: s.add_response("get_object", got, GET))
    assert answer.result == ReadResult(items=(ReadResultItem(status="ok", file="read-000.bin"),))
    assert (run_dir / "read-000.bin").read_bytes() == data


UNTIL = datetime.datetime(2027, 12, 16, 10, tzinfo=datetime.UTC)


def with_headers(**headers: Any) -> Configure:
    got = {"Body": StreamingBody(io.BytesIO(ENTRY), len(ENTRY)), "ContentLength": len(ENTRY)}
    return lambda s: s.add_response("get_object", got | headers, GET)


@pytest.mark.parametrize(
    ("headers", "facts"),
    [
        (
            {"ObjectLockMode": "GOVERNANCE", "ObjectLockRetainUntilDate": UNTIL},
            {"lock_mode": "GOVERNANCE", "retain_until": UNTIL},
        ),
        ({"ObjectLockEventHold": "ON"}, {"event_hold": True}),
        ({"ObjectLockEventHold": "OFF"}, {}),
        ({"ObjectLockLegalHoldStatus": "ON"}, {}),  # never a fact: the role cannot read it
        ({}, {}),
    ],
)
def test_an_entry_is_read_with_its_retention(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, headers: dict[str, Any], facts: dict[str, Any]
) -> None:
    answer = read_one(monkeypatch, run_dir, with_headers(**headers))
    item = ReadResultItem(status="ok", file="read-000.bin", **facts)
    assert answer.result == ReadResult(items=(item,))


@pytest.mark.parametrize(
    "headers",
    [
        {"ObjectLockMode": "FOREVER"},
        {"ObjectLockEventHold": "on"},
        {"ObjectLockRetainUntilDate": UNTIL.replace(tzinfo=None)},
    ],
)
def test_a_retention_outside_the_format_is_bad_data(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, headers: dict[str, Any]
) -> None:
    answer = read_one(monkeypatch, run_dir, with_headers(**headers))
    assert pair(answer) == ("read", "bad-data")
    assert list(run_dir.iterdir()) == []


# --- lock: the bucket's Object Lock configuration (plan Z1.11.7h, D1) ---------------------------


def lock_answer(configuration: dict[str, Any] | None) -> Configure:
    got = {} if configuration is None else {"ObjectLockConfiguration": configuration}
    return lambda s: s.add_response("get_object_lock_configuration", got, OWNER)


def lock_error(code: str, status: int) -> Configure:
    return lambda s: s.add_client_error(
        "get_object_lock_configuration", code, "", status, expected_params=OWNER
    )


def retention(**rule: Any) -> dict[str, Any]:
    return {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": rule}}


NONE = LockResult(enabled=False)
BARE = LockResult(enabled=True)


@pytest.mark.parametrize(
    ("configure", "outcome"),
    [
        (
            lock_answer(retention(Mode="COMPLIANCE", Days=0, Years=1)),
            LockResult(enabled=True, mode="COMPLIANCE", years=1),
        ),
        (
            lock_answer(retention(Mode="GOVERNANCE", Days=30)),
            LockResult(enabled=True, mode="GOVERNANCE", days=30),
        ),
        (
            lock_answer(retention(Mode="GOVERNANCE", Days=1, DefaultEventHold={"Days": 1})),
            LockResult(enabled=True, mode="GOVERNANCE", days=1, event_hold=True),
        ),
        (lock_answer(retention(DefaultEventHold={})), LockResult(enabled=True, event_hold=True)),
        (
            lock_answer(retention(Mode="GOVERNANCE", Days=0, Years=0)),
            LockResult(enabled=True, mode="GOVERNANCE"),
        ),
        (lock_answer({"ObjectLockEnabled": "Enabled"}), BARE),
        (lock_answer({"ObjectLockEnabled": "Enabled", "Rule": {}}), BARE),
        (lock_answer({}), NONE),
        (lock_answer(None), NONE),
        (lock_error("ObjectLockConfigurationNotFoundError", 404), NONE),
        (lock_error("ObjectLockConfigurationNotFound", 404), NONE),
        # Condition 2: a code that only contains a known one, and a known one with a 5xx.
        (lock_error("ObjectLockConfigurationNotFoundErrorX", 404), "service-error"),
        (lock_error("ObjectLockConfigurationNotFoundError", 500), "service-error"),
        (lock_error("NoSuchBucket", 404), "service-error"),
        (lock_error("AccessDenied", 403), "access-denied"),
        (lock_error("SlowDown", 503), "throttled"),
        (lock_answer({"ObjectLockEnabled": "Disabled"}), "bad-data"),
        (lock_answer(retention(Mode="FOREVER", Days=1)), "bad-data"),
        (lock_answer(retention(Mode="GOVERNANCE", Days=-1)), "bad-data"),
        (lock_answer(retention(Mode="GOVERNANCE", Days=36_501)), "bad-data"),
        (lock_answer(retention(Mode="GOVERNANCE", Days=1, Years=1)), "bad-data"),
    ],
    ids=[str(index) for index in range(21)],
)
def test_the_object_lock_configuration(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, configure: Configure, outcome: LockResult | str
) -> None:
    answer, _ = go(monkeypatch, run_dir, after_head(configure), {"op": "lock"})
    if isinstance(outcome, str):
        assert pair(answer) == ("lock", outcome)
    else:
        assert answer.result == outcome


def test_a_missing_bucket_is_no_bucket_without_object_lock(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path
) -> None:
    # Condition 16: HeadBucket comes first, and then nothing is asked about the lock.
    stubs = {"sts": writer_chain(), "s3": [head_status(404)]}
    assert pair(go(monkeypatch, run_dir, stubs, {"op": "lock"})[0]) == ("bucket", "bucket-missing")


def test_a_read_file_is_never_overwritten(monkeypatch: pytest.MonkeyPatch, run_dir: Path) -> None:
    # Condition 10: result files are created with O_EXCL.
    (run_dir / "read-000.bin").write_bytes(b"earlier")
    got = {"Body": StreamingBody(io.BytesIO(b"{}"), 2), "ContentLength": 2}
    operation = {"op": "read", "items": [{"key": KEY, "version_id": VERSION}]}
    stub_clients(monkeypatch, after_head(lambda s: s.add_response("get_object", got, GET)))
    with pytest.raises(FileExistsError):
        run(request(role_profile(None), operation, ROLE_ID, "writer", OTHER), run_dir)
    assert (run_dir / "read-000.bin").read_bytes() == b"earlier"


@pytest.mark.parametrize(
    ("code", "status", "kind"),
    [("SlowDown", 503, "throttled"), ("AccessDenied", 403, "access-denied")],
)
def test_a_refused_read(
    monkeypatch: pytest.MonkeyPatch, run_dir: Path, code: str, status: int, kind: str
) -> None:
    answer = read_one(
        monkeypatch, run_dir, lambda s: s.add_client_error("get_object", code, "", status)
    )
    assert pair(answer) == ("read", kind)
