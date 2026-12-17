"""The protocol of the subprocess's log mode: models, alphabets, pairs and serialization
(plan Z1.11.7b, D3', D4, D5', D15, D16; conditions 1, 3, 4, 5, 10, 14-17, 19, 21)."""

import datetime
import json
from typing import Any

import pytest
from pydantic import ValidationError

from infra.adapters.aws.protocol import (
    decode_log_answer,
    decode_worker_request,
    encode_log_answer,
    encode_log_request,
    encode_request,
)
from infra.domain.guard.aws_log_protocol import (
    LIST_RUN_VERSIONS,
    LISTING,
    LISTING_ENTRY_MAX_BYTES,
    MAX_RETENTION_DAYS,
    MAX_RETENTION_YEARS,
    READ_BATCH,
    CreateOp,
    CreateResult,
    ListingEntry,
    ListOp,
    ListResult,
    LockResult,
    LogAnswer,
    LogRequest,
    ReadOp,
    ReadResult,
    listing_order,
    read_file,
)
from infra.domain.guard.aws_protocol import IdentityRequest
from infra.domain.log.codec import MAX_ENTRY_BYTES

STAGE = "111122223333"
BACKEND = "444455556666"
GUARD_REQUEST = {
    "region": "eu-west-1",
    "stage_account": STAGE,
    "stage_partition": "aws",
    "expected_sections": {"profiles": {"infra": {"region": "eu-west-1"}}},
}
# Condition 1, D15: the guard's request as origin/main (055a387) encodes it, byte for byte.
GUARD_BYTES = (
    b'{"profile":"infra","region":"eu-west-1","stage_account":"111122223333",'
    b'"stage_partition":"aws","mode":"plan","bootstrap_role_names":[],'
    b'"bootstrap_permission_sets":[],"expected_sections":{"profiles":{"infra":'
    b'{"region":"eu-west-1"}}},"process_timeout_s":30.0}'
)
KEY = "acme/shop/prod/app/00000001.json"
S3_VERSION_ID = "3/L4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY+MTRCxf3vjVBH40Nr8X8gdRQBpUMLUo"


def log_request(
    shape: str = "writer",
    mode: str = "plan",
    operation: dict[str, Any] | None = None,
    **target: Any,
) -> dict[str, Any]:
    return {
        "kind": "log",
        "identity": {**GUARD_REQUEST, "mode": mode},
        "expected_role_id": "AROAEXAMPLEPLAN00001",
        "target": {
            "bucket": "acme-shop-log",
            "backend_account": BACKEND,
            "backend_region": "eu-west-1",
            "partition": "aws",
            "shape": shape,
            "plan_account": STAGE if shape == "plan-writer" else None,
            "op_id": "0123456789abcdef",
            **target,
        },
        "operation": operation or {"op": "create", "key": KEY},
        "max_entry_bytes": MAX_ENTRY_BYTES,
    }


# --- condition 5: pairs of shape and mode ----------------------------------------------------


@pytest.mark.parametrize(
    ("shape", "mode", "operation"),
    [
        ("writer", "plan", {"op": "create", "key": KEY}),
        ("writer", "plan", {"op": "list", "prefix": "acme/shop/"}),
        ("writer", "plan", {"op": "lock"}),
        ("plan-writer", "human-bootstrap", {"op": "lock"}),
        ("plan-writer", "human-bootstrap", {"op": "bucket"}),
        ("plan-writer", "human-bootstrap", {"op": "read", "items": [{"key": KEY}]}),
    ],
)
def test_consistent_pairs_pass(shape: str, mode: str, operation: dict[str, Any]) -> None:
    LogRequest.model_validate(log_request(shape, mode, operation))


@pytest.mark.parametrize(
    "changes",
    [
        {"shape": "writer", "mode": "human-bootstrap"},
        {"shape": "plan-writer", "mode": "plan"},
        {"shape": "writer", "mode": "plan", "operation": {"op": "bucket"}},
        {"shape": "writer", "mode": "plan", "plan_account": STAGE},
        {"shape": "plan-writer", "mode": "human-bootstrap", "plan_account": None},
        {"shape": "writer", "mode": "plan", "partition": "aws-us-gov"},
        {"shape": "writer", "mode": "plan", "backend_region": "us-gov-west-1"},
    ],
)
def test_inconsistent_pairs_are_refused(changes: dict[str, Any]) -> None:
    shape, mode = changes.pop("shape"), changes.pop("mode")
    with pytest.raises(ValidationError):
        LogRequest.model_validate(
            log_request(shape, mode, changes.pop("operation", None), **changes)
        )


def test_a_request_without_kind_log_is_not_a_log_request() -> None:
    with pytest.raises(ValidationError):
        LogRequest.model_validate({**log_request(), "kind": "identity"})


# --- alphabets (conditions 3, 15, 17) --------------------------------------------------------


@pytest.mark.parametrize(
    "version_id",
    ["e5129c7d-c003-4598-8cde-0e1c3fda34ce", S3_VERSION_ID, "a.b_c-d", "x" * 1024],
)
def test_version_ids_of_s3_and_moto_pass(version_id: str) -> None:
    ReadOp.model_validate({"op": "read", "items": [{"key": KEY, "version_id": version_id}]})


@pytest.mark.parametrize("version_id", ["null", "", "a b", "a\x01b", "a\nb", "é", "x" * 1025])
def test_other_version_ids_are_refused(version_id: str) -> None:
    with pytest.raises(ValidationError):
        ReadOp.model_validate({"op": "read", "items": [{"key": KEY, "version_id": version_id}]})


@pytest.mark.parametrize(
    "key",
    [
        "acme/shop/_bootstrap/00000001.json",
        "acme/shop/prod/bootstrap-prod/00000042.json",
    ],
)
def test_log_keys_pass(key: str) -> None:
    ReadOp.model_validate({"op": "read", "items": [{"key": key}]})


@pytest.mark.parametrize(
    "key",
    [
        "acme/shop/prod/app/1.json",
        "acme/shop/../app/00000001.json",
        "acme/shop/prod/app/00000001.json/",
        "/acme/shop/prod/00000001.json",
        "acme/shop/prod/App/00000001.json",
        "acme/shop/prod/app/00000001.json\n",
        "acme/00000001.json",
        "acme/shop/00000001.json",
        "acme/shop/prod/app/extra/00000001.json",
        # _bootstrap only as the third of three segments, nothing else there (Z1.11.7f, D1 d)
        "acme/shop/prod/00000001.json",
        "acme/shop/_other/00000001.json",
        "acme/shop/_bootstrap/app/00000001.json",
        "acme/shop/prod/_bootstrap/00000001.json",
        "_bootstrap/shop/prod/app/00000001.json",
        f"acme/shop/prod/{'a' * 31}/00000001.json",
    ],
)
def test_other_keys_are_refused(key: str) -> None:
    with pytest.raises(ValidationError):
        ReadOp.model_validate({"op": "read", "items": [{"key": key}]})
    with pytest.raises(ValidationError):
        CreateOp.model_validate({"op": "create", "key": key})


@pytest.mark.parametrize("prefix", ["acme/shop/", "acme/shop/_bootstrap/", "acme/shop/prod/app/"])
def test_prefixes_pass(prefix: str) -> None:
    ListOp.model_validate({"op": "list", "prefix": prefix})


@pytest.mark.parametrize(
    "prefix",
    [
        *("acme/", "acme/shop", "acme/shop/prod/app/x/", "acme/../", "acme/shop/prod/"),
        *("acme/_bootstrap/", "acme/shop/_bootstrap/app/", "acme/shop/prod/_bootstrap/"),
    ],
)
def test_other_prefixes_are_refused(prefix: str) -> None:
    with pytest.raises(ValidationError):
        ListOp.model_validate({"op": "list", "prefix": prefix})


def test_key_markers_take_foreign_names() -> None:
    # Condition 15: the same set as the keys of listing.json, not the log's alphabet.
    marker = "acme/shop/notes about the log\x01.txt"
    op = ListOp.model_validate(
        {"op": "list", "prefix": "acme/shop/", "key_marker": marker, "version_id_marker": "v1"}
    )
    assert op.key_marker == marker
    ListResult.model_validate(
        {
            "file": "listing.json",
            "versions": 1,
            "next_key_marker": "k" * 1024,
            "next_version_id_marker": "v",
        }
    )
    with pytest.raises(ValidationError):
        ListOp.model_validate({"op": "list", "prefix": "acme/shop/", "key_marker": "k" * 1025})


def test_a_version_id_marker_needs_a_key_marker() -> None:
    # Condition 14.
    with pytest.raises(ValidationError):
        ListOp.model_validate({"op": "list", "prefix": "acme/shop/", "version_id_marker": "v1"})


def test_next_markers_go_together() -> None:
    with pytest.raises(ValidationError):
        ListResult.model_validate({"file": "listing.json", "versions": 1, "next_key_marker": "k"})


@pytest.mark.parametrize("bucket", ["Acme-log", "a", "-acme", "acme_log", "a" * 64])
def test_bucket_names_outside_s3_rules_are_refused(bucket: str) -> None:
    with pytest.raises(ValidationError):
        LogRequest.model_validate(log_request(bucket=bucket))


# --- limits (condition 4) --------------------------------------------------------------------


def test_read_batch_boundary() -> None:
    items = [{"key": KEY}] * READ_BATCH
    ReadOp.model_validate({"op": "read", "items": items})
    for wrong in ([], [*items, {"key": KEY}]):
        with pytest.raises(ValidationError):
            ReadOp.model_validate({"op": "read", "items": wrong})


def test_list_run_versions_boundary_of_the_result() -> None:
    ListResult.model_validate({"file": "listing.json", "versions": LIST_RUN_VERSIONS})
    with pytest.raises(ValidationError):
        ListResult.model_validate({"file": "listing.json", "versions": LIST_RUN_VERSIONS + 1})


def test_max_entry_bytes_boundary() -> None:
    LogRequest.model_validate({**log_request(), "max_entry_bytes": MAX_ENTRY_BYTES})
    for wrong in (0, MAX_ENTRY_BYTES + 1):
        with pytest.raises(ValidationError):
            LogRequest.model_validate({**log_request(), "max_entry_bytes": wrong})


def test_the_longest_listing_entry_fits_its_limit() -> None:
    # Condition 16: a valid listing never reaches the limit of listing.json.
    entry = ListingEntry(
        key="\x01" * 1024,
        version_id='"' * 1024,
        is_latest=False,
        delete_marker=False,
        last_modified=datetime.datetime(
            9999, 12, 31, 23, 59, 59, 999999, datetime.timezone(datetime.timedelta(hours=-23))
        ),
    )
    assert len(LISTING.dump_json((entry,))) - 2 <= LISTING_ENTRY_MAX_BYTES


def test_the_listing_order_does_not_depend_on_the_answer() -> None:
    def entry(key: str, minute: int, version: str, marker: bool = False) -> ListingEntry:
        when = datetime.datetime(2026, 12, 3, 9, minute, tzinfo=datetime.UTC)
        return ListingEntry(
            key=key, version_id=version, is_latest=False, delete_marker=marker, last_modified=when
        )

    entries = [entry("b", 1, "v1"), entry("a", 1, "v2"), entry("a", 2, "dm", True)]
    ordered = sorted(entries, key=listing_order)
    assert [e.version_id for e in ordered] == ["dm", "v2", "v1"]
    assert sorted(reversed(entries), key=listing_order) == ordered


# --- results (conditions 10, 21) and the answer ---------------------------------------------


def test_read_files_are_named_after_their_position() -> None:
    assert read_file(7) == "read-007.bin"
    ok = {"status": "ok", "file": "read-000.bin"}
    ReadResult.model_validate({"items": [ok, {"status": "missing"}, {"status": "deleted"}]})
    for wrong in (
        [{"status": "ok", "file": "read-001.bin"}],
        [{"status": "ok", "file": "../read-000.bin"}],
        [{"status": "ok", "file": "read-000.bin/x"}],
        [{"status": "ok", "file": "listing.json"}],
        [{"status": "ok"}],
        [{"status": "missing", "file": "read-000.bin"}],
        [{"status": "too-large", "file": "read-000.bin"}],
    ):
        with pytest.raises(ValidationError):
            ReadResult.model_validate({"items": wrong})
    with pytest.raises(ValidationError):
        ListResult.model_validate({"file": "other.json", "versions": 0})


RETAIN = "2027-12-16T10:00:00Z"


def test_the_retention_only_with_an_item_read() -> None:
    ok = {"status": "ok", "file": "read-000.bin"}
    locked = {"lock_mode": "GOVERNANCE", "retain_until": RETAIN, "event_hold": True}
    ReadResult.model_validate_json(json.dumps({"items": [{**ok, **locked}]}))
    for name, value in locked.items():
        ReadResult.model_validate_json(json.dumps({"items": [{**ok, name: value}]}))
        for status in ("missing", "deleted", "too-large"):
            with pytest.raises(ValidationError):
                ReadResult.model_validate_json(
                    json.dumps({"items": [{"status": status, name: value}]})
                )


LOCKED = {"enabled": True, "mode": "COMPLIANCE", "days": 1}


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"days": MAX_RETENTION_DAYS},
        {"days": None, "years": MAX_RETENTION_YEARS},
        {"event_hold": True},
        {"mode": None, "days": None},
    ],
)
def test_facts_of_the_object_lock_configuration_pass(changes: dict[str, Any]) -> None:
    LockResult.model_validate_json(json.dumps(LOCKED | changes))


@pytest.mark.parametrize(
    "changes",
    [
        *({"enabled": value} for value in ("yes", 1, "Enabled", None)),
        *({"event_hold": value} for value in ("yes", 1, "ON")),
        *({"days": value} for value in (0, -1, MAX_RETENTION_DAYS + 1, "1", 1.5)),
        *({"days": None, "years": value} for value in (0, MAX_RETENTION_YEARS + 1)),
        {"years": 1},
        {"mode": "governance"},
        {"enabled": False},
        {"enabled": False, "days": None},
        {"enabled": False, "mode": None, "days": None, "event_hold": True},
        {"legal_hold": True},
    ],
)
def test_other_facts_of_the_configuration_are_a_bad_answer(changes: dict[str, Any]) -> None:
    answer = json.dumps({"result": LOCKED | changes}).encode()
    assert decode_log_answer(answer) == "bad-response"
    assert decode_log_answer(json.dumps({"result": LOCKED}).encode()) != "bad-response"


@pytest.mark.parametrize("value", ["yes", 1, "ON"])
def test_the_event_hold_of_an_entry_is_a_json_boolean(value: Any) -> None:
    item = {"status": "ok", "file": "read-000.bin", "event_hold": value}
    assert decode_log_answer(json.dumps({"result": {"items": [item]}}).encode()) == "bad-response"


def test_a_cause_only_with_an_unknown_outcome() -> None:
    CreateResult(outcome="unknown", cause="conflict")
    CreateResult(outcome="created")
    for outcome, cause in (("unknown", None), ("exists", "network"), ("created", "conflict")):
        with pytest.raises(ValidationError):
            CreateResult.model_validate({"outcome": outcome, "cause": cause})


def test_an_answer_has_a_result_or_a_pair() -> None:
    LogAnswer(result=CreateResult(outcome="created"))
    LogAnswer(error_step="gate", error="identity-mismatch")
    for wrong in (
        {},
        {"result": {"outcome": "created"}, "error_step": "write", "error": "network"},
        {"error_step": "gate"},
        {"error": "network"},
    ):
        with pytest.raises(ValidationError):
            LogAnswer.model_validate(wrong)


# --- serialization (D15, condition 19) -------------------------------------------------------


def test_the_guards_request_is_unchanged_byte_for_byte() -> None:
    request = IdentityRequest.model_validate(GUARD_REQUEST)
    assert encode_request(request) == GUARD_BYTES
    assert decode_worker_request(GUARD_BYTES) == request


def test_a_log_request_round_trips() -> None:
    request = LogRequest.model_validate(log_request())
    assert decode_worker_request(encode_log_request(request)) == request


def test_a_broken_log_request_is_never_read_as_the_guards() -> None:
    broken = {**log_request(), "max_entry_bytes": 0}
    with pytest.raises(ValidationError, match="LogRequest"):
        decode_worker_request(json.dumps(broken).encode())
    # The guard's request with an extra field stays an error of the guard's request.
    with pytest.raises(ValidationError, match="IdentityRequest"):
        decode_worker_request(json.dumps({**GUARD_REQUEST, "kind": "identity"}).encode())
    with pytest.raises(ValidationError, match="IdentityRequest"):
        decode_worker_request(json.dumps({**GUARD_REQUEST, "target": {}}).encode())


def test_the_log_answer_is_decoded_strictly() -> None:
    answer = LogAnswer(result=CreateResult(outcome="created"))
    assert decode_log_answer(encode_log_answer(answer)) == answer
    assert decode_log_answer(b"\xff") == "bad-encoding"
    assert decode_log_answer(b'{"result": {"outcome": "maybe"}}') == "bad-response"
    assert decode_log_answer(b'{"error_step": "write", "error": "role-gone"}') == "bad-response"
