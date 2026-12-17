"""The log mode of the AWS subprocess: one operation on the decision log (plan Z1.11.7b).

Every run repeats the guard's identity steps on the same generated profile and checks that
the session is still the one the guard checked: the gate of the guard's mode and the same
``RoleId`` (D6). Only then a chain of roles from a closed set (D4): ``writer`` (the stage's
``infra-plan`` assumes ``infra-log-writer`` of the backend account) or ``plan-writer`` (a
human's bootstrap session assumes ``infra-plan`` of ``plan_account``, which assumes
``infra-log-writer``), each link with ``RoleSessionName = infra-<op_id>`` and 900 seconds.
STS runs in the stage's region, S3 in the backend's (D17). ``HeadBucket`` with
``ExpectedBucketOwner`` and the bucket's region comes before any operation on objects (D5').

The only call that changes the cloud is ``PutObject`` with ``If-None-Match: *`` (invariant 2,
ADR-017, ADR-023). Credentials from AssumeRole live only in this process's memory; the
answer carries facts, never keys or the session name (invariant 8). An error is a pair
step x kind from fixed lists (D14), never its text.
"""

import contextlib
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final, Literal

import botocore.exceptions
import pydantic

from infra.adapters.aws.worker import logic
from infra.domain.guard.aws_log_errors import LogErrorKind, LogStep, known_log_pairs
from infra.domain.guard.aws_log_protocol import (
    BODY_FILE,
    LIST_PAGE,
    LIST_RUN_VERSIONS,
    LISTING,
    LISTING_FILE,
    LISTING_MAX_BYTES,
    BucketOp,
    BucketResult,
    CreateOp,
    CreateResult,
    ListingEntry,
    ListOp,
    ListResult,
    LockOp,
    LockResult,
    LogAnswer,
    LogRequest,
    LogTarget,
    ReadOp,
    ReadResult,
    ReadResultItem,
    listing_order,
    read_file,
)
from infra.domain.guard.aws_rules import identity_gate

DURATION_SECONDS: Final = 900
LOG_WRITER: Final = "infra-log-writer"
PLAN_ROLE: Final = "infra-plan"
# Error codes. STS AssumeRole: a refused role is AccessDenied (AssumeRole page); the region
# or the key rejected is RegionDisabled(Exception), InvalidClientTokenId or
# UnrecognizedClientException (as in the guard), never "role-denied" (condition 20).
_ROLE_DENIED: Final = frozenset({"AccessDenied", "AccessDeniedException"})
_REJECTED: Final = frozenset(
    {
        "RegionDisabled",
        "RegionDisabledException",
        "InvalidClientTokenId",
        "UnrecognizedClientException",
    }
)
_EXPIRED: Final = frozenset({"ExpiredToken", "ExpiredTokenException", "TokenRefreshRequired"})
_DENIED: Final = frozenset({"AccessDenied", "AllAccessDisabled"})
_OBJECT_STEPS: Final = frozenset({"list", "read", "lock"})
# GetObjectLockConfiguration of a bucket without Object Lock: the API page names no error; both
# codes are from the Terraform AWS provider (internal/service/s3/errors.go, read 2026-12-16).
# Compared whole: any other code is an error, never "no configuration" (plan Z1.11.7h, D1).
_NO_LOCK: Final = frozenset(
    {"ObjectLockConfigurationNotFoundError", "ObjectLockConfigurationNotFound"}
)
_THROTTLED: Final = frozenset(
    {
        "Throttling",
        "ThrottlingException",
        "SlowDown",
        "RequestLimitExceeded",
        "TooManyRequestsException",
    }
)
# PutObject (D10', condition 8): the closed list of 4xx codes after which S3 certainly stored
# nothing; 412 is "exists", and 409, 5xx (SlowDown 503 too) and any other code are "unknown".
_WRITE_REFUSED: Final[dict[str, LogErrorKind]] = {
    "AccessDenied": "access-denied",
    "AllAccessDisabled": "access-denied",
    "ExpiredToken": "credentials-expired",
    "TokenRefreshRequired": "credentials-expired",
    "BadDigest": "service-error",
    "EntityTooLarge": "service-error",
    "InvalidArgument": "service-error",
    "InvalidDigest": "service-error",
    "InvalidRequest": "service-error",
    "NoSuchBucket": "service-error",
}
# Failures of the startup session's own source when botocore refreshes it in a later step.
_SOURCE_KINDS: Final = frozenset(
    {"sso-token-missing", "sso-token-rejected", "process-failed", "process-timeout"}
)
Result = BucketResult | ListResult | ReadResult | LockResult | CreateResult


class LogError(Exception):
    """A failure of one step of the log mode as its pair (D14)."""

    def __init__(self, step: LogStep, kind: LogErrorKind) -> None:
        super().__init__(step, kind)
        self.step: LogStep = step
        self.kind: LogErrorKind = kind


def status_of(error: botocore.exceptions.ClientError) -> int:
    status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return status if isinstance(status, int) else 0


def classify(error: Exception, step: LogStep) -> LogErrorKind | None:
    """The kind of an exception in a step of the log; ``None`` ends the subprocess (exit 1)."""
    if not isinstance(error, botocore.exceptions.ClientError):
        kind = logic.classify(error, "caller")
        if kind in _SOURCE_KINDS:
            raise logic.StepError("credentials", kind) from None
        return kind
    code = str(error.response.get("Error", {}).get("Code", ""))
    if code in _EXPIRED:
        return "credentials-expired"
    if code in _THROTTLED:
        return "throttled"
    if step == "chain":
        if code in _ROLE_DENIED:
            return "role-denied"
        if code in _REJECTED:
            return "auth-rejected"
    elif step in _OBJECT_STEPS and code in _DENIED:
        return "access-denied"  # HeadBucket has bucket-forbidden; here only a 5xx is left
    return "service-error"


@contextlib.contextmanager
def _step(step: LogStep) -> Iterator[None]:
    try:
        yield
    except LogError, logic.StepError:
        raise
    except logic.WorkerError as error:
        raise logic.StepError("credentials", error.kind) from None
    except Exception as error:
        kind = classify(error, step)
        if kind is None:
            raise
        raise LogError(step, kind) from None


def role_arn(target: LogTarget, account: str, name: str) -> str:
    return f"arn:{target.partition}:iam::{account}:role/{name}"


def _keys(answer: dict[str, Any]) -> dict[str, str]:
    credentials = answer.get("Credentials")
    if not isinstance(credentials, dict):
        raise LogError("chain", "bad-data")
    names = {
        "aws_access_key_id": "AccessKeyId",
        "aws_secret_access_key": "SecretAccessKey",
        "aws_session_token": "SessionToken",
    }
    keys = {arg: credentials.get(field) for arg, field in names.items()}
    if not all(isinstance(value, str) and value for value in keys.values()):
        raise LogError("chain", "bad-data")
    return {arg: str(value) for arg, value in keys.items()}


def chain(session: Any, request: LogRequest) -> Any:
    """AssumeRole along the request's shape (D4); the S3 client of infra-log-writer."""
    target = request.target
    links = [(target.plan_account, PLAN_ROLE)] if target.plan_account is not None else []
    links.append((target.backend_account, LOG_WRITER))
    keys: dict[str, str] = {}
    with _step("chain"):
        for account, name in links:
            sts = session.create_client("sts", region_name=request.identity.region, **keys)
            keys = _keys(
                sts.assume_role(
                    RoleArn=role_arn(target, account, name),
                    RoleSessionName=f"infra-{target.op_id}",
                    DurationSeconds=DURATION_SECONDS,
                )
            )
        return session.create_client("s3", region_name=target.backend_region, **keys)


def head_bucket(s3: Any, target: LogTarget) -> bool:
    """Whether the bucket exists in the backend's region (D5'): only HTTP 404 is ``False``;
    another region or none is ``bucket-region``; any other status is an error."""
    with _step("bucket"):
        try:
            answer = s3.head_bucket(
                Bucket=target.bucket, ExpectedBucketOwner=target.backend_account
            )
        except botocore.exceptions.ClientError as error:
            status = status_of(error)
            if status == 404:
                return False
            if status < 500:  # a server error stays service-error or throttled
                raise LogError("bucket", "bucket-forbidden") from None
            raise
    if answer.get("BucketRegion") != target.backend_region:
        raise LogError("bucket", "bucket-region")
    return True


def read_limited(path: Path, limit: int) -> bytes:
    """The parent's body.bin, at most ``limit`` bytes; a longer one ends the run (exit 1)."""
    with path.open("rb") as file:
        data = file.read(limit + 1)
    if len(data) > limit:
        msg = "body.bin is over the entry limit"
        raise ValueError(msg)
    return data


def create(s3: Any, request: LogRequest, op: CreateOp, directory: Path) -> CreateResult:
    """``PutObject`` with ``If-None-Match: *`` (D10', D12), the only write of the tool."""
    target = request.target
    body = read_limited(directory / BODY_FILE, request.max_entry_bytes)
    try:
        s3.put_object(
            Bucket=target.bucket,
            Key=op.key,
            Body=body,
            IfNoneMatch="*",
            ExpectedBucketOwner=target.backend_account,
            ChecksumAlgorithm="SHA256",
            ContentType="application/json",
        )
    except botocore.exceptions.ClientError as error:
        status = status_of(error)
        if status == 412:
            return CreateResult(outcome="exists")
        if status == 409:
            return CreateResult(outcome="unknown", cause="conflict")
        code = str(error.response.get("Error", {}).get("Code", ""))
        if 400 <= status < 500 and code in _WRITE_REFUSED:
            raise LogError("write", _WRITE_REFUSED[code]) from None
        return CreateResult(outcome="unknown", cause="service-error")
    except Exception as error:
        kind = logic.classify(error, "caller")
        if kind == "network" or kind == "tls-verify":
            return CreateResult(outcome="unknown", cause=kind)
        raise  # the parent maps the failed run of a create to UNKNOWN (g)
    return CreateResult(outcome="created")


def _entries(page: dict[str, Any]) -> list[ListingEntry]:
    found = [(item, False) for item in page.get("Versions", [])]
    found += [(item, True) for item in page.get("DeleteMarkers", [])]
    return [
        ListingEntry(
            key=item.get("Key"),
            version_id=item.get("VersionId"),
            is_latest=item.get("IsLatest"),
            delete_marker=marker,
            last_modified=item.get("LastModified"),
        )
        for item, marker in found
    ]


def list_versions(s3: Any, target: LogTarget, op: ListOp, directory: Path) -> ListResult:
    """At most ``LIST_RUN_VERSIONS`` versions from the markers on, into listing.json (D16).

    The listing ends only on ``IsTruncated`` false (condition 14); otherwise the answer
    carries S3's own next markers of the last page, never ones made from the last entry
    (condition 15). ``MaxKeys`` keeps the run within its limit."""
    entries: list[ListingEntry] = []
    markers = {"KeyMarker": op.key_marker, "VersionIdMarker": op.version_id_marker}
    with _step("list"):
        try:
            while True:
                page = s3.list_object_versions(
                    Bucket=target.bucket,
                    ExpectedBucketOwner=target.backend_account,
                    Prefix=op.prefix,
                    MaxKeys=min(LIST_PAGE, LIST_RUN_VERSIONS - len(entries)),
                    **{name: value for name, value in markers.items() if value is not None},
                )
                entries += _entries(page)
                truncated = page.get("IsTruncated")
                if truncated is False:
                    markers = {}
                    break
                markers = {
                    "KeyMarker": page.get("NextKeyMarker"),
                    "VersionIdMarker": page.get("NextVersionIdMarker"),
                }
                # Truncated without both markers: continuing by key alone would skip the
                # key's other versions (condition 14).
                if truncated is not True or not all(markers.values()):
                    raise LogError("list", "bad-data")
                if len(entries) >= LIST_RUN_VERSIONS:
                    break
            result = ListResult(
                file=LISTING_FILE,
                versions=len(entries),
                next_key_marker=markers.get("KeyMarker"),
                next_version_id_marker=markers.get("VersionIdMarker"),
            )
        except pydantic.ValidationError:
            raise LogError("list", "bad-data") from None
    data = LISTING.dump_json(tuple(sorted(entries, key=listing_order)))
    if len(data) > LISTING_MAX_BYTES:  # never for valid entries (condition 16)
        raise LogError("list", "bad-data")
    with (directory / LISTING_FILE).open("xb") as file:
        file.write(data)
    return result


def _gone(error: botocore.exceptions.ClientError) -> Literal["deleted", "missing"] | None:
    """The status of a version that cannot be read (condition 18): S3 answers 405 for the
    version id of a delete marker and 404 with x-amz-delete-marker for a current one."""
    status = status_of(error)
    headers = error.response.get("ResponseMetadata", {}).get("HTTPHeaders", {})
    if status == 405 or (status == 404 and headers.get("x-amz-delete-marker") == "true"):
        return "deleted"
    return "missing" if status == 404 else None


def _read_body(body: Any, limit: int) -> bytes:
    """At most ``limit`` + 1 bytes of the stream. Within the limit the stream must be at its
    end: botocore checks the length and the checksum only on a read that gives nothing (plan
    Z1.11.7f, D1 b), so a damaged answer is ``bad-data``, never the bytes of an entry."""
    try:
        data: bytes = body.read(limit + 1)
        rest = body.read(1) if len(data) <= limit else b""
    except (
        botocore.exceptions.FlexibleChecksumError,
        botocore.exceptions.IncompleteReadError,
    ):
        raise LogError("read", "bad-data") from None
    if rest:
        raise LogError("read", "bad-data")
    return data


def _read_item(answer: dict[str, Any], file: str) -> ReadResultItem:
    """An item read, with the retention of the object's headers."""
    hold = answer.get("ObjectLockEventHold")
    if hold not in (None, "ON", "OFF"):
        raise LogError("read", "bad-data")
    try:
        return ReadResultItem(
            status="ok",
            file=file,
            lock_mode=answer.get("ObjectLockMode"),
            retain_until=answer.get("ObjectLockRetainUntilDate"),
            event_hold=hold == "ON",
        )
    except pydantic.ValidationError:
        raise LogError("read", "bad-data") from None


def lock(s3: Any, target: LogTarget) -> LockResult:
    """The facts of the bucket's Object Lock configuration (plan Z1.11.7h, D1). S3 and moto
    may give 0 for the unit that is not used."""
    with _step("lock"):
        try:
            answer = s3.get_object_lock_configuration(
                Bucket=target.bucket, ExpectedBucketOwner=target.backend_account
            )
        except botocore.exceptions.ClientError as error:
            code = error.response.get("Error", {}).get("Code")
            if status_of(error) < 500 and code in _NO_LOCK:
                return LockResult(enabled=False)
            raise
        found = answer.get("ObjectLockConfiguration") or {}
        enabled = found.get("ObjectLockEnabled")
        if enabled is None:
            return LockResult(enabled=False)
        if enabled != "Enabled":
            raise LogError("lock", "bad-data")
        rule = (found.get("Rule") or {}).get("DefaultRetention") or {}
        try:
            return LockResult(
                enabled=True,
                mode=rule.get("Mode"),
                days=rule.get("Days") or None,
                years=rule.get("Years") or None,
                event_hold=rule.get("DefaultEventHold") is not None,
            )
        except pydantic.ValidationError:
            raise LogError("lock", "bad-data") from None


def read(s3: Any, target: LogTarget, op: ReadOp, limit: int, directory: Path) -> ReadResult:
    """Each item of the batch into read-NNN.bin, read as a stream up to ``limit`` + 1 bytes."""
    items: list[ReadResultItem] = []
    for index, item in enumerate(op.items):
        version = {"VersionId": item.version_id} if item.version_id is not None else {}
        with _step("read"):
            try:
                answer = s3.get_object(
                    Bucket=target.bucket,
                    Key=item.key,
                    ExpectedBucketOwner=target.backend_account,
                    **version,
                )
            except botocore.exceptions.ClientError as error:
                status = _gone(error)
                if status is None:
                    raise
                items.append(ReadResultItem(status=status))
                continue
            with contextlib.closing(answer["Body"]) as body:
                length = answer.get("ContentLength")
                too_long = isinstance(length, int) and length > limit
                data = b"" if too_long else _read_body(body, limit)
        if too_long or len(data) > limit:
            items.append(ReadResultItem(status="too-large"))
            continue
        items.append(_read_item(answer, read_file(index)))
        with (directory / read_file(index)).open("xb") as file:
            file.write(data)
    return ReadResult(items=tuple(items))


def operate(session: Any, request: LogRequest, directory: Path) -> Result:
    target = request.target
    op = request.operation
    if isinstance(op, BucketOp):
        # The bootstrap's probe: the human's session, no AssumeRole (D5').
        s3 = session.create_client("s3", region_name=target.backend_region)
        return BucketResult(exists=head_bucket(s3, target))
    s3 = chain(session, request)
    if not head_bucket(s3, target):
        raise LogError("bucket", "bucket-missing")
    if isinstance(op, CreateOp):
        return create(s3, request, op, directory)
    if isinstance(op, ListOp):
        return list_versions(s3, target, op, directory)
    if isinstance(op, LockOp):
        return lock(s3, target)
    return read(s3, target, op, request.max_entry_bytes, directory)


def run_log(
    request: LogRequest,
    directory: Path,
    clock: logic.Clock = logic.utc_now,
    popen: logic.Popen | None = None,
) -> LogAnswer:
    """The log mode's work: identity, gate, chain, bucket, then one operation."""
    found = logic.Identity()
    try:
        caller = logic.identity_steps(request.identity, found, clock, popen)
        if (
            not identity_gate(caller, request.identity)
            or caller.role_id_prefix != request.expected_role_id
        ):
            raise LogError("gate", "identity-mismatch")
        result = operate(found.session, request, directory)
    except (LogError, logic.StepError) as error:
        if isinstance(error, LogError) and (error.step, error.kind) not in known_log_pairs():
            # A pair outside the table is no answer: the run ends with exit 1, its type
            # only (D14).
            raise
        return LogAnswer(
            credentials=found.credentials,
            caller=found.caller,
            error_step=error.step,
            error=error.kind,
        )
    return LogAnswer(credentials=found.credentials, caller=found.caller, result=result)
