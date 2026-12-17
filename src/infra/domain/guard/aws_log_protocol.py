"""Request, answer and result files of the log mode of the AWS subprocess (plan Z1.11.7b).

Types only; ``infra.adapters.aws.protocol`` serializes them. One run of the subprocess does
one operation on the decision log's bucket (D2) after the identity check of the guard (D6)
and a chain of roles from a closed set (D4): ``bucket`` (the bootstrap's probe, D5'),
``list`` (one part of the listing, with continuation markers, D16), ``read`` (a batch of
entries into files, D2, D3', with each entry's retention), ``lock`` (the bucket's Object Lock
configuration, plan Z1.11.7h, D1) or ``create`` (``PutObject`` with ``If-None-Match``, D10').
The answer carries facts only; ``infra.domain.guard.aws_log_lock`` judges them.
Bulk results go to files under fixed names next to the request (D8', D9); the answer on
stdout stays small. The answer and the files are untrusted data (invariant 9): every model
forbids extra fields, and every value from the cloud has an alphabet and a length.
"""

from typing import Annotated, Final, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    model_validator,
)

from infra.domain.digests import Hex16
from infra.domain.guard.aws_log_errors import LogErrorKind, LogStep
from infra.domain.guard.aws_protocol import (
    CallerIdentity,
    CredentialInfo,
    IdentityRequest,
    RoleId,
)
from infra.domain.log.codec import MAX_ENTRY_BYTES
from infra.domain.log.keys import BOOTSTRAP_SEGMENT
from infra.domain.tenancy.ids import AwsAccountId, AwsRegion, aws_partition

# Entries per read run: 16 GetObject of at most MAX_ENTRY_BYTES (1 MiB on disk) take about
# a second; the 120 s limit of a run leaves room for retries of one slow request (D2).
READ_BATCH: Final = 16
# Versions per list run (D16): five pages of 1000, the most S3 gives per request, are a few
# seconds even on a slow link, far below the 120 s limit of a run. A longer chain needs more
# runs, never a refused write; the loop of runs and the total limit are the parent's (g).
LIST_RUN_VERSIONS: Final = 5000
LIST_PAGE: Final = 1000
# The longest retention: "The maximum retention period is 100 years" (object-lock-managing),
# "1 to 36,500 days, or 1 to 100 years" for an event hold (object-lock-configure; both in the
# S3 user guide, read 2026-12-16).
MAX_RETENTION_DAYS: Final = 36_500
MAX_RETENTION_YEARS: Final = 100
LISTING_FILE: Final = "listing.json"
BODY_FILE: Final = "body.bin"
# S3: object keys up to 1024 bytes of UTF-8, so up to 1024 characters.
MAX_KEY: Final = 1024
_READ_FILE: Final = r"^read-[0-9]{3}\.bin$"
# One entry of listing.json at its longest: a key of 1024 control characters (\u0001, six
# bytes each), a version id of 1024 escaped characters (two bytes each), a time with
# microseconds and an offset, the field names and punctuation (test_aws_log_protocol.py).
LISTING_ENTRY_MAX_BYTES: Final = 6 * MAX_KEY + 2 * 1024 + 256
LISTING_MAX_BYTES: Final = 2 + LIST_RUN_VERSIONS * (LISTING_ENTRY_MAX_BYTES + 1)


def read_file(index: int) -> str:
    """The fixed name of the file of item ``index`` of a read run."""
    return f"read-{index:03d}.bin"


def _not_null(value: str) -> str:
    # "null" is the version of an object written before versioning (D3'): outside the
    # Object Lock regime of the log bucket, so never part of the chain.
    if value == "null":
        msg = "must not be 'null' (an object from before versioning)"
        raise ValueError(msg)
    return value


ChainShape = Literal["writer", "plan-writer"]
BucketName = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")]
# The log's own names: identifiers of the format, "_bootstrap", eight digits and ".json"
# (infra.domain.log.keys); no "." segment, so no ".." either. A prefix is the project's
# (two segments) or a chain's; an entry's key is always in a chain. Identifiers have no "_",
# so "_bootstrap" stands only for the chain without an environment (plan Z1.11.7f, D1 d).
_SEGMENT: Final = r"[a-z0-9-]{1,30}"
_PROJECT: Final = rf"{_SEGMENT}/{_SEGMENT}/"
_CHAIN: Final = rf"(?:{BOOTSTRAP_SEGMENT}|{_SEGMENT}/{_SEGMENT})/"
LogPrefix = Annotated[str, Field(pattern=rf"^{_PROJECT}(?:{_CHAIN})?$")]
LogKey = Annotated[str, Field(pattern=rf"^{_PROJECT}{_CHAIN}[0-9]{{8}}\.json$")]
# Any key S3 gives in a listing (foreign names included; the parent parses them with
# parse_object_key and cleans them with sanitize_text), and the key markers (condition 15).
ForeignKey = Annotated[str, Field(min_length=1, max_length=MAX_KEY)]
# S3: "Unicode, UTF-8 encoded, URL-ready, opaque strings that are no more than 1,024 bytes"
# (versioning-workflows, read 2026-12-03); taken as printable ASCII without a space, which
# holds the UUIDs of moto and the forms of S3 ("3/L4kq...+rmSp", condition 17).
VersionId = Annotated[str, Field(pattern=r"^[!-~]{1,1024}$"), AfterValidator(_not_null)]
ReadFileName = Annotated[str, Field(pattern=_READ_FILE)]
LockMode = Literal["GOVERNANCE", "COMPLIANCE"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class LogTarget(_Model):
    bucket: BucketName
    backend_account: AwsAccountId  # ExpectedBucketOwner and the account of infra-log-writer
    backend_region: AwsRegion  # the S3 client's region and the expected BucketRegion
    partition: str = Field(pattern=r"^aws(-[a-z]+)*$")
    shape: ChainShape
    plan_account: AwsAccountId | None = None  # exactly with "plan-writer"
    op_id: Hex16  # RoleSessionName = infra-<op_id> in every link

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.shape == "plan-writer") != (self.plan_account is not None):
            msg = "plan_account is given exactly for the plan-writer chain"
            raise ValueError(msg)
        if aws_partition(self.backend_region) != self.partition:
            msg = "backend_region must be a region of the partition"
            raise ValueError(msg)
        return self


class BucketOp(_Model):
    op: Literal["bucket"]


class ListOp(_Model):
    op: Literal["list"]
    prefix: LogPrefix
    key_marker: ForeignKey | None = None
    version_id_marker: VersionId | None = None

    @model_validator(mode="after")
    def _markers(self) -> Self:
        if self.version_id_marker is not None and self.key_marker is None:
            msg = "version_id_marker needs key_marker"
            raise ValueError(msg)
        return self


class ReadItem(_Model):
    key: LogKey
    version_id: VersionId | None = None  # None: the current version


class ReadOp(_Model):
    op: Literal["read"]
    items: tuple[ReadItem, ...] = Field(min_length=1, max_length=READ_BATCH)


class CreateOp(_Model):
    op: Literal["create"]
    key: LogKey  # the content is body.bin next to the request


class LockOp(_Model):
    op: Literal["lock"]


Operation = Annotated[BucketOp | ListOp | ReadOp | LockOp | CreateOp, Field(discriminator="op")]


class LogRequest(_Model):
    """What the parent asks; written to request.json in the run's own directory."""

    kind: Literal["log"]
    identity: IdentityRequest  # the guard's request, unchanged (D15)
    expected_role_id: RoleId  # from the guard's facts (D6)
    target: LogTarget
    operation: Operation
    max_entry_bytes: int = Field(gt=0, le=MAX_ENTRY_BYTES)

    @model_validator(mode="after")
    def _pairs(self) -> Self:
        # Condition 5: a shape belongs to one mode of the guard; the probe belongs to the
        # bootstrap; the log role is in the stage's partition.
        mode = {"writer": "plan", "plan-writer": "human-bootstrap"}[self.target.shape]
        if self.identity.mode != mode:
            msg = f"the {self.target.shape} chain needs the mode {mode}"
            raise ValueError(msg)
        if isinstance(self.operation, BucketOp) and self.target.shape != "plan-writer":
            msg = "the bucket probe belongs to the plan-writer chain"
            raise ValueError(msg)
        if self.target.partition != self.identity.stage_partition:
            msg = "the log's partition must be the stage's"
            raise ValueError(msg)
        return self


class BucketResult(_Model):
    # Strict: only a JSON boolean, never "no" or 0, decides between the queue and the bucket
    # (plan Z1.11.7g, condition 11).
    exists: bool = Field(strict=True)


class ListResult(_Model):
    file: Literal["listing.json"]
    versions: int = Field(ge=0, le=LIST_RUN_VERSIONS)
    next_key_marker: ForeignKey | None = None
    next_version_id_marker: VersionId | None = None

    @model_validator(mode="after")
    def _markers(self) -> Self:
        if (self.next_key_marker is None) != (self.next_version_id_marker is None):
            msg = "the next markers go together"
            raise ValueError(msg)
        return self


class ReadResultItem(_Model):
    # "deleted": a delete marker (S3 answers 405 for its version id, 404 with
    # x-amz-delete-marker when it is the current version); "missing": no such key or version.
    status: Literal["ok", "missing", "deleted", "too-large"]
    file: ReadFileName | None = None
    # The entry's own retention as S3 gives it with the object; None: no such header.
    lock_mode: LockMode | None = None
    retain_until: AwareDatetime | None = None
    event_hold: bool = Field(default=False, strict=True)

    @model_validator(mode="after")
    def _file(self) -> Self:
        if (self.status == "ok") != (self.file is not None):
            msg = "a file is given exactly for an item read"
            raise ValueError(msg)
        locked = self.lock_mode is not None or self.retain_until is not None or self.event_hold
        if locked and self.status != "ok":
            msg = "the retention is given only for an item read"
            raise ValueError(msg)
        return self


class ReadResult(_Model):
    items: tuple[ReadResultItem, ...] = Field(min_length=1, max_length=READ_BATCH)

    @model_validator(mode="after")
    def _names(self) -> Self:
        for index, item in enumerate(self.items):
            if item.file is not None and item.file != read_file(index):
                msg = "the file of an item is named after its position"
                raise ValueError(msg)
        return self


class LockResult(_Model):
    """The bucket's Object Lock configuration. ``enabled`` without a mode or a period is a
    bucket whose new objects get no retention; nothing here says that the facts are enough."""

    enabled: bool = Field(strict=True)
    mode: LockMode | None = None
    days: int | None = Field(default=None, strict=True, gt=0, le=MAX_RETENTION_DAYS)
    years: int | None = Field(default=None, strict=True, gt=0, le=MAX_RETENTION_YEARS)
    event_hold: bool = Field(default=False, strict=True)

    @model_validator(mode="after")
    def _rule(self) -> Self:
        if self.days is not None and self.years is not None:
            msg = "the default retention is in days or in years"
            raise ValueError(msg)
        rule = self.mode or self.days or self.years or self.event_hold
        if rule and not self.enabled:
            msg = "a default retention needs Object Lock"
            raise ValueError(msg)
        return self


class CreateResult(_Model):
    outcome: Literal["created", "exists", "unknown"]
    cause: Literal["conflict", "network", "tls-verify", "service-error"] | None = None

    @model_validator(mode="after")
    def _cause(self) -> Self:
        if (self.outcome == "unknown") != (self.cause is not None):
            msg = "a cause is given exactly for an unknown outcome"
            raise ValueError(msg)
        return self


class ListingEntry(_Model):
    """One version or delete marker of listing.json."""

    key: ForeignKey
    version_id: VersionId
    # Strict: "no" or 0 would turn a delete marker into a version to read (Z1.11.7g, r1 note 3).
    is_latest: bool = Field(strict=True)
    delete_marker: bool = Field(strict=True)
    last_modified: AwareDatetime


LISTING: Final = TypeAdapter(tuple[ListingEntry, ...])


def listing_order(entry: ListingEntry) -> tuple[str, float, str]:
    """The order of listing.json (condition 16): key, newest first, version id; it does not
    depend on how S3 splits versions and delete markers into two lists."""
    return (entry.key, -entry.last_modified.timestamp(), entry.version_id)


class LogAnswer(_Model):
    """The answer: a result, or an error as a pair step x kind, never both or neither."""

    credentials: CredentialInfo | None = None
    caller: CallerIdentity | None = None
    result: BucketResult | ListResult | ReadResult | LockResult | CreateResult | None = None
    error_step: LogStep | None = None
    error: LogErrorKind | None = None

    @model_validator(mode="after")
    def _one(self) -> Self:
        if (self.error_step is None) != (self.error is None):
            msg = "error_step and error go together"
            raise ValueError(msg)
        if (self.result is None) == (self.error is None):
            msg = "an answer has a result or an error"
            raise ValueError(msg)
        return self
