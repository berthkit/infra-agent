"""The entry of the decision log, format ``infra.log/v0`` (ADR-017 as of ADR-037; plan
Z1.11.7a, D4-D9).

A flat union of kinds told apart by ``kind``: ``transition`` (a change of a stage's status)
and ``approval`` (an approval without a change of status, with the whole approval document,
``infra.domain.approval``; plan Z1.8.3a, D2). Producers add kinds and fields before M2.8
without a new ``schema`` (ADR-022); a new kind of approval document changes the format of
the entry too (ADR-037 as of 2026-12-02).

No field of v0 has a default (D1): every field is in the bytes, ``null`` and ``false`` too,
so the meaning of an immutable entry never depends on the defaults of a version of infra.
A field added later may have a default, and that default never changes. No free text
(ADR-017): every value comes from a closed ASCII alphabet. The draft (what a caller fills)
has every field but ``schema``, ``seq``, ``prev_hash`` and ``queued``, which the use case
adds when it appends the entry.
"""

import re
from datetime import UTC, datetime
from typing import Annotated, Final, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    TypeAdapter,
    ValidationError,
    ValidationInfo,
    model_validator,
)

from infra.domain.approval.document import ApprovalDocument, document_hash, raw_document_hash
from infra.domain.digests import Hex16, Sha256Hex
from infra.domain.digests import matching as _matching
from infra.domain.guard.aws_rules import Mfa
from infra.domain.log.keys import SEQ_MAX, SEQ_MIN, ChainRef
from infra.domain.serialization import dumps_json
from infra.domain.stage.state_key import state_key
from infra.domain.stage.status import Status
from infra.domain.tenancy.ids import (
    AWS_PARTITIONS,
    UUID_PATTERN,
    AwsAccountId,
    ClientId,
    EnvId,
    IamRoleName,
    ProjectId,
    StageId,
)

SCHEMA_V0: Final = "infra.log/v0"
SERIAL_MAX: Final = 2**63 - 1
# The validation context key under which the codec gives the hash of the raw document
# object, for a document with fields this version does not know (condition 2).
RAW_DOCUMENT_HASH: Final = "raw_document_hash"
_CODE = re.compile(r"[A-Z]+-[A-Z]+-[0-9]{3}")
_VERSION = re.compile(r"[0-9][0-9A-Za-z.+!_-]{0,31}")
_TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")
_PARTITIONS = "|".join(re.escape(name) for name, _ in AWS_PARTITIONS)
_ROLE_ARN = re.compile(rf"arn:({_PARTITIONS}):iam::([0-9]{{12}}):role/(.+)")
_ROLE_NAME: TypeAdapter[str] = TypeAdapter(IamRoleName)


def _check_time(value: str) -> str:
    found = _TIME.fullmatch(value)
    try:
        if found is None:
            raise ValueError
        year, month, day, hour, minute, second = (int(part) for part in found.groups())
        datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:
        msg = "must be a UTC time YYYY-MM-DDTHH:MM:SSZ"
        raise ValueError(msg) from None
    return value


def _sorted_unique[T: str](value: tuple[T, ...]) -> tuple[T, ...]:
    if list(value) != sorted(set(value)):
        msg = "must be sorted and without repetitions"
        raise ValueError(msg)
    return value


Lineage = Annotated[str, _matching(UUID_PATTERN, "a lowercase UUID")]
PolicyCode = Annotated[str, _matching(_CODE, "a code AREA-NAME-NNN")]
ToolVersion = Annotated[str, _matching(_VERSION, "a version of up to 32 PEP 440 characters")]
Time = Annotated[str, AfterValidator(_check_time)]


class _Model(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
        validate_by_name=True,
        validate_by_alias=True,
    )


class AwsRoleActor(_Model):
    """The IAM role that wrote the entry: never a session name or a person (ADR-017, ADR-048)."""

    kind: Literal["aws-role"]
    account: AwsAccountId
    role_arn: str

    @model_validator(mode="after")
    def _role_arn(self) -> Self:
        found = _ROLE_ARN.fullmatch(self.role_arn)
        if found is not None:
            try:
                _ROLE_NAME.validate_python(found.group(3))
            except ValidationError:
                found = None
        if found is None:
            msg = "must be the ARN of an IAM role, arn:<partition>:iam::<account>:role/<path><name>"
            raise ValueError(msg)
        if found.group(2) != self.account:
            msg = "the account of the role must be the account of the actor"
            raise ValueError(msg)
        return self


class _DraftBase(_Model):
    client: ClientId
    project: ProjectId
    environment: EnvId | None
    stage: StageId
    state_key: str
    actor: AwsRoleActor
    run_id: Hex16 | None
    op_id: Hex16
    tool_version: ToolVersion
    mfa: Mfa
    time: Time

    @model_validator(mode="after")
    def _stage(self) -> Self:
        if self.state_key != state_key(self.project, self.environment, self.stage):
            msg = "state_key must be the key of the stage's state (ADR-001)"
            raise ValueError(msg)
        return self

    def chain(self) -> ChainRef:
        return ChainRef(self.client, self.project, self.environment, self.stage)


class TransitionDraft(_DraftBase):
    kind: Literal["transition"]
    from_: Status = Field(alias="from")
    to: Status
    spec_hash: Sha256Hex | None
    render_hash: Sha256Hex | None
    plan_hash: Sha256Hex | None
    lineage: Lineage | None
    serial: Annotated[int, Field(ge=0, le=SERIAL_MAX)] | None
    policy_codes: Annotated[tuple[PolicyCode, ...], AfterValidator(_sorted_unique)]
    approvals: Annotated[tuple[Sha256Hex, ...], AfterValidator(_sorted_unique)]


def _expected_hash(info: ValidationInfo) -> str | None:
    context = info.context
    if isinstance(context, dict):
        value = context.get(RAW_DOCUMENT_HASH)
        return value if isinstance(value, str) else None
    return None


class Approval(_Model):
    """The whole approval document, its hash, the method and the hash of its proof; in
    phase 1 only ``tty`` (ADR-043; ADR-037 as of 2026-12-02; plan Z1.8.3a, D2, D10)."""

    document: ApprovalDocument
    document_hash: Sha256Hex
    method: Literal["tty"]
    proof_hash: Sha256Hex

    @model_validator(mode="after")
    def _hash(self, info: ValidationInfo) -> Self:
        expected = _expected_hash(info) or document_hash(self.document)
        if self.document_hash != expected:
            msg = "document_hash must be the SHA-256 of the document's canonical bytes"
            raise ValueError(msg)
        return self


class OpaqueApproval(_Model):
    """An approval whose document has a kind or ``schema`` this version does not know: the
    codec reads it only to tell ``LOG-ENTRY-001`` from ``GUARD-LOG-001`` (condition 2)."""

    document: dict[str, JsonValue]
    document_hash: Sha256Hex
    method: Literal["tty"]
    proof_hash: Sha256Hex

    @model_validator(mode="after")
    def _hash(self) -> Self:
        if self.document_hash != raw_document_hash(self.document):
            msg = "document_hash must be the SHA-256 of the document's canonical bytes"
            raise ValueError(msg)
        return self


class ApprovalDraft(_DraftBase):
    kind: Literal["approval"]
    approval: Approval

    @model_validator(mode="after")
    def _document(self) -> Self:
        """The document belongs to the entry's chain and operation (D2)."""
        document = self.approval.document
        if (document.client, document.project) != (self.client, self.project):
            msg = "the document's client and project must be those of the entry"
            raise ValueError(msg)
        stage = (document.environment, document.stage)
        if document.SCOPE == "stage" and stage != (self.environment, self.stage):
            msg = "the document's environment and stage must be those of the entry"
            raise ValueError(msg)
        if document.op_id is not None and document.op_id != self.op_id:
            msg = "the document's op_id must be the op_id of the entry"
            raise ValueError(msg)
        return self


class _Chained(_Model):
    schema_version: Literal["infra.log/v0"] = Field(alias="schema")
    seq: Annotated[int, Field(ge=SEQ_MIN, le=SEQ_MAX)]
    prev_hash: Sha256Hex | None
    queued: bool

    @model_validator(mode="after")
    def _first(self) -> Self:
        if (self.prev_hash is None) != (self.seq == SEQ_MIN):
            msg = "prev_hash must be null for the first entry and present for any other"
            raise ValueError(msg)
        return self


class TransitionEntry(TransitionDraft, _Chained):
    """A change of a stage's status; ``from == to`` is allowed (e.g. a new package)."""


class ApprovalEntry(ApprovalDraft, _Chained):
    """An approval without a change of status: proof of the confirmation, not of the
    operation it allowed (ADR-017 as of 2026-12-01; plan Z1.8.3a, D2)."""


class OpaqueApprovalEntry(_DraftBase, _Chained):
    """An ``approval`` entry with a document this version does not know (codec only)."""

    kind: Literal["approval"]
    approval: OpaqueApproval


EntryDraft = TransitionDraft | ApprovalDraft
Entry = TransitionEntry | ApprovalEntry
ENTRY_TYPES: Final[dict[str, type[TransitionEntry] | type[ApprovalEntry]]] = {
    "transition": TransitionEntry,
    "approval": ApprovalEntry,
}


def complete(draft: EntryDraft, seq: int, prev_hash: str | None, queued: bool) -> Entry:
    """The entry of ``draft`` at ``seq`` after ``prev_hash``; ValidationError for a draft
    that gives no valid entry (a bug in the caller)."""
    data = draft.model_dump(mode="json", by_alias=True) | {
        "schema": SCHEMA_V0,
        "seq": seq,
        "prev_hash": prev_hash,
        "queued": queued,
    }
    return ENTRY_TYPES[draft.kind].model_validate_json(dumps_json(data, compact=True))
