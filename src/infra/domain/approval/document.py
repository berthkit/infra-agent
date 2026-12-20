"""The approval document, format ``infra.approval/v0`` (ADR-043; plan Z1.8.3a, D1, D3, D4).

A flat union of kinds told apart by ``kind``. The envelope is common to every kind:
``schema``, ``kind``, ``client``, ``project``, ``environment``, ``stage``, ``op_id``,
``spec_hash`` and ``plan_hash``; the subject of a kind sits next to it, on the same level.
No field has a default, so every field is in the bytes, ``null`` too, and the hash tells
the kinds apart.

The scope of a kind is a constant of its class: ``stage`` (``stage`` required, the pair
environment-stage a stage of the project) or ``project`` (``environment`` and ``stage``
null: the approval holds for every stage of the project, ADR-029). The kind also says which
of ``op_id``, ``spec_hash`` and ``plan_hash`` it requires and which must be null.

The canonical bytes are those of ``canonical_json`` (ADR-020): compact JSON with sorted
keys and one LF at the end, ASCII only, because the document goes into an entry of the
decision log. ``document_hash`` is their SHA-256; the human confirms its first eight
characters (``prefix``).

The kinds of this version (shape before M2.8; a consumer may change them with a row in the
register of contract changes): ``bootstrap-exception`` (ADR-016), ``mfa-setting`` (ADR-047)
and ``resource-action`` (ADR-043, point 2: one address and one action of a plan, bound to
``spec_hash`` and ``plan_hash``; plan Z1.8.3b, D1). This package never imports
``infra.domain.log`` (condition 1).
"""

import hashlib
from typing import Annotated, ClassVar, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from infra.domain.approval.resource import RequiredApproval, ResourceAction, ResourceAddress
from infra.domain.bootstrap.spec import BOOTSTRAP
from infra.domain.digests import Hex16, Sha256Hex
from infra.domain.serialization import dumps_json
from infra.domain.stage.state_key import stage_problem
from infra.domain.tenancy.ids import (
    BOOTSTRAP_PREFIX,
    AwsAccountId,
    ClientId,
    EnvId,
    ProjectId,
    StageId,
)

SCHEMA: Final = "infra.approval/v0"
PREFIX_LENGTH: Final = 8

Scope = Literal["stage", "project"]
Need = Literal["required", "null"]


class _Model(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
        validate_by_name=True,
        validate_by_alias=True,
    )


def _bootstrap_stage(environment: str | None) -> str:
    return BOOTSTRAP if environment is None else BOOTSTRAP_PREFIX + environment


class DocumentBase(_Model):
    """The envelope of every kind; a kind sets the class constants and adds its subject."""

    SCOPE: ClassVar[Scope]
    OP_ID: ClassVar[Need]
    SPEC_HASH: ClassVar[Need]
    PLAN_HASH: ClassVar[Need]
    # Only the stages bootstrap and bootstrap-<environment> (condition 15).
    BOOTSTRAP_ONLY: ClassVar[bool] = False

    schema_version: Literal["infra.approval/v0"] = Field(alias="schema")
    client: ClientId
    project: ProjectId
    environment: EnvId | None
    stage: StageId | None
    op_id: Hex16 | None
    spec_hash: Sha256Hex | None
    plan_hash: Sha256Hex | None

    @model_validator(mode="after")
    def _envelope(self) -> Self:
        if self.SCOPE == "project":
            if self.environment is not None or self.stage is not None:
                msg = "environment and stage must be null for an approval of the whole project"
                raise ValueError(msg)
        else:
            if self.stage is None:
                msg = "stage must be present for an approval of one stage"
                raise ValueError(msg)
            problem = stage_problem(self.project, self.environment, self.stage)
            if problem is not None:
                raise ValueError(problem)
            if self.BOOTSTRAP_ONLY and self.stage != _bootstrap_stage(self.environment):
                msg = "the stage must be bootstrap or bootstrap-<environment> for this kind"
                raise ValueError(msg)
        needs = (
            ("op_id", self.OP_ID),
            ("spec_hash", self.SPEC_HASH),
            ("plan_hash", self.PLAN_HASH),
        )
        for name, need in needs:
            if (getattr(self, name) is None) != (need == "null"):
                state = "present" if need == "required" else "null"
                raise ValueError(f"{name} must be {state} for this kind")
        return self


class BootstrapException(DocumentBase):
    """A plan of a bootstrap stage on a human's credentials (ADR-016): ``account`` is the AWS
    account in which the plan runs; one call (``op_id``) of one bootstrap specification."""

    SCOPE: ClassVar[Scope] = "stage"
    OP_ID: ClassVar[Need] = "required"
    SPEC_HASH: ClassVar[Need] = "required"
    PLAN_HASH: ClassVar[Need] = "null"
    BOOTSTRAP_ONLY: ClassVar[bool] = True

    kind: Literal["bootstrap-exception"]
    account: AwsAccountId


class MfaSetting(DocumentBase):
    """MFA that infra cannot check, set in the identity source (ADR-047)."""

    SCOPE: ClassVar[Scope] = "stage"
    OP_ID: ClassVar[Need] = "required"
    SPEC_HASH: ClassVar[Need] = "null"
    PLAN_HASH: ClassVar[Need] = "null"
    BOOTSTRAP_ONLY: ClassVar[bool] = True

    kind: Literal["mfa-setting"]
    identity_source: Literal["identity-center"]


class ResourceActionApproval(DocumentBase):
    """One change of a plan (ADR-043, point 2): the address and the action of a required
    approval, in one stage, for one plan (``plan_hash`` of the packed ``plan.bin``) of one
    specification. Without ``op_id``: another call (the package) uses the approval, so the
    plan binds it (plan Z1.8.3b, D1)."""

    SCOPE: ClassVar[Scope] = "stage"
    OP_ID: ClassVar[Need] = "null"
    SPEC_HASH: ClassVar[Need] = "required"
    PLAN_HASH: ClassVar[Need] = "required"

    kind: Literal["resource-action"]
    address: ResourceAddress
    action: ResourceAction


ApprovalDocument = Annotated[
    BootstrapException | MfaSetting | ResourceActionApproval, Field(discriminator="kind")
]
DOCUMENT_TYPES: Final[dict[str, type[DocumentBase]]] = {
    "bootstrap-exception": BootstrapException,
    "mfa-setting": MfaSetting,
    "resource-action": ResourceActionApproval,
}


def resource_action_document(
    requirement: RequiredApproval,
    *,
    client: str,
    project: str,
    environment: str | None,
    stage: str,
    spec_hash: str,
    plan_hash: str,
) -> ResourceActionApproval:
    """The document that approves ``requirement`` in one stage for one plan; ValidationError
    for values outside the format (a bug in the caller)."""
    return ResourceActionApproval.model_validate(
        {
            "schema": SCHEMA,
            "kind": requirement.kind,
            "client": client,
            "project": project,
            "environment": environment,
            "stage": stage,
            "op_id": None,
            "spec_hash": spec_hash,
            "plan_hash": plan_hash,
            "address": requirement.address,
            "action": requirement.action,
        }
    )


def canonical_bytes(document: DocumentBase) -> bytes:
    """The canonical form of ``document``: ASCII JSON, sorted keys, no spaces, one LF."""
    data: JsonValue = document.model_dump(mode="json", by_alias=True)
    return dumps_json(data, compact=True).encode("ascii")


def raw_document_hash(document: JsonValue) -> str:
    """SHA-256 of the canonical JSON of a raw document object, as read from an entry: the
    hash of a known document equals ``document_hash``, and an unknown field changes it."""
    return hashlib.sha256(dumps_json(document, compact=True).encode("utf-8")).hexdigest()


def document_hash(document: DocumentBase) -> str:
    """SHA-256 of the canonical bytes, 64 lowercase hex digits."""
    return hashlib.sha256(canonical_bytes(document)).hexdigest()


def prefix(digest: str) -> str:
    """The part of the hash the human confirms."""
    return digest[:PREFIX_LENGTH]
