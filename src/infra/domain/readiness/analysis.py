"""``analysis`` of a readiness file: what a model claims, and the record of its review (ADR-055).

The key stands beside the report and not in it: an error here never takes the report away.
Only ``text`` is free, and the rules of ``model_text.py`` read it; every other field has a
closed list, a grammar, the table of models or an identifier of the report behind it.
There is no map, so no key of the file reaches the path of a finding.
"""

import hashlib
import re
from typing import Annotated, Final, Literal

from pydantic import AfterValidator, Field, Strict

from infra.domain.digests import Sha256Hex, matching
from infra.domain.readiness import models as m
from infra.domain.readiness import values as v
from infra.domain.readiness.model_names import known_model
from infra.domain.readiness.models import Model, ordered
from infra.domain.serialization import dumps_json

ANALYSIS: Final = "analysis"  # the key of the file
REFS_MAX: Final = 8
CLAIMS_MAX: Final = 40
CLAIMS_OF_ITEM_MAX: Final = 12
LIST_MAX: Final = 40  # combinations, notes and combinations without a claim
ROUNDS_MAX: Final = 3

ClaimKind = Literal["loss", "risk"]
NoteSeverity = Literal["minor", "important", "blocking"]
AcceptedBy = Literal["report-author", "customer-operator"]


def _own_id(kind: str) -> AfterValidator:
    return matching(re.compile(rf"{kind}-[1-9][0-9]{{0,2}}"), f"{kind}-<number>, e.g. {kind}-1")


def _entries(low: int, high: int) -> AfterValidator:
    def check[T](value: tuple[T, ...]) -> tuple[T, ...]:
        if not low <= len(value) <= high or len(set(value)) != len(value):
            raise ValueError(f"must have {low} to {high} entries, each once")
        return value

    return AfterValidator(check)


def _check_model(value: str) -> str:
    if known_model(value) is None:
        raise ValueError("must be a model that docs/formats/readiness.md names")
    return value


ClaimId = Annotated[str, _own_id("claim")]
CombinationId = Annotated[str, _own_id("combination")]
NoteId = Annotated[str, _own_id("note")]
ModelName = Annotated[str, AfterValidator(_check_model)]
CheckedWith = Annotated[
    str,
    matching(
        re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,4}){2}|[0-9a-f]{40}"),
        "a released version, e.g. 0.1.0, or a whole commit of 40 hex digits",
    ),
]


class SwitchRef(Model):
    ORDER = ("kind", "item", "switch")
    kind: Literal["switch"]
    item: v.Id
    switch: v.Id


class ConditionRef(Model):
    ORDER = ("kind", "item", "condition")
    kind: Literal["condition"]
    item: v.Id
    condition: v.Id


class GapRef(Model):
    ORDER = ("kind", "gap")
    kind: Literal["gap"]
    gap: v.Id


type Ref = Annotated[SwitchRef | ConditionRef | GapRef, Field(discriminator="kind")]


class ModelClaim(Model):
    id: ClaimId
    item: v.Id
    kind: ClaimKind
    claim: Literal["assessment"]
    refs: Annotated[tuple[Ref, ...], Strict(False), _entries(1, REFS_MAX)]
    text: str


class Proposal(Model):
    origin: Literal["model"]
    claims: Annotated[tuple[ModelClaim, ...], Strict(False), _entries(0, CLAIMS_MAX)]


class ModelRun(Model):
    model: ModelName
    instructions_version: v.Seq
    instructions_digest: Sha256Hex


class Combination(Model):
    id: CombinationId
    refs: Annotated[tuple[Ref, ...], Strict(False), _entries(2, REFS_MAX)]
    text: str


class BlindList(Model):  # what the reviewer found before it saw the claims
    combinations: Annotated[tuple[Combination, ...], Strict(False), _entries(0, LIST_MAX)]


class Note(Model):
    id: NoteId
    claim_id: ClaimId
    severity: NoteSeverity
    text: str


class ReviewResult(Model):
    notes: Annotated[tuple[Note, ...], Strict(False), _entries(0, LIST_MAX)]
    undescribed: Annotated[tuple[CombinationId, ...], Strict(False), _entries(0, LIST_MAX)]


class Digests(Model):
    input: Sha256Hex  # infra does not compute this one
    proposal: Sha256Hex
    review_result: Sha256Hex
    report: Sha256Hex
    blind_list: Sha256Hex


class Acceptance(Model):  # a role and a day, never a person
    by: AcceptedBy
    date: v.Day
    proposal: Sha256Hex
    review_result: Sha256Hex
    report: Sha256Hex


class Review(Model):
    author: ModelRun
    reviewer: ModelRun
    checked_with: CheckedWith
    rounds: Annotated[int, Field(ge=1, le=ROUNDS_MAX)]
    runs_started: v.Seq
    blind_list: BlindList
    result: ReviewResult
    digests: Digests
    acceptance: Acceptance


class Analysis(Model):
    proposal: Proposal
    review: Review


FIELD_NAMES: Final = m.FIELD_NAMES | m.field_names(globals()) | {ANALYSIS}


def digest_of(part: Model) -> str:
    """SHA-256 of the canonical form: lists in order, no field that is null. So neither the
    order in the file nor a new optional field changes the digest of an old file."""
    body = ordered(part).model_dump(mode="json", by_alias=True, exclude_none=True)
    return hashlib.sha256(dumps_json(body, compact=True).encode("utf-8")).hexdigest()
