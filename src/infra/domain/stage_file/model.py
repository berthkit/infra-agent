"""``stage.yaml``: the model, how it is built from the decision log, and its bytes (ADR-013,
ADR-020; plan Z1.11.1b, D1, D2, D5-D7, D10).

A readable view of the log, never a source of it: one item of ``history`` for each of the
last ``HISTORY_MAX`` changes of the status. ``stage_file`` is the one place that builds the
view, for one more entry and for a whole file from the log alike, so the window is the same
either way. The model holds what is true of the file on its own (the patterns of the log, a
growing ``seq``); whether the file agrees with the log is not its question.

No field has a default: every field is in the bytes, ``null`` too. No I/O (ADR-028).
"""

import re
from collections.abc import Iterable
from itertools import pairwise
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from infra.domain.digests import Hex16, Sha256Hex, matching
from infra.domain.log.entry import Time, ToolVersion, TransitionEntry
from infra.domain.log.keys import SEQ_MAX, SEQ_MIN, ChainRef
from infra.domain.stage import Status, stage_kind, stage_problem
from infra.domain.tenancy.ids import ClientId, EmailAddress, EnvId, ProjectId, StageId
from infra.domain.tenancy.models import NonEmptyList, UniqueList
from infra.domain.yaml_output import dump_yaml

# The window of the history (D1). A change of it is one `infra stage sync` for each stage.
HISTORY_MAX: Final = 50
# With the longest history the file stays under the reader's limit of lines (D7).
DEPENDS_MAX: Final = 1000
STAGE_FILE: Final = "stage.yaml"  # relative to the directory of the stage
# Fixed lines without a version of infra or a date: a part of the bytes, so a change of them
# is an incompatible change of the format.
HEADER: Final[tuple[str, ...]] = (
    "# The status of this stage and its last changes, a readable view of the decision log.",
    "# infra writes this file: do not edit it. infra takes the status from the log, never",
    "# from here. If the file changed by hand, restore it from the history of the repository",
    "# or run infra stage sync (docs/formats/stage.md of infra).",
)
_ROLE = re.compile(r"[A-Za-z0-9_+=,.@-]{1,64}")
_NO_HISTORY: Final = "a stage without a change of its status has no stage.yaml"
_SEQ: Final = "seq of history must grow from item to item"
_DEPENDS: Final = f"a stage depends on more than {DEPENDS_MAX} stages, too many for stage.yaml"
_FORMAT: Final = "a value outside the format of stage.yaml"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class HistoryItem(_Model):
    """One change of the status: the entry of the log it comes from, without the account and
    the path of the role. ``author`` is what the caller declares; the log does not know it."""

    seq: Annotated[int, Field(ge=SEQ_MIN, le=SEQ_MAX)]
    entry_hash: Sha256Hex
    status: Status
    time: Time
    role: Annotated[str, matching(_ROLE, "the name of a role, without its path")]
    op_id: Hex16
    author: EmailAddress | None
    tool_version: ToolVersion
    run_id: Hex16 | None
    spec_hash: Sha256Hex | None
    render_hash: Sha256Hex | None
    plan_hash: Sha256Hex | None


class StageMetadata(_Model):
    client: ClientId
    project: ProjectId
    environment: EnvId | None  # None exactly for the stage "bootstrap"
    stage: StageId

    @model_validator(mode="after")
    def _stage(self) -> Self:
        problem = stage_problem(self.project, self.environment, self.stage)
        if problem is not None:
            raise ValueError(problem)
        return self


# strict=False only for the list itself: YAML gives a list, which a strict tuple refuses. The
# items keep the strict mode of their own types.
_Depends = Annotated[UniqueList[StageId], Field(strict=False, max_length=DEPENDS_MAX)]
_History = Annotated[NonEmptyList[HistoryItem], Field(strict=False)]


class StageFile(_Model):
    """``stage.yaml``. ``status`` and ``tool_version`` are those of the last item when infra
    writes the file; the model does not compare them, because an edited status is a question
    for the comparison with the log (D10)."""

    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["Stage"]
    metadata: StageMetadata
    depends_on: _Depends = Field(alias="dependsOn")
    status: Status
    tool_version: ToolVersion
    history: _History

    @model_validator(mode="after")
    def _whole(self) -> Self:
        if self.depends_on and stage_kind(self.metadata.stage) == "bootstrap":
            msg = "a bootstrap stage depends on no stage"
            raise ValueError(msg)
        if not _growing(self.history):
            raise ValueError(_SEQ)
        return self


def _growing(items: tuple[HistoryItem, ...]) -> bool:
    return all(a.seq < b.seq for a, b in pairwise(items))


def history_item(entry: TransitionEntry, entry_hash: str, author: str | None) -> HistoryItem:
    """The item of ``entry``, whose bytes in the log have the hash ``entry_hash``; ``author``
    is an e-mail address in lower case or None. ``ValueError`` for a value outside the format
    (a bug of the caller), with fixed text."""
    try:
        return HistoryItem(
            seq=entry.seq,
            entry_hash=entry_hash,
            status=entry.to,
            time=entry.time,
            role=entry.actor.role_arn.rsplit("/", 1)[-1],
            op_id=entry.op_id,
            author=author,
            tool_version=entry.tool_version,
            run_id=entry.run_id,
            spec_hash=entry.spec_hash,
            render_hash=entry.render_hash,
            plan_hash=entry.plan_hash,
        )
    except ValidationError:  # its text repeats the values
        raise ValueError(_FORMAT) from None


def stage_file(
    chain: ChainRef, depends_on: Iterable[str], items: Iterable[HistoryItem]
) -> StageFile:
    """The file of the stage ``chain`` with the last ``HISTORY_MAX`` of ``items``, oldest first.

    For one more entry ``items`` is ``(*previous.history, item)``, for a file from the log the
    items of all its entries; both give the same file. ``ValueError`` with fixed text (a bug of
    the caller) for no items, a ``seq`` that does not grow, more than ``DEPENDS_MAX`` stages
    and a value outside the format. The numbers may have gaps: approvals share them.
    """
    history = tuple(items)
    if not history:
        raise ValueError(_NO_HISTORY)
    if not _growing(history):
        raise ValueError(_SEQ)
    depends = tuple(depends_on)
    if len(depends) > DEPENDS_MAX:
        raise ValueError(_DEPENDS)
    data = {
        "apiVersion": "infra/v0",
        "kind": "Stage",
        "metadata": {
            "client": chain.client,
            "project": chain.project,
            "environment": chain.environment,
            "stage": chain.stage,
        },
        "dependsOn": depends,
        "status": history[-1].status,
        "tool_version": history[-1].tool_version,
        "history": history[-HISTORY_MAX:],
    }
    try:
        return StageFile.model_validate(data)
    except ValidationError:  # its text repeats the values
        raise ValueError(_FORMAT) from None


def stage_file_bytes(model: StageFile) -> bytes:
    """The bytes infra writes for ``model``: the header and the emitter's YAML."""
    return dump_yaml(model, header=HEADER)
