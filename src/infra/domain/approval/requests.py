"""``approvals.yaml`` of a stage: requests for approval (ADR-043, point 1; plan Z1.8.3e, D1).

A request approves nothing. It is the human's note in the client repository that a change of
a plan (``address`` and ``action`` of a requirement of the run report) is wanted, with the
reason why; the approval itself is a confirmed entry in the decision log. The file is read
as untrusted data through ``human_file`` with codes of its own (``APPROVAL-SECRET-*``), and
``infra`` never writes it.

The reason is checked and never shown: no terminal, ``--json``, message, log entry or
approval document carries it (D7). Every message of the model is fixed text, never a value
of the file (W2, W3). This package never imports ``infra.domain.log``.
"""

import unicodedata
from typing import Annotated, Final, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from infra.domain import human_file
from infra.domain.approval.resource import ResourceAction, ResourceAddress
from infra.domain.human_file import FileCheck, HumanFile

REQUESTS_FILE: Final = "approvals.yaml"
SOURCE: Final = "approval"
MAX_REASON: Final = 500
# The categories that text fields of findings reject (``infra.domain.results``): control,
# format, surrogate and line or paragraph separators (W2).
_REJECTED: Final = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_CREDENTIALS: Final = (
    "credentials belong in a profile or an environment variable. If this is the address of a "
    "resource, rename the resource or the key of for_each or count."
)


def _check_reason(value: str) -> str:
    stripped = value.strip()
    if not 1 <= len(stripped) <= MAX_REASON or any(
        unicodedata.category(char) in _REJECTED for char in value
    ):
        msg = (
            f"Must be 1 to {MAX_REASON} characters on one line, without control or format "
            "characters."
        )
        raise ValueError(msg)
    return stripped


Reason = Annotated[str, AfterValidator(_check_reason)]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ApprovalRequest(_Model):
    """One request: a change of the run report and why it is wanted."""

    address: ResourceAddress
    action: ResourceAction
    reason: Reason


def _one_per_change(requests: tuple[ApprovalRequest, ...]) -> tuple[ApprovalRequest, ...]:
    pairs = [(request.address, request.action) for request in requests]
    if len(set(pairs)) != len(pairs):
        msg = "Two requests have the same address and action; keep one of them."
        raise ValueError(msg)
    return requests


class ApprovalRequests(_Model):
    """``approvals.yaml``: the requests for approval of one stage, in any order."""

    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["ApprovalRequests"]
    requests: Annotated[tuple[ApprovalRequest, ...], AfterValidator(_one_per_change)]


FIELD_NAMES: Final = frozenset(
    info.alias or name
    for model in (ApprovalRequest, ApprovalRequests)
    for name, info in model.model_fields.items()
)

REQUESTS: Final = HumanFile(
    source=SOURCE,
    key_name_code="APPROVAL-SECRET-001",
    value_code="APPROVAL-SECRET-002",
    credentials=_CREDENTIALS,
    field_names=FIELD_NAMES,
    quote_example="forget",
)


def check_requests(text: str, shown: str) -> FileCheck[ApprovalRequests]:
    """Secrets, YAML constructs, key names and the model of ``approvals.yaml`` (``shown`` is
    its repository-relative POSIX path)."""
    return human_file.check_text(text, shown, ApprovalRequests, REQUESTS)
