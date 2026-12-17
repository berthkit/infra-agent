"""``infra log verify``: the decision log's local copy of one project, offline (ADR-017; plan
Z1.11.7d, D9-D11, D13; conditions 5, 8-12).

Today the local copy is the queue before bootstrap, the chain of the stage ``bootstrap``.
Without ``STAGE`` the scope is the project's queue (``list_project``: a directory of another
stage is a foreign name); ``STAGE`` names one chain, today only ``bootstrap``, and is the
only way to give ``--anchor``. The environment and stage of the current directory change
nothing; an explicit ``--env`` is an error, since the command has no environment scope yet.

The check is ``check_queue``, the same as before the sending of the queue (plan Z1.11.7f,
D9): every byte of entries 1..n-1, the format of the last one, and the last entry and the end
only against the anchor (``log.md``, "Limits of the chain"). Nothing is written or removed
(condition 8).
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from pydantic import JsonValue

from infra.app.context import resolve_context
from infra.app.log_queue import check_queue
from infra.domain.bootstrap.spec import BOOTSTRAP
from infra.domain.context import PROJECT, ContextRequest
from infra.domain.log.chain import Anchor
from infra.domain.log.codec import SOURCE
from infra.domain.log.keys import BOOTSTRAP_SEGMENT, ChainRef
from infra.domain.log.local import queue_chain_dir
from infra.domain.results import Blocked, Failed, Finding, Location
from infra.domain.tenancy.ids import STAGE_MAX, id_problem
from infra.ports.decision_log import DecisionLogReader
from infra.ports.repo_context import RepoContext

LOG_VERIFY: Final = "LOG-VERIFY-001"
_ONLY_BOOTSTRAP = (
    "Only the stage bootstrap has a local copy of the decision log (the queue before "
    "bootstrap); give STAGE bootstrap, or none for the project's whole queue."
)
_SENT = (
    "; the queue may have been sent to the log bucket already, and this command checks only"
    " the local copy"
)

QueueFactory = Callable[[str, str], DecisionLogReader]


@dataclass(frozen=True)
class LogVerifyRequest:
    context: ContextRequest
    stage: str | None  # the argument STAGE; today only "bootstrap"
    anchor: Anchor | None  # from --anchor; needs stage


@dataclass(frozen=True)
class QueueCopy:
    path: str
    entries: int
    anchor: bool


@dataclass(frozen=True)
class LogVerifyResult:
    project: str
    copies: tuple[QueueCopy, ...]

    def data(self) -> dict[str, JsonValue]:
        copies: list[JsonValue] = [
            {
                "source": "queue",
                "path": copy.path,
                "environment": None,
                "stage": BOOTSTRAP,
                "entries": copy.entries,
                "anchor": copy.anchor,
            }
            for copy in self.copies
        ]
        return {"project": self.project, "copies": copies}

    def text(self) -> str:
        if not self.copies:
            return f"No local copy of the decision log of project {self.project}.\n"
        lines = []
        for copy in self.copies:
            noun = "entry" if copy.entries == 1 else "entries"
            checked = ", anchor checked" if copy.anchor else ""
            lines.append(f"queue {copy.path}: {copy.entries} {noun}{checked}\n")
        return "".join(lines)


def _fail(message: str, field: str) -> Failed:
    return Failed(
        Finding(
            source=SOURCE,
            severity="error",
            code=LOG_VERIFY,
            message=message,
            location=Location(field=field),
        )
    )


def _check_arguments(request: LogVerifyRequest) -> None:
    """``STAGE`` like an identifier, never repeated in a message (condition 11)."""
    if request.stage is not None:
        problem = id_problem(request.stage, high=STAGE_MAX)
        if problem is not None:
            raise _fail(f"STAGE {problem}. " + _ONLY_BOOTSTRAP, "STAGE")
        if request.stage != BOOTSTRAP:
            raise _fail(_ONLY_BOOTSTRAP, "STAGE")
    if request.anchor is not None and request.stage is None:
        message = (
            "--anchor needs STAGE: an anchor is a position of one chain. Give STAGE bootstrap; "
            "the stage of the current directory is not used."
        )
        raise _fail(message, "--anchor")
    if request.context.environment is not None:
        message = (
            "infra log verify has no environment scope yet: the local copy is the queue of "
            "the stage bootstrap of the project. Drop --env."
        )
        raise _fail(message, "--env")


def run_log_verify(
    request: LogVerifyRequest, repo: RepoContext, queue_of: QueueFactory
) -> tuple[LogVerifyResult, list[Finding]]:
    """The result and the context's warnings; raises ``Failed`` (1) or ``Blocked`` (2)."""
    _check_arguments(request)
    context, warnings = resolve_context(request.context, repo)
    if context.project is None:
        message = "infra log verify needs a project: give --project or change to its directory."
        raise Failed(
            Finding(
                source="context",
                severity="error",
                code=PROJECT,
                message=message,
                location=Location(field="--project"),
            )
        )
    chain = ChainRef(context.client, context.project, None, BOOTSTRAP)
    queue = queue_of(context.client, context.project)
    listing = queue.list_chain(chain) if request.stage is not None else queue.list_project()
    # The chain's row: an entry or a foreign name below _bootstrap/ (condition 5); a foreign
    # name beside it alone (a directory "prod") blocks without a row of a missing directory.
    below = f"{BOOTSTRAP_SEGMENT}/"
    exists = bool(listing.entries) or any(name.startswith(below) for name in listing.foreign)
    checked = check_queue(queue, chain, listing, request.anchor)
    findings = list(checked.findings)
    if not listing.entries and not listing.foreign:  # only the anchor has anything to say
        findings = [f.model_copy(update={"message": f.message + _SENT}) for f in findings]
    copies: tuple[QueueCopy, ...] = ()
    if exists:
        path = queue_chain_dir(chain).as_posix()
        copies = (QueueCopy(path, len(checked.contents), request.anchor is not None),)
    result = LogVerifyResult(context.project, copies)
    if any(finding.severity == "blocked" for finding in findings):
        raise Blocked(*findings, *warnings, data=result.data())
    return result, warnings


__all__ = ["LOG_VERIFY", "LogVerifyRequest", "LogVerifyResult", "QueueFactory", "run_log_verify"]
