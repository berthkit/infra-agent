"""The fake terminal and the probe command of approvals (plan Z1.8.3a, D11).

A helper module like ``log_fakes``: the use case tests, the acceptance through ``main()`` and
the manual probe (``tests/manual/approval_probe.py``) import it. ``probe_app`` is a test
command, never a command of infra: it shows the path of an approval in a command with the
in-memory fake of the decision log and no cloud.
"""

from collections.abc import Callable, Sequence
from dataclasses import replace
from typing import Any

import typer

from infra.app.approval import EntryContext, Granted, ask_in_command
from infra.app.decision_log import new_op_id
from infra.cli.output import CommandResult
from infra.cli.terminal import approval_terminal
from infra.domain.approval.document import ResourceActionApproval, resource_action_document
from infra.domain.approval.resource import RequiredApproval, ResourceAction
from infra.domain.log.chain import Listing
from infra.domain.log.entry import EntryDraft
from infra.domain.log.keys import ChainRef
from infra.domain.results import Finding
from infra.ports.terminal import Problem, Terminal
from log_fakes import ACTOR, PROD, TIME, MemoryDecisionLog, entry_bytes, exception_document

Answer = str | None | BaseException
REQUIREMENT = Finding(
    source="guard",
    severity="approval_required",
    code="GUARD-BOOTSTRAP-001",
    message="The plan runs on a human's credentials in the bootstrap exception.",
)


class ScriptedTerminal:
    """Answers from a script; an exception in the script is raised by ``ask``."""

    def __init__(self, answers: list[Answer], problem: Problem | None = None) -> None:
        self.answers = list(answers)
        self._problem = problem
        self.shown: list[str] = []
        self.prompts: list[str] = []

    def problem(self) -> Problem | None:
        return self._problem

    def show(self, text: str) -> None:
        self.shown.append(text)

    def ask(self, prompt: str) -> str | None:
        self.prompts.append(prompt)
        answer = self.answers.pop(0) if self.answers else None
        if isinstance(answer, BaseException):
            raise answer
        return answer


# A plan and a specification of a stage (plan Z1.8.3b): example hashes of one repeated digit.
SPEC, PLAN = "5" * 64, "6" * 64
BUCKET = "module.assets.aws_s3_bucket.this[0]"
CODE = "POLICY-STATEFUL-001"


def required(
    address: str = BUCKET, action: ResourceAction = "forget", *codes: str
) -> RequiredApproval:
    return RequiredApproval(
        kind="resource-action", address=address, action=action, policy_codes=codes or (CODE,)
    )


def resource_document(
    chain: ChainRef = PROD,
    *,
    address: str = BUCKET,
    action: ResourceAction = "forget",
    spec: str = SPEC,
    plan: str = PLAN,
    **changes: Any,
) -> ResourceActionApproval:
    """The approval of one change of the plan ``plan`` in the stage ``chain``."""
    document = resource_action_document(
        required(address, action),
        client=chain.client,
        project=chain.project,
        environment=chain.environment,
        stage=chain.stage,
        spec_hash=spec,
        plan_hash=plan,
    )
    if not changes:
        return document
    raw = document.model_dump(mode="json", by_alias=True) | changes
    return ResourceActionApproval.model_validate(raw)


def seed(
    log: MemoryDecisionLog, chain: ChainRef, drafts: Sequence[EntryDraft], *queued: bool
) -> list[bytes]:
    """A valid chain of ``drafts`` in ``log``; ``queued`` per entry (default false). The
    queue's adapter writes ``queued: true``; a planted file may say false (S1)."""
    result: list[bytes] = []
    for seq, draft in enumerate(drafts, start=1):
        flag = queued[seq - 1] if seq <= len(queued) else False
        result.append(entry_bytes(draft, seq, result[-1] if result else None, queued=flag))
        log.put(chain, seq, result[-1])
    return result


class QueueLog(MemoryDecisionLog):
    """The fake as the local queue lists it: no time of writing attested by a backend, and
    the chains of the listing in reverse order when ``reverse`` (each chain stays sorted)."""

    def __init__(self, *, local_queue: bool = True, reverse: bool = False) -> None:
        super().__init__(local_queue=local_queue)
        self.reverse = reverse
        self.project_lists = 0

    def _listing(self, prefix: str, chain: ChainRef | None) -> Listing:
        listing = super()._listing(prefix, chain)
        entries = tuple(
            replace(item, stored_at=None) if self.local_queue else item for item in listing.entries
        )
        if self.reverse:
            chains = list(dict.fromkeys(item.chain for item in entries))[::-1]
            entries = tuple(item for chain in chains for item in entries if item.chain == chain)
        return Listing(entries, listing.foreign)

    def list_project(self) -> Listing:
        self.project_lists += 1
        return super().list_project()


def entry_context(op_id: str) -> EntryContext:
    return EntryContext(
        actor=ACTOR, run_id=None, op_id=op_id, tool_version="0.1.0", mfa="unchecked", time=TIME
    )


def probe_app(
    log: MemoryDecisionLog,
    ran: list[Granted],
    console: Callable[[], Terminal] | None = None,
) -> typer.Typer:
    """A command that needs the approval of the bootstrap exception; ``ran`` gets the grant
    when the body after the approval runs. No option skips the question (condition 9)."""
    app = typer.Typer(add_completion=False, pretty_exceptions_enable=False)

    @app.command()
    def probe() -> CommandResult:
        op_id = new_op_id()
        document = exception_document(op=int(op_id, 16))
        granted = ask_in_command(
            approval_terminal(console), log, document, entry_context(op_id), REQUIREMENT
        )
        ran.append(granted)
        return CommandResult(
            data={"document_hash": granted.document_hash, "seq": granted.recorded.seq},
            text=f"approval written: entry {granted.recorded.seq}\n",
        )

    return app
