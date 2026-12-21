"""Approvals asked in a command (ADR-043; plan Z1.8.3a, D3, D8, D9, D12).

``confirm_hash`` is the one confirmation of a hash in a terminal: Z1.11.2 uses it for
``spec_hash``. It asks only in an interactive terminal (never with ``--json``, never outside
``main()``), at most ``ATTEMPTS`` times, and there is no flag or variable that skips it.

``ask_in_command`` is the way of an approval without a plan: the body of a cloud command
(behind the account guard, with ``actor`` and ``mfa`` from its ``GuardedSession``) shows the
document, asks for the prefix of its hash and writes an ``approval`` entry. The approval
exists only after the confirmed write (``Granted``); a failed write is no approval. It
holds for this call only: the document carries the call's ``op_id``, and the function never
reads earlier approvals from the log (D3).

``grant_approval`` is the way of an approval without ``op_id`` that another call uses (plan
Z1.8.3b, D5): one change of a plan (``resource-action``), later the approvals of a project
(ADR-029). The caller gives the chain of the entry; whether the document fits it is the
check of ``ApprovalDraft``, made before the question. Both share one core: show, confirm,
write.
"""

from dataclasses import dataclass
from typing import Final, Literal

from pydantic import JsonValue

from infra.app.decision_log import Independent, Recorded, append_entry
from infra.domain.approval.confirm import METHOD, PROMPT, matches, proof_hash, shown_text
from infra.domain.approval.document import ApprovalDocument, document_hash
from infra.domain.guard.aws_rules import Mfa
from infra.domain.log.entry import Approval, ApprovalDraft, AwsRoleActor
from infra.domain.log.keys import ChainRef
from infra.domain.results import Blocked, Finding
from infra.domain.stage.state_key import state_key
from infra.ports.decision_log import DecisionLog
from infra.ports.terminal import Terminal

SOURCE: Final = "approval"
APPROVAL_TTY: Final = "APPROVAL-TTY-001"
APPROVAL_PREFIX: Final = "APPROVAL-PREFIX-001"
ATTEMPTS: Final = 3
# The same message on every system (D8): the bytes of --json do not depend on it. The winpty
# advice is to be confirmed by the manual check of terminals (plan Z1.8.3a, human step 2).
TTY_MESSAGE: Final = (
    "The approval needs a human in an interactive terminal: run the command without --json "
    "in a terminal (in Git Bash, mintty, start it with winpty)."
)
PREFIX_MESSAGE: Final = (
    "The approval was not confirmed. Run the command again and type the first 8 characters "
    "of the shown hash."
)


@dataclass(frozen=True)
class Confirmation:
    method: Literal["tty"]
    proof_hash: str


@dataclass(frozen=True)
class EntryContext:
    """The common fields of the entry that the caller takes from its ``GuardedSession`` and
    the clock; client, project, environment and stage come from the document."""

    actor: AwsRoleActor
    run_id: str | None
    op_id: str
    tool_version: str
    mfa: Mfa
    time: str


@dataclass(frozen=True)
class Granted:
    """An approval whose entry is written and confirmed."""

    document_hash: str
    recorded: Recorded


def _finding(code: str, message: str) -> Finding:
    return Finding(source=SOURCE, severity="approval_required", code=code, message=message)


def confirm_hash(terminal: Terminal, shown: str, expected_hash: str) -> Confirmation:
    """Show ``shown`` and ask for the prefix of ``expected_hash``; ``Blocked`` (exit code 3)
    with ``APPROVAL-TTY-001`` without an interactive terminal and ``APPROVAL-PREFIX-001``
    after ``ATTEMPTS`` wrong answers or the end of the input."""
    if terminal.problem() is not None:
        raise Blocked(_finding(APPROVAL_TTY, TTY_MESSAGE))
    terminal.show(shown)
    for _ in range(ATTEMPTS):
        answer = terminal.ask(PROMPT)
        if answer is None:
            break
        if matches(answer, expected_hash):
            return Confirmation(method=METHOD, proof_hash=proof_hash(shown, expected_hash))
    raise Blocked(_finding(APPROVAL_PREFIX, PREFIX_MESSAGE))


def ask_in_command(
    terminal: Terminal,
    log: DecisionLog,
    document: ApprovalDocument,
    context: EntryContext,
    requirement: Finding,
) -> Granted:
    """The approval ``requirement`` asks for, confirmed and written now (see the module).

    Only a document of one stage with the call's ``op_id``; anything else is a bug in the
    caller (ValueError). Without a confirmation: ``Blocked`` with ``requirement``, the
    ``APPROVAL-*`` finding and the document in ``data``. The errors of the log
    (``LOG-WRITE-001``, ``GUARD-LOG-001``, ``LOG-ENTRY-001``) pass unchanged.
    """
    if document.SCOPE != "stage" or document.stage is None:
        msg = "ask_in_command takes only an approval of one stage"
        raise ValueError(msg)
    if document.op_id != context.op_id:
        msg = "the document must carry the op_id of this call"
        raise ValueError(msg)
    chain = ChainRef(document.client, document.project, document.environment, document.stage)
    return _confirm_and_write(terminal, log, document, context, chain, (requirement,))


def grant_approval(
    terminal: Terminal,
    log: DecisionLog,
    document: ApprovalDocument,
    context: EntryContext,
    chain: ChainRef,
) -> Granted:
    """An approval without ``op_id``, confirmed and written in ``chain`` (see the module).

    A document with ``op_id`` (the way of ``ask_in_command``) and a chain of another client
    or project are bugs in the caller (ValueError), as is a document that does not fit the
    chain (``ApprovalDraft``). Without a confirmation: ``Blocked`` with the ``APPROVAL-*``
    finding (exit code 3) and the document in ``data``; nothing is written. The errors of the
    log pass unchanged.
    """
    if document.op_id is not None:
        msg = "an approval with op_id belongs to one call: use ask_in_command"
        raise ValueError(msg)
    if (chain.client, chain.project) != (document.client, document.project):
        msg = "the chain must have the client and project of the document"
        raise ValueError(msg)
    return _confirm_and_write(terminal, log, document, context, chain, ())


def _draft(
    document: ApprovalDocument, digest: str, proof: str, context: EntryContext, chain: ChainRef
) -> ApprovalDraft:
    body = Approval(document=document, document_hash=digest, method=METHOD, proof_hash=proof)
    return ApprovalDraft(
        kind="approval",
        client=chain.client,
        project=chain.project,
        environment=chain.environment,
        stage=chain.stage,
        state_key=state_key(chain.project, chain.environment, chain.stage),
        actor=context.actor,
        run_id=context.run_id,
        op_id=context.op_id,
        tool_version=context.tool_version,
        mfa=context.mfa,
        time=context.time,
        approval=body,
    )


def _confirm_and_write(
    terminal: Terminal,
    log: DecisionLog,
    document: ApprovalDocument,
    context: EntryContext,
    chain: ChainRef,
    requirements: tuple[Finding, ...],
) -> Granted:
    """Show the document, confirm its hash and write the entry; the approval exists only
    after the confirmed write. The entry is built once before the question, so a document
    that does not fit the chain is a ValueError and the human is never asked in vain."""
    digest = document_hash(document)
    _draft(document, digest, digest, context, chain)
    try:
        confirmation = confirm_hash(terminal, shown_text(document, digest), digest)
    except Blocked as error:
        shown: JsonValue = {
            "document": document.model_dump(mode="json", by_alias=True),
            "document_hash": digest,
        }
        raise Blocked(*requirements, *error.findings, data={"approval": shown}) from None
    draft = _draft(document, digest, confirmation.proof_hash, context, chain)
    return Granted(document_hash=digest, recorded=append_entry(log, draft, Independent()))
