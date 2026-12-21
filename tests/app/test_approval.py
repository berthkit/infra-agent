"""Approvals asked in a command (plan Z1.8.3a, D3, D8, D9, D12; acceptance "a failed write in
the log is no approval"; conditions 5, 14)."""

import hashlib
from dataclasses import replace
from typing import ClassVar, Literal

import pytest

from approval_fakes import REQUIREMENT, Answer, ScriptedTerminal, entry_context, resource_document
from infra.app.approval import (
    APPROVAL_PREFIX,
    APPROVAL_TTY,
    ATTEMPTS,
    Granted,
    ask_in_command,
    confirm_hash,
    grant_approval,
)
from infra.app.decision_log import LOG_WRITE
from infra.cli.exit_codes import exit_code_for
from infra.domain.approval.confirm import PROMPT, proof_hash, shown_text
from infra.domain.approval.document import DocumentBase, Need, Scope, document_hash, prefix
from infra.domain.log.codec import GUARD_LOG, decode
from infra.domain.log.entry import ApprovalEntry, Entry
from infra.domain.log.keys import ChainRef
from infra.domain.results import Blocked, Failed
from infra.ports.decision_log import CreateOutcome
from log_fakes import (
    BOOT,
    CLIENT,
    PROD,
    PROJECT,
    MemoryDecisionLog,
    approval,
    chain_bytes,
    deny,
    entry_bytes,
    exception_document,
    op_id,
    outcome_only,
    race,
)

OP = 50
DOCUMENT = exception_document(op=OP)
DIGEST = document_hash(DOCUMENT)
GOOD = prefix(DIGEST)


def _entries(log: MemoryDecisionLog) -> list[Entry]:
    result: list[Entry] = []
    for item in log.list_chain(BOOT).entries:
        data = log.read(BOOT, item.seq)
        assert data is not None
        entry = decode(data)
        assert not isinstance(entry, Failed | Blocked) and isinstance(entry, Entry)
        result.append(entry)
    return result


def _ours(log: MemoryDecisionLog) -> list[Entry]:
    return [entry for entry in _entries(log) if entry.op_id == op_id(OP)]


def _command(log: MemoryDecisionLog, terminal: ScriptedTerminal, ran: list[Granted]) -> None:
    """The body of a command: the work after the approval runs only with a grant."""
    ran.append(ask_in_command(terminal, log, DOCUMENT, entry_context(op_id(OP)), REQUIREMENT))


def _seeded() -> MemoryDecisionLog:
    log = MemoryDecisionLog()
    for seq, data in enumerate(chain_bytes([approval(op=1)]), start=1):
        log.put(BOOT, seq, data)
    return log


# --- confirm_hash ---------------------------------------------------------------------------


@pytest.mark.parametrize("problem", ["json", "no-tty"])
def test_without_an_interactive_terminal_nothing_is_asked(
    problem: Literal["json", "no-tty"],
) -> None:
    terminal = ScriptedTerminal([GOOD], problem=problem)
    with pytest.raises(Blocked) as raised:
        confirm_hash(terminal, "text\n", DIGEST)
    assert [f.code for f in raised.value.findings] == [APPROVAL_TTY]
    assert exit_code_for(raised.value.findings) == 3
    assert (terminal.shown, terminal.prompts) == ([], [])


@pytest.mark.parametrize(
    ("answers", "prompts"),
    [
        (["x", "0123", DIGEST], ATTEMPTS),
        ([None, GOOD], 1),  # the end of the input ends at once
        (["x", None], 2),
    ],
)
def test_no_confirmation_gives_exit_code_3(answers: list[Answer], prompts: int) -> None:
    terminal = ScriptedTerminal(answers)
    with pytest.raises(Blocked) as raised:
        confirm_hash(terminal, "text\n", DIGEST)
    assert [f.code for f in raised.value.findings] == [APPROVAL_PREFIX]
    assert (terminal.shown, len(terminal.prompts)) == (["text\n"], prompts)
    assert terminal.prompts[0] == PROMPT


@pytest.mark.parametrize("wrong", ["x", "a" * 300])  # an overlong line is one attempt
def test_a_wrong_answer_then_the_prefix(wrong: str) -> None:
    terminal = ScriptedTerminal([wrong, f" {GOOD.upper()} "])
    confirmation = confirm_hash(terminal, "text\n", DIGEST)
    assert confirmation.method == "tty"
    assert confirmation.proof_hash == proof_hash("text\n", DIGEST)


# --- ask_in_command -------------------------------------------------------------------------


@pytest.mark.parametrize("local_queue", [False, True])
def test_the_approval_is_written_and_granted(local_queue: bool) -> None:
    log, ran = MemoryDecisionLog(local_queue=local_queue), list[Granted]()
    terminal = ScriptedTerminal([GOOD])
    _command(log, terminal, ran)
    [granted] = ran
    entry = decode(granted.recorded.data)
    assert isinstance(entry, ApprovalEntry)
    assert (granted.document_hash, granted.recorded.seq) == (DIGEST, 1)
    assert entry.approval.document == DOCUMENT
    assert entry.approval.document_hash == DIGEST
    assert entry.approval.proof_hash == proof_hash(shown_text(DOCUMENT, DIGEST), DIGEST)
    assert terminal.shown == [shown_text(DOCUMENT, DIGEST)]
    context = entry_context(op_id(OP))
    assert (entry.op_id, entry.mfa, entry.actor, entry.queued) == (
        context.op_id,
        context.mfa,
        context.actor,
        local_queue,
    )
    assert (entry.environment, entry.stage, entry.state_key) == (
        None,
        "bootstrap",
        "shop/_bootstrap.tfstate",
    )


def test_an_earlier_approval_never_spares_the_question() -> None:
    """D3: the function reads no approvals from the log; it asks and writes again."""
    log, ran = _seeded(), list[Granted]()
    terminal = ScriptedTerminal([GOOD])
    _command(log, terminal, ran)
    assert (len(terminal.prompts), ran[0].recorded.seq) == (1, 2)


@pytest.mark.parametrize(
    ("terminal", "code"),
    [
        (ScriptedTerminal([GOOD], problem="no-tty"), APPROVAL_TTY),
        (ScriptedTerminal([None]), APPROVAL_PREFIX),
        (ScriptedTerminal(["x", "y", "z"]), APPROVAL_PREFIX),
    ],
)
def test_without_a_confirmation_there_is_no_entry(terminal: ScriptedTerminal, code: str) -> None:
    """Condition 14 (c): an earlier approval of the same kind and subject changes nothing."""
    log, ran = _seeded(), list[Granted]()
    before = _entries(log)
    with pytest.raises(Blocked) as raised:
        _command(log, terminal, ran)
    assert [f.code for f in raised.value.findings] == [REQUIREMENT.code, code]
    assert exit_code_for(raised.value.findings) == 3
    assert raised.value.data == {
        "approval": {
            "document": DOCUMENT.model_dump(mode="json", by_alias=True),
            "document_hash": DIGEST,
        }
    }
    assert (ran, _entries(log), log.creates) == ([], before, 0)


def _unknown_then_unreadable() -> object:
    def fault(log: MemoryDecisionLog, chain: object, seq: int, data: bytes) -> CreateOutcome:
        log.put(BOOT, seq, data)
        log.fail_reads = True
        return CreateOutcome.UNKNOWN

    return fault


def _broken_listing(log: MemoryDecisionLog) -> None:
    log.put(BOOT, 1, None)


@pytest.mark.parametrize(
    "case", ["deny", "unknown-twice", "listing", "broken-chain", "two-conflicts"]
)
def test_a_failed_write_is_no_approval(case: str) -> None:
    """Acceptance: a failed write in the log is no approval (exit code 1 or 2)."""
    log, ran = _seeded(), list[Granted]()
    first = log.read(BOOT, 1)
    assert first is not None
    if case == "deny":
        log.create_faults = [deny()]
    elif case == "unknown-twice":
        log.create_faults = [outcome_only(CreateOutcome.UNKNOWN)] * 2
    elif case == "listing":
        log.fail_lists = True
    elif case == "broken-chain":
        _broken_listing(log)
    else:  # condition 14 (b): another operation takes the number twice
        other_2 = entry_bytes(approval(op=7), 2, first)
        other_3 = entry_bytes(approval(op=8), 3, other_2)
        log.create_faults = [race(other_2), race(other_3)]
    stored = {key: list(versions) for key, versions in log.objects.items()}
    with pytest.raises((Failed, Blocked)) as raised:
        _command(log, ScriptedTerminal([GOOD]), ran)
    assert isinstance(raised.value, Failed | Blocked)
    codes = [finding.code for finding in raised.value.findings]
    assert codes[0] == (GUARD_LOG if case == "broken-chain" else LOG_WRITE)
    assert exit_code_for(raised.value.findings) == (2 if case == "broken-chain" else 1)
    log.fail_lists = False
    assert ran == []
    if case in ("listing", "broken-chain"):  # stopped before any create (review r1, note 4)
        assert (log.creates, log.objects) == (0, stored)
    else:
        assert _ours(log) == []
    if case == "unknown-twice":
        assert "may have been written" in raised.value.findings[0].message


def test_an_unconfirmed_write_is_no_approval_even_if_the_entry_exists() -> None:
    """Condition 14 (a): the entry may be in the log, the grant is not."""
    log, ran = _seeded(), list[Granted]()
    log.create_faults = [_unknown_then_unreadable()]  # type: ignore[list-item]
    with pytest.raises(Failed) as raised:
        _command(log, ScriptedTerminal([GOOD]), ran)
    assert raised.value.findings[0].code == LOG_WRITE
    assert "may have been written" in raised.value.findings[0].message
    assert ran == []


class _WholeProject(DocumentBase):
    SCOPE: ClassVar[Scope] = "project"
    OP_ID: ClassVar[Need] = "required"
    SPEC_HASH: ClassVar[Need] = "null"
    PLAN_HASH: ClassVar[Need] = "null"

    kind: Literal["test-project"]


def test_only_a_stage_document_of_this_call_is_asked() -> None:
    """A bug in the caller, not an approval_required (plan review r1, note 4)."""
    whole = _WholeProject.model_validate(
        {
            "schema": "infra.approval/v0",
            "kind": "test-project",
            "client": CLIENT,
            "project": PROJECT,
            "environment": None,
            "stage": None,
            "op_id": op_id(OP),
            "spec_hash": None,
            "plan_hash": None,
        }
    )
    terminal, log = ScriptedTerminal([GOOD]), MemoryDecisionLog()
    with pytest.raises(ValueError, match="one stage"):
        ask_in_command(terminal, log, whole, entry_context(op_id(OP)), REQUIREMENT)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="op_id"):
        ask_in_command(terminal, log, DOCUMENT, entry_context(op_id(OP + 1)), REQUIREMENT)
    assert (terminal.prompts, log.creates) == ([], 0)


# --- grant_approval (plan Z1.8.3b, D5; conditions A3, W11) --------------------------------

RESOURCE = resource_document()
RESOURCE_DIGEST = document_hash(RESOURCE)
RUN = "a" * 16


def _grant(log: MemoryDecisionLog, terminal: ScriptedTerminal, chain: ChainRef = PROD) -> Granted:
    context = replace(entry_context(op_id(OP)), run_id=RUN)
    return grant_approval(terminal, log, RESOURCE, context, chain)


def test_ask_in_command_writes_the_same_bytes_as_before() -> None:
    """The shared core changed no byte of an approval in a command (W11)."""
    pinned = {
        False: "544a65cd189f65712635687566d481fc21a1da074e64829fd7655149e7a58d0c",
        True: "dcb9a3c6e41a857a914226b7548e99170c0baf9a48b4a3a4342478ba5ea020e3",
    }
    for local_queue, digest in pinned.items():
        log, ran = _seeded(), list[Granted]()
        log.local_queue = local_queue
        _command(log, ScriptedTerminal([GOOD]), ran)
        assert hashlib.sha256(ran[0].recorded.data).hexdigest() == digest


def test_a_resource_action_is_granted_in_the_chain_of_the_argument() -> None:
    log, terminal = MemoryDecisionLog(), ScriptedTerminal([prefix(RESOURCE_DIGEST)])
    granted = _grant(log, terminal)
    entry = decode(granted.recorded.data)
    assert isinstance(entry, ApprovalEntry)
    assert (granted.recorded.chain, granted.recorded.seq) == (PROD, 1)
    assert (entry.approval.document, entry.approval.document_hash) == (RESOURCE, RESOURCE_DIGEST)
    assert (entry.run_id, entry.op_id, entry.state_key) == (
        RUN,
        op_id(OP),
        "shop/prod/data.tfstate",
    )
    assert terminal.shown == [shown_text(RESOURCE, RESOURCE_DIGEST)]


@pytest.mark.parametrize(
    ("terminal", "code"),
    [
        (ScriptedTerminal([GOOD], problem="no-tty"), APPROVAL_TTY),
        (ScriptedTerminal(["x", "y", "z"]), APPROVAL_PREFIX),
    ],
)
def test_no_confirmation_writes_nothing(terminal: ScriptedTerminal, code: str) -> None:
    log = MemoryDecisionLog()
    with pytest.raises(Blocked) as raised:
        _grant(log, terminal)
    assert [f.code for f in raised.value.findings] == [code]
    assert exit_code_for(raised.value.findings) == 3
    assert raised.value.data == {
        "approval": {
            "document": RESOURCE.model_dump(mode="json", by_alias=True),
            "document_hash": RESOURCE_DIGEST,
        }
    }
    assert (log.creates, log.objects) == (0, {})


@pytest.mark.parametrize("fault", ["deny", "unknown", "list"])
def test_a_failed_write_is_no_grant(fault: str) -> None:
    log = MemoryDecisionLog()
    if fault == "deny":
        log.create_faults = [deny()]
    elif fault == "unknown":
        log.create_faults = [outcome_only(CreateOutcome.UNKNOWN)] * 2
    else:
        log.fail_lists = True
    with pytest.raises(Failed) as raised:
        _grant(log, ScriptedTerminal([prefix(RESOURCE_DIGEST)]))
    assert raised.value.findings[0].code == LOG_WRITE
    assert log.objects == {}


def test_bugs_of_the_caller_are_value_errors_before_any_question() -> None:
    terminal, log = ScriptedTerminal([GOOD]), MemoryDecisionLog()
    context = entry_context(op_id(OP))
    with pytest.raises(ValueError, match="ask_in_command"):
        grant_approval(terminal, log, DOCUMENT, context, BOOT)  # an approval with op_id
    for chain in (
        ChainRef("beta", PROJECT, "prod", "data"),
        ChainRef(CLIENT, "web", "prod", "data"),
    ):
        with pytest.raises(ValueError, match="client and project"):
            grant_approval(terminal, log, RESOURCE, context, chain)
    with pytest.raises(ValueError, match="environment and stage"):  # ApprovalDraft (A3)
        grant_approval(terminal, log, RESOURCE, context, ChainRef(CLIENT, PROJECT, "dev", "data"))
    assert (terminal.prompts, log.creates) == ([], 0)
