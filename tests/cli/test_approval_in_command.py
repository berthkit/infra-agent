"""An approval in a command, through ``main()`` (plan Z1.8.3a, acceptance "a request without a
confirmation gives exit code 3"; conditions 7 and 9).

The test command (``approval_fakes.probe_app``) takes its terminal only from
``approval_terminal(...)``; the injected fake stands where the console would, so ``--json``
and the default mode never reach it.
"""

import inspect
import json
import re
from pathlib import Path

import pytest
import typer

import infra
from approval_fakes import REQUIREMENT, Answer, ScriptedTerminal, probe_app
from infra.adapters.terminal import NoPrompt
from infra.app import approval
from infra.app.approval import APPROVAL_PREFIX, APPROVAL_TTY, TTY_MESSAGE, Granted
from infra.cli.main import main
from infra.cli.terminal import approval_terminal, prompt_allowed
from infra.domain.approval.document import prefix
from infra.ports.terminal import Terminal
from log_fakes import BOOT, MemoryDecisionLog, deny

# The package, not src/: the image's test stage has the installed wheel and no source tree.
SRC = Path(infra.__file__).resolve().parent


class Typist(ScriptedTerminal):
    """Types the prefix of the hash it was shown, after ``wrong`` answers."""

    def __init__(self, wrong: int = 0) -> None:
        super().__init__(["x"] * wrong)

    def ask(self, prompt: str) -> str | None:
        if self.answers:
            return super().ask(prompt)
        self.prompts.append(prompt)
        found = re.search(r"Document hash: ([0-9a-f]{64})", self.shown[-1])
        assert found is not None
        return prefix(found.group(1)).upper()


def _run(
    argv: list[str], terminal: Terminal, log: MemoryDecisionLog | None = None
) -> tuple[int, list[Granted], MemoryDecisionLog]:
    log = MemoryDecisionLog() if log is None else log
    ran: list[Granted] = []
    code = main(argv, app=probe_app(log, ran, console=lambda: terminal))
    assert not prompt_allowed()  # the default returns after every result (condition 7)
    return code, ran, log


def _entries(log: MemoryDecisionLog) -> int:
    return len(log.list_chain(BOOT).entries)


def test_json_never_asks(capsys: pytest.CaptureFixture[str]) -> None:
    terminal = Typist()
    code, ran, log = _run(["--json"], terminal)
    envelope = json.loads(capsys.readouterr().out)  # one document on stdout
    assert (code, envelope["exit_code"], envelope["status"]) == (3, 3, "approval_required")
    assert [f["code"] for f in envelope["findings"]] == [REQUIREMENT.code, APPROVAL_TTY]
    assert envelope["findings"][1]["message"] == TTY_MESSAGE  # the same on every system
    assert envelope["data"]["approval"]["document"]["kind"] == "bootstrap-exception"
    assert len(envelope["data"]["approval"]["document_hash"]) == 64
    assert (terminal.shown, terminal.prompts, ran, _entries(log)) == ([], [], [], 0)


@pytest.mark.parametrize("answers", [[None], ["x", "y", "z"]], ids=["end-of-input", "three-wrong"])
def test_no_confirmation_gives_exit_code_3(
    answers: list[Answer], capsys: pytest.CaptureFixture[str]
) -> None:
    code, ran, log = _run([], ScriptedTerminal(answers))
    err = capsys.readouterr().err
    assert code == 3
    assert f"[{REQUIREMENT.code}]" in err and f"[{APPROVAL_PREFIX}]" in err
    assert (ran, _entries(log)) == ([], 0)


def test_ctrl_c_during_the_question_gives_exit_code_1(capsys: pytest.CaptureFixture[str]) -> None:
    code, ran, log = _run([], ScriptedTerminal([KeyboardInterrupt()]))
    assert code == 1
    assert "[CLI-INTERRUPTED-001]" in capsys.readouterr().err
    assert (ran, _entries(log)) == ([], 0)


def test_the_prefix_grants_the_approval(capsys: pytest.CaptureFixture[str]) -> None:
    terminal = Typist(wrong=2)
    code, ran, log = _run([], terminal)
    assert (code, len(terminal.prompts), len(ran), _entries(log)) == (0, 3, 1, 1)
    assert "approval written: entry 1" in capsys.readouterr().out


def test_a_failed_write_gives_exit_code_1(capsys: pytest.CaptureFixture[str]) -> None:
    log = MemoryDecisionLog()
    log.create_faults = [deny()]
    code, ran, _ = _run([], Typist(), log)
    assert code == 1
    assert "[LOG-WRITE-001]" in capsys.readouterr().err
    assert (ran, _entries(log)) == ([], 0)


def test_outside_main_nothing_asks() -> None:
    """The default mode (an MCP server, a library call) gives the terminal that never asks."""
    called: list[str] = []

    def console() -> Terminal:
        called.append("console")
        return Typist()

    assert not prompt_allowed()
    assert isinstance(approval_terminal(console), NoPrompt)
    assert called == []


# --- no way around the question (condition 9) ----------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "adapters/terminal.py",
        "app/approval.py",
        "cli/terminal.py",
        "domain/approval/__init__.py",
        "domain/approval/confirm.py",
        "domain/approval/document.py",
        "ports/terminal.py",
    ],
)
def test_no_environment_variable_reaches_the_approval(path: str) -> None:
    text = (SRC / path).read_text(encoding="utf-8")
    assert not re.search(r"\bos\b|\benviron\b|\bgetenv\b", text), path


def test_no_parameter_skips_the_question() -> None:
    assert list(inspect.signature(approval.confirm_hash).parameters) == [
        "terminal",
        "shown",
        "expected_hash",
    ]
    assert list(inspect.signature(approval.ask_in_command).parameters) == [
        "terminal",
        "log",
        "document",
        "context",
        "requirement",
    ]
    command = typer.main.get_command(probe_app(MemoryDecisionLog(), []))
    assert [param.name for param in command.params if param.name != "help"] == []
