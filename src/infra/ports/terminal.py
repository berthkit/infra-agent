"""The terminal in which a human confirms an approval (ADR-043; plan Z1.8.3a, D7).

Adapters: the console (``infra.adapters.terminal.ConsoleTerminal``) and one that never asks
(``--json``, or a call outside ``main()``). Ctrl+C during a question is ``KeyboardInterrupt``,
which ``main()`` turns into exit code 1.
"""

from typing import Literal, Protocol

Problem = Literal["json", "no-tty"]


class Terminal(Protocol):
    def problem(self) -> Problem | None:
        """Why this terminal cannot ask, or None for an interactive terminal."""
        ...

    def show(self, text: str) -> None:
        """Write ``text`` for the human (stdout)."""
        ...

    def ask(self, prompt: str) -> str | None:
        """One line of the human's answer (stdin), at most a limited length; None at the
        end of the input. An overlong line is one answer, never several, and never a
        confirmation."""
        ...
