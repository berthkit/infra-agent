"""The terminal of approvals for a command (plan Z1.8.3a, D7; condition 7).

``main()`` allows the question for the time of one command, only without ``--json``, and
restores the default afterwards. The default is "never ask" (fail-closed): a call outside
``main()``, e.g. the MCP server, gets a terminal that never asks. ``console`` is a seam for
tests: it is used only where the console itself would be, so it never bypasses the mode.
"""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from infra.adapters.terminal import NoPrompt, console_terminal
from infra.ports.terminal import Terminal

_PROMPT_ALLOWED: ContextVar[bool] = ContextVar("infra_approval_prompt", default=False)


def prompt_allowed() -> bool:
    return _PROMPT_ALLOWED.get()


@contextmanager
def prompting(allowed: bool) -> Iterator[None]:
    """The mode of one command; the previous mode returns on any exit."""
    token = _PROMPT_ALLOWED.set(allowed)
    try:
        yield
    finally:
        _PROMPT_ALLOWED.reset(token)


def approval_terminal(console: Callable[[], Terminal] | None = None) -> Terminal:
    """The terminal a command asks in: one that never asks unless ``main()`` allows it."""
    if not prompt_allowed():
        return NoPrompt()
    return console_terminal() if console is None else console()
