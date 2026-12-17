"""The console as the terminal of approvals (ADR-043; plan Z1.8.3a, D7; conditions 4, 5).

The adapter checks exactly the streams it reads and writes: stdin and stdout must be
terminals (``isatty``), and on Windows also consoles (``GetConsoleMode`` on the handle of
each stream): ``NUL`` passes ``isatty`` there, and a pipe or a file never passes the console
check. Mintty without a pseudo console is expected to fail it too (pipes, not a console); this
is to be confirmed by the manual check of terminals (plan Z1.8.3a, human step 2). A missing,
closed or descriptor-less stream, or a failure to get its handle, is no terminal and never an
exception. The answer comes from stdin only, never from ``/dev/tty`` or ``CONIN$``, so a
process without a terminal ends at once instead of waiting. No environment variable changes
any of this.
"""

import io
import sys
from collections.abc import Callable
from typing import Final, TextIO

from infra.ports.terminal import Problem

MAX_LINE: Final = 256
# An overlong answer is read to its end, up to this much, and is one wrong attempt; without an
# end of line in the bound the input ends (condition 5).
MAX_DRAIN: Final = 64 * 1024
# What ``ask`` returns for an overlong line instead of its beginning: longer than any prefix
# and without whitespace, so it never confirms a hash, even when the line starts with the
# prefix and whitespace (conditions 5 and 6).
OVERLONG: Final = "#" * (MAX_LINE + 1)

ConsoleCheck = Callable[[int], bool]


def console_check(
    get_osfhandle: Callable[[int], int], get_console_mode: Callable[[int], bool]
) -> ConsoleCheck:
    """Whether a descriptor is a Windows console: its handle has a console mode."""

    def check(descriptor: int) -> bool:
        try:
            handle = get_osfhandle(descriptor)
        except OSError:
            return False
        return get_console_mode(handle)

    return check


if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    def windows_console() -> ConsoleCheck | None:
        """The real console check: an own instance of kernel32 with declared types."""
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        get_mode = kernel32.GetConsoleMode
        get_mode.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        get_mode.restype = wintypes.BOOL

        def has_mode(handle: int) -> bool:
            mode = wintypes.DWORD()
            return bool(get_mode(handle, ctypes.byref(mode)))

        return console_check(msvcrt.get_osfhandle, has_mode)

else:

    def windows_console() -> ConsoleCheck | None:
        return None


def is_terminal(stream: TextIO | None, console: ConsoleCheck | None) -> bool:
    if stream is None:
        return False
    try:
        if stream.closed or not stream.isatty():
            return False
        descriptor = stream.fileno()
    except AttributeError, OSError, ValueError, io.UnsupportedOperation:
        return False
    return console is None or console(descriptor)


class ConsoleTerminal:
    def __init__(
        self, stdin: TextIO | None, stdout: TextIO | None, console: ConsoleCheck | None
    ) -> None:
        self._stdin, self._stdout, self._console = stdin, stdout, console

    def problem(self) -> Problem | None:
        both = is_terminal(self._stdin, self._console) and is_terminal(self._stdout, self._console)
        return None if both else "no-tty"

    def _streams(self) -> tuple[TextIO, TextIO]:
        if self._stdin is None or self._stdout is None:
            msg = "the terminal has no stream; check problem() first"
            raise RuntimeError(msg)
        return self._stdin, self._stdout

    def show(self, text: str) -> None:
        stdout = self._streams()[1]
        stdout.write(text)
        stdout.flush()

    def ask(self, prompt: str) -> str | None:
        stdin = self._streams()[0]
        self.show(prompt)
        line = stdin.readline(MAX_LINE + 1)
        if not line or len(line) <= MAX_LINE or line.endswith("\n"):
            return line or None
        drained = 0
        while drained < MAX_DRAIN:
            rest = stdin.readline(MAX_LINE)
            if not rest:
                return None
            if rest.endswith("\n"):
                return OVERLONG
            drained += len(rest)
        return None


class NoPrompt:
    """The terminal of ``--json`` and of any call outside ``main()``: it never asks."""

    def problem(self) -> Problem | None:
        return "json"

    def show(self, text: str) -> None:
        msg = "NoPrompt never shows a question"
        raise RuntimeError(msg)

    def ask(self, prompt: str) -> str | None:
        msg = "NoPrompt never asks"
        raise RuntimeError(msg)


def console_terminal() -> ConsoleTerminal:
    return ConsoleTerminal(sys.stdin, sys.stdout, windows_console())
