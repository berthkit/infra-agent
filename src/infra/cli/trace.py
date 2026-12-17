"""The trace of ``CLI-INTERNAL-001`` with ``INFRA_DEBUG=1``, without values (plan Z1.3.9, D6).

A message of an exception can carry a value from a client's file: a Pydantic error with
``union_tag_invalid`` quotes the tag, ``SyntaxError`` keeps the source line, ``OSError`` the
file name, ``KeyError`` the key, and a note or an exception further down the chain anything
at all. So the trace is built here from the frames and the types only: for each exception of
the chain (``__cause__``, ``__context__`` unless suppressed, the members of a group) the file,
line and function of each frame and the module and name of the exception's class, with the
headers Python uses between them. The text of an exception is never asked for: no ``str``
or ``repr`` of it, no arguments, notes, source lines or attributes, and the standard
library's formatter is not used, since it asks for the text when it is built.

The file and function of a frame and the class of an exception come from the tool's code,
never from a client's data (plan Z1.3.9, assumption 6): no code of the tool compiles a
client's data into a code object or makes a class from it. The paths of the frames are where
the tool is installed, so they can name the account of the system.

Limits keep the trace short and bounded: the newest ``MAX_CHAIN`` exceptions of a chain,
``MAX_WIDTH`` members of a group and ``MAX_NESTING`` groups within groups; what is left out
is a count. Any error while building the trace gives the class of the exception alone
(fail-closed).
"""

import traceback
from collections.abc import Iterator
from typing import Final

from infra.domain.results import sanitize_text

MAX_CHAIN: Final = 32
MAX_WIDTH: Final = 15
MAX_NESTING: Final = 8

HEADER: Final = "Traceback (most recent call last):"
GROUP_HEADER: Final = "Exception Group Traceback (most recent call last):"
CAUSE: Final = "The above exception was the direct cause of the following exception:"
CONTEXT: Final = "During handling of the above exception, another exception occurred:"
UNAVAILABLE: Final = "The trace is not available."
_INDENT: Final = "    "


def type_name(exc: BaseException) -> str:
    """``module.QualifiedName`` of the exception's class; the name alone for builtins."""
    module = getattr(type(exc), "__module__", None)
    name = getattr(type(exc), "__qualname__", None)
    if not isinstance(name, str) or not isinstance(module, str):
        msg = "a class without a module or a name"
        raise TypeError(msg)
    return sanitize_text(name if module == "builtins" else f"{module}.{name}")


def _frames(exc: BaseException, header: str) -> list[str]:
    if exc.__traceback__ is None:
        return []
    frames = traceback.StackSummary.extract(
        traceback.walk_tb(exc.__traceback__), lookup_lines=False, capture_locals=False
    )
    lines = [header]
    for frame in frames:
        number = "?" if frame.lineno is None else frame.lineno
        where = sanitize_text(frame.filename)
        lines.append(f'  File "{where}", line {number}, in {sanitize_text(frame.name)}')
    return lines


def _chain(exc: BaseException, seen: set[int]) -> list[tuple[BaseException, str | None]]:
    """The chain ending at ``exc``, newest first, each with the header that leads to it from
    the one before; an exception met before ends the chain (a cycle)."""
    chain: list[tuple[BaseException, str | None]] = []
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if current.__cause__ is not None:
            older, header = current.__cause__, CAUSE
        elif current.__context__ is not None and not current.__suppress_context__:
            older, header = current.__context__, CONTEXT
        else:
            older, header = None, None
        chain.append((current, header))
        current = older
    return chain


def _members(group: BaseExceptionGroup[BaseException], seen: set[int], nesting: int) -> list[str]:
    members = group.exceptions
    if nesting >= MAX_NESTING:
        return [f"... {len(members)} nested exceptions not shown"]
    lines: list[str] = []
    for number, member in enumerate(members[:MAX_WIDTH], 1):
        lines.append(f"+---------------- {number} ----------------")
        lines.extend(_INDENT + line for line in _render(member, seen, nesting + 1))
    if len(members) > MAX_WIDTH:
        lines.append(f"... and {len(members) - MAX_WIDTH} more exceptions")
    return lines


def _render(exc: BaseException, seen: set[int], nesting: int) -> Iterator[str]:
    chain = _chain(exc, seen)
    if len(chain) > MAX_CHAIN:
        yield f"... {len(chain) - MAX_CHAIN} earlier exceptions of the chain not shown"
        yield ""
        chain = chain[:MAX_CHAIN]
    for index, (current, header) in enumerate(reversed(chain)):
        if index and header is not None:
            yield from ("", header, "")
        group = isinstance(current, BaseExceptionGroup)
        yield from _frames(current, GROUP_HEADER if group else HEADER)
        yield type_name(current)
        if isinstance(current, BaseExceptionGroup):
            yield from _members(current, seen, nesting)


def format_trace(exc: BaseException) -> str:
    """The trace of ``exc`` as lines ending with LF, without any text of an exception."""
    try:
        return "".join(line + "\n" for line in _render(exc, set(), 0))
    except Exception:  # fail-closed: the type alone, never the message
        try:
            return type_name(exc) + "\n"
        except Exception:
            return UNAVAILABLE + "\n"


__all__ = ["format_trace", "type_name"]
