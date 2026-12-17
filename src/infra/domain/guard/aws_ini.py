"""Pass 1 over a user's AWS config or credentials file: the whole file (plan Z1.2.4, H15).

The file comes as bytes. This pass checks only what makes the AWS CLI unable to read the
file anyway (not UTF-8, a BOM, control characters, a duplicate section, text before the
first header, a line that is no header, option, continuation, comment or blank) and finds
the section boundaries the way ``configparser`` of Python 3.14 does in botocore
(``_read_inner``, ``_handle_continuation_line``, ``SECTCRE``; R15). It does not interpret
sections any further: tabs, subsections or odd values in a profile the tool does not use
give no finding. Pass 2 (``aws_isolation``) is strict on the sections the tool uses.

White space (W2): stripping a line and finding its first non-blank character follow
``str.isspace``, as ``configparser`` on UTF-8 text does. A line whose indentation contains
white space outside ASCII is ``GUARD-PROFILE-005``: in another locale encoding (``cp1250``
on Windows) the AWS CLI would read that indentation differently (plan-rv r8, X1).
"""

import re
from dataclasses import dataclass
from typing import Final, Literal

from infra.domain.results import Finding, Location

SOURCE: Final = "guard"
FORMAT: Final = "GUARD-PROFILE-005"
MAX_BYTES: Final = 1 << 20
DEFAULT_SECTION: Final = "DEFAULT"
FORMAT_ADVICE: Final = (
    " Fix it as docs/formats/client.md (AWS profile) describes, or point AWS_CONFIG_FILE or"
    " AWS_SHARED_CREDENTIALS_FILE at a separate, clean file for the tool."
)

FileKind = Literal["config", "credentials"]

_BOM: Final = "\N{ZERO WIDTH NO-BREAK SPACE}"
# configparser.RawConfigParser.SECTCRE (Python 3.14): match, not fullmatch, on the line
# without white space at both ends; "[profile x] text" is the section "profile x".
_SECTCRE: Final = re.compile(r"\[(?P<header>.+)\]")
# configparser.RawConfigParser.OPTCRE with the default delimiters "=" and ":".
_OPTCRE: Final = re.compile(
    r"""
    (?P<option>
        (?:(?!=|:)\S)*
        (?:(?:(?!=|:)\s)+
         (?:(?!=|:)\S)+)*)
    \s*(?P<vi>=|:)\s*
    (?P<value>.*)$
    """,
    re.VERBOSE,
)


@dataclass(frozen=True)
class IniLine:
    number: int
    text: str


@dataclass(frozen=True)
class IniSection:
    """A section as configparser bounds it: its header and the lines up to the next one."""

    header: str
    line: int
    header_text: str
    lines: tuple[IniLine, ...]


@dataclass(frozen=True)
class IniDoc:
    kind: FileKind
    sections: tuple[IniSection, ...]


def where(kind: FileKind, line: int | None = None, detail: str | None = None) -> Location:
    """A place in a user's file: the file's role and line, never its path or values."""
    field = kind if line is None else f"{kind}:{line}"
    if detail:
        field = f"{field} {detail}"
    return Location(field=field)


def format_finding(kind: FileKind, line: int | None, message: str) -> Finding:
    return Finding(
        source=SOURCE,
        severity="blocked",
        code=FORMAT,
        message=message + FORMAT_ADVICE,
        location=where(kind, line),
    )


def _line_problem(text: str, number: int) -> str | None:
    for index, char in enumerate(text):
        if char == _BOM:
            if number == 1 and index == 0:
                return "The file starts with a byte order mark (BOM); the AWS CLI cannot read it."
            return "The line contains a byte order mark (U+FEFF)."
        if char == "\r":
            return "The line contains a carriage return that does not end it."
        if (char < " " and char != "\t") or char == "\x7f":
            return "The line contains a control character other than a tab."
    return None


def _lines(text: str) -> list[str]:
    """LF ends a line; one CR right before it belongs to the line end."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line.removesuffix("\r") for line in lines]


class _Sections:
    def __init__(self) -> None:
        self.done: list[IniSection] = []
        self.header: tuple[str, int, str] | None = None
        self.lines: list[IniLine] = []

    def start(self, header: str, number: int, text: str) -> None:
        self.close()
        self.header = (header, number, text)

    def add(self, number: int, text: str) -> None:
        if self.header is not None:
            self.lines.append(IniLine(number, text))

    def close(self) -> None:
        if self.header is not None:
            name, number, text = self.header
            self.done.append(IniSection(name, number, text, tuple(self.lines)))
        self.header = None
        self.lines = []


def parse_aws_ini(data: bytes, kind: FileKind) -> IniDoc | list[Finding]:
    """Pass 1: the whole file; ``GUARD-PROFILE-005`` with the line, or the sections."""
    if len(data) > MAX_BYTES:
        return [format_finding(kind, None, "The file is larger than 1 MiB.")]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        line = data[: exc.start].count(b"\n") + 1
        return [format_finding(kind, line, "The file is not valid UTF-8.")]
    lines = _lines(text)
    found = [
        format_finding(kind, number, problem)
        for number, line in enumerate(lines, 1)
        if (problem := _line_problem(line, number)) is not None
    ]
    if found:
        return found
    return _structure(lines, kind)


def _structure(lines: list[str], kind: FileKind) -> IniDoc | list[Finding]:
    """configparser's reading of the lines (R15); stops at the first error, as it does."""
    sections = _Sections()
    seen: set[str] = set()
    has_option = False
    indent_level = 0
    for number, raw in enumerate(lines, 1):
        trimmed = raw.strip()
        lead = raw[: len(raw) - len(raw.lstrip())]
        if not lead.isascii():
            return [
                format_finding(kind, number, "The line is indented with white space outside ASCII.")
            ]
        clean = "" if trimmed.startswith(("#", ";")) else trimmed
        if not clean:
            # Blank lines and comments neither end a value nor a section (R15).
            sections.add(number, raw)
            continue
        indent = len(lead)
        if sections.header is not None and has_option and indent > indent_level:
            sections.add(number, raw)  # a continuation of the last option
            continue
        indent_level = indent
        header = _SECTCRE.match(clean)
        if header is None and sections.header is None:
            message = "The file has text before its first section header."
            return [format_finding(kind, number, message)]
        if header is not None:
            name = header.group("header")
            if name != DEFAULT_SECTION:
                if name in seen:
                    message = "The section appears twice in the file."
                    return [format_finding(kind, number, message)]
                seen.add(name)
            sections.start(name, number, raw)
            has_option = False
            continue
        option = _OPTCRE.match(clean)
        if option is None or not option.group("option"):
            message = (
                "The line is neither a section header, an option, a continuation, a comment"
                " nor blank."
            )
            return [format_finding(kind, number, message)]
        has_option = True
        sections.add(number, raw)
    sections.close()
    return IniDoc(kind, tuple(sections.done))
