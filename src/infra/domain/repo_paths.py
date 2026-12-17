"""Names the tool may use inside a client repository (plan Z1.2.2, D5).

Pure rules for a relative POSIX path; the file system checks (links, junctions, the
root) live in ``infra.adapters.fs.paths``. The rules are the same on every system
(invariant 11): a name that Windows treats specially is rejected on Linux as well, so
a repository behaves the same wherever it is checked out.
"""

import re
from pathlib import PurePosixPath

from infra.domain.results import sanitize_text

# CON, PRN, AUX, NUL, COM1-9 and LPT1-9 open a device on Windows, with any extension
# and in any letter case (plan Z1.2.2, U7).
_DEVICE = re.compile(r"(?i)(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?")


def segment_problem(segment: str) -> str | None:
    """Why ``segment`` cannot be a file or directory name in the repository, or None."""
    problem: str | None = None
    if segment in {"", ".", ".."}:
        problem = "an empty, '.' or '..' segment"
    elif "\\" in segment or ":" in segment:
        problem = "a '\\' or ':' in a name"
    elif sanitize_text(segment) != segment:
        problem = "a control or format character in a name"
    elif segment.endswith((".", " ")):
        problem = "a name ending with '.' or a space"
    elif _DEVICE.fullmatch(segment):
        problem = "a Windows device name"
    return problem


def rel_problem(rel: str) -> str | None:
    """Why ``rel`` is not a canonical relative POSIX path in the repository, or None."""
    if not rel or rel.startswith("/"):
        return "not a relative path"
    for segment in rel.split("/"):
        problem = segment_problem(segment)
        if problem is not None:
            return problem
    return None


def parts_problem(rel: PurePosixPath) -> str | None:
    """``rel_problem`` for a ``PurePosixPath``, which already dropped '.' and empty segments."""
    if rel.is_absolute() or not rel.parts:
        return "not a relative path"
    return rel_problem(rel.as_posix())
