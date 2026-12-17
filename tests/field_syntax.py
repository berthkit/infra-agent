"""The syntax of ``location.field`` in findings at a human's file (plan Z1.3.9, D5, R2-1): the
contract in docs/commands/README.md, section "--json", as a pattern. Segments joined by dots,
each a field name of the format, an identifier or ``<key>``, a list index as ``[n]``."""

import re
from collections.abc import Iterable

from infra.domain.results import Finding

HUMAN_FILES = frozenset({"client.yaml", "project.yaml", "spec.yaml"})
_SEGMENT = r"(?:<key>|[A-Za-z][A-Za-z0-9_-]*)(?:\[[0-9]+\])*"
FIELD = re.compile(rf"(?!.*--){_SEGMENT}(?:\.{_SEGMENT})*")


def in_scope(finding: Finding) -> bool:
    """The finding is at client.yaml, project.yaml or spec.yaml, told by the file's name."""
    path = finding.location.path if finding.location else None
    return path is not None and path.rpartition("/")[2] in HUMAN_FILES


def check_fields(findings: Iterable[Finding]) -> None:
    for finding in findings:
        field = finding.location.field if finding.location else None
        if in_scope(finding) and field is not None:
            assert FIELD.fullmatch(field), (finding.code, field)
