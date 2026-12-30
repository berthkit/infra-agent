"""Check readiness.yaml from its text (plan Z2.7b.2a).

``check_readiness`` runs the shared check of a human's file (``infra.domain.human_file``) and
the rules of the report (``rules.py``), then puts every list in one order, so the author may
write them in any (D6). The order comes last: a finding points at the place in the file.
``check_file`` also reads ``analysis``, which is checked apart from the report: an error there
leaves the report as it is, but a secret or an identifier there stops the file like anywhere.
Reading the file is an adapter's job (ADR-028).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from infra.domain.human_file import FileCheck, HumanFile, check_text, locator
from infra.domain.readiness.analysis import ANALYSIS, FIELD_NAMES, Analysis
from infra.domain.readiness.analysis_rules import check_analysis
from infra.domain.readiness.model_text import TextRules
from infra.domain.readiness.models import IDENTIFIER_MAPS, Readiness, ordered
from infra.domain.readiness.rules import redaction_findings, rule_findings
from infra.domain.results import Failed, Finding
from infra.domain.yaml_input import DataPath

# Keys of earlier drafts of the format that infra computes or always shows (M12).
_COMPUTED = frozenset(
    {("summary",), ("cost", "totals"), ("limitations", "fixed"), ("dataAndState", "fixed")}
)


def _unknown_field(path: DataPath) -> str | None:
    return "Not a field: infra adds it to every report. Remove it." if path in _COMPUTED else None


def _selector_missing(path: DataPath) -> str:
    return "This field is required: it selects which other fields belong here."


READINESS_FILE = HumanFile(
    source="readiness",
    key_name_code="READINESS-SECRET-001",
    value_code="READINESS-SECRET-002",
    credentials="a readiness report never holds one.",
    field_names=FIELD_NAMES,
    quote_example="100.00",
    identifier_maps=IDENTIFIER_MAPS,
    unknown_field=_unknown_field,
    selector_missing=_selector_missing,
)


@dataclass(frozen=True)
class CheckedFile:
    """A report without a finding, and its analysis only when every check of it passed."""

    report: Readiness
    analysis: Analysis | None
    state: Literal["absent", "passed", "left_out"]
    findings: tuple[Finding, ...]  # why it was left out


def _read(text: str, shown: str) -> FileCheck[Readiness]:
    """The report with its lists as they are in the file, or None with any finding."""
    report, findings, parsed = check_text(text, shown, Readiness, READINESS_FILE, apart=ANALYSIS)
    if parsed is not None:
        findings.extend(redaction_findings(text, parsed))
        if report is not None:
            findings.extend(rule_findings(report, parsed))
    return (None if findings else report), findings, parsed


def check_readiness(text: str, shown: str) -> FileCheck[Readiness]:
    """The report in ``text`` with its lists in order, and every finding; ``shown`` is the
    path of the file in them. Any finding gives None in place of the report, also a secret in
    a file of the right shape, so nobody can render a file with an error."""
    report, findings, parsed = _read(text, shown)
    return (None if report is None else ordered(report)), findings, parsed


def check_file(text: str, shown: str, text_rules: Mapping[str, TextRules]) -> CheckedFile:
    """The report and its analysis; ``Failed`` with every finding of the report. A finding
    of the analysis is a warning. ``text_rules``: those of each language."""
    report, findings, parsed = _read(text, shown)
    if report is None or parsed is None or not isinstance(parsed.data, dict):
        raise Failed(*sorted(findings, key=Finding.sort_key))
    if ANALYSIS not in parsed.data:
        return CheckedFile(ordered(report), None, "absent", ())
    part, hits = check_analysis(parsed.data[ANALYSIS], report, text_rules[report.meta.language])
    if part is not None:
        return CheckedFile(ordered(report), ordered(part), "passed", ())
    locate = locator(parsed, READINESS_FILE)
    found = {
        Finding(
            source="readiness",
            severity="warning",
            code=code,
            message=message,
            location=locate(path),
        )
        for code, path, message in hits
    }
    return CheckedFile(
        ordered(report), None, "left_out", tuple(sorted(found, key=Finding.sort_key))
    )
