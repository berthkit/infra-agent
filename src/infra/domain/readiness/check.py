"""Check readiness.yaml from its text (plan Z2.7b.2a).

``check_readiness`` runs the shared check of a human's file (``infra.domain.human_file``) and
the rules of the report (``rules.py``), then puts every list in one order, so the author may
write them in any (D6). The order comes last: a finding points at the place in the file.
Reading the file is an adapter's job (ADR-028).
"""

from typing import Any, cast

from pydantic import BaseModel

from infra.domain.human_file import FileCheck, HumanFile, check_text
from infra.domain.readiness.models import FIELD_NAMES, IDENTIFIER_MAPS, Model, Readiness
from infra.domain.readiness.rules import redaction_findings, rule_findings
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


def _key(row: object) -> tuple[Any, ...]:
    """The sort key of a row: its fields ``ORDER`` (null as an empty text), then all of it, so
    rows with equal keys have one order too."""
    if not isinstance(row, Model):
        return (row,)
    return (*(getattr(row, name) or "" for name in row.ORDER), row.model_dump_json())


def _ordered(value: object) -> object:
    if isinstance(value, BaseModel):
        fields = {name: _ordered(getattr(value, name)) for name in type(value).model_fields}
        return value.model_copy(update=fields)
    if isinstance(value, dict):
        return {key: _ordered(value[key]) for key in sorted(value)}
    if isinstance(value, tuple):
        return tuple(sorted((_ordered(item) for item in value), key=_key))
    return value


def check_readiness(text: str, shown: str) -> FileCheck[Readiness]:
    """The report in ``text`` with its lists in order, and every finding; ``shown`` is the
    path of the file in them. Any finding gives None in place of the report, also a secret in
    a file of the right shape, so nobody can render a file with an error."""
    report, findings, parsed = check_text(text, shown, Readiness, READINESS_FILE)
    if parsed is not None:
        findings.extend(redaction_findings(text, parsed))
        if report is not None:
            findings.extend(rule_findings(report, parsed))
    if report is None or findings:
        return None, findings, parsed
    return cast(Readiness, _ordered(report)), findings, parsed
