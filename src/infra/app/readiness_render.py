"""``infra readiness render``: the report from the text of its file (plan Z2.7b.2a, part c).

The check and the render work on the same text, which the caller read once, and nothing here
reads a file, the clock or the catalogue. There is no port: the command has one source of
text and one place for bytes, so ``cli`` passes them.
"""

import hashlib
from dataclasses import dataclass

from pydantic import JsonValue

from infra.domain.readiness.check import check_readiness
from infra.domain.readiness.html import Assets, render_html
from infra.domain.readiness.summary import Summary, summarize
from infra.domain.results import Failed, Finding


@dataclass(frozen=True)
class RenderedReport:
    html: bytes
    summary: Summary

    def data(self, path: str) -> dict[str, JsonValue]:
        """The verdict never stands without the numbers that limit it (M10, condition 32)."""
        counted = self.summary
        return {
            "path": path,
            "sha256": hashlib.sha256(self.html).hexdigest(),
            "verdict": counted.verdict,
            "rated": counted.rated,
            "not_rated": counted.not_rated,
            "outside": counted.outside,
            "protection_not_applicable": counted.protection_not_applicable,
            "resources": counted.resources,
            "unassessed_resources": counted.unassessed_resources,
            "switches_unread": counted.switches_unread,
            "switches_without_effect": counted.switches_without_effect,
            "switches_not_assessed": counted.switches_not_assessed,
            "switches_blocking_condition": counted.switches_blocking_condition,
            "not_compared": counted.not_compared,
            "conditions_unknown": counted.conditions_unknown,
            "conditions_not_met": counted.conditions_not_met,
        }

    def text(self, path: str) -> str:
        counted = self.summary
        return (
            f"report {path}\n"
            f"verdict {counted.verdict}: {counted.rated} rows rated, {counted.not_rated} not "
            f"rated, {counted.outside} outside infra; {counted.unassessed_resources} of "
            f"{counted.resources} resources not assessed\n"
            f"settings: {counted.switches_unread} not read, {counted.switches_without_effect} "
            f"without an assessed effect, {counted.switches_not_assessed} in an unknown state, "
            f"{counted.switches_blocking_condition} with a condition that blocks; "
            f"{counted.not_compared} rows not compared\n"
            f"conditions: {counted.conditions_unknown} not known, "
            f"{counted.conditions_not_met} not met\n"
            "The report is confidential: it describes a customer account. Do not commit it to a "
            "shared repository.\n"
        )


def render_report(text: str, shown: str, assets: Assets) -> RenderedReport:
    """The report of the file ``shown`` with ``text``; ``Failed`` with every finding."""
    report, findings, _ = check_readiness(text, shown)
    if report is None:
        raise Failed(*sorted(findings, key=Finding.sort_key))
    summary = summarize(report)
    return RenderedReport(render_html(report, summary, assets).encode("utf-8"), summary)
