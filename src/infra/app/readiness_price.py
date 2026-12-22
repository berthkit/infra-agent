"""``infra readiness price``: rows of ``cost.target`` for a readiness file (plan Z2.6.1).

The whole file is checked before the network is used, and a list that cannot be read ends the
command without a row (D11). The rows go to the output only; infra never changes the file (D1).
"""

import datetime as dt
from dataclasses import dataclass

from pydantic import JsonValue

from infra.domain.readiness.check import check_readiness
from infra.domain.readiness.pricing import PricedTargets, price_targets
from infra.domain.results import Failed, Finding
from infra.ports.price_list import PriceList


@dataclass(frozen=True)
class PricedReport:
    priced: PricedTargets
    hints: tuple[str, ...]  # what to set in ``meta`` before the rows are pasted

    def data(self) -> dict[str, JsonValue]:
        fragment = self.priced.fragment().model_dump(mode="json", by_alias=True)
        return {**fragment, "notes": dict(self.priced.notes), "hints": list(self.hints)}

    def text(self) -> str:
        """YAML to paste; everything else is a comment in it."""
        notes = [f"{item}: {note}" for item, note in self.priced.notes.items()]
        lines = [*self.hints, *(["Without a cost:"] if notes else []), *notes]
        return "".join(f"# {line}\n" for line in lines) + self.priced.yaml()


def _hints(mode: str, given: str | None, tool_version: str) -> tuple[str, ...]:
    """The rows have ``origin: "tool"``, which the format allows only with these (W8)."""
    hints = []
    if mode == "manual":
        hints.append('Before you paste the rows, set meta.mode to "mixed".')
    if given != tool_version:
        hints.append(f'Before you paste the rows, set meta.toolVersion to "{tool_version}".')
    return tuple(hints)


def price_report(
    text: str, shown: str, prices: PriceList, today: dt.date, tool_version: str
) -> PricedReport:
    """The rows for the file ``shown`` with ``text``; ``Failed`` with every finding."""
    report, findings, _ = check_readiness(text, shown)
    if report is None:
        raise Failed(*sorted(findings, key=Finding.sort_key))
    offers = prices.read()
    if isinstance(offers, Finding):
        raise Failed(offers)
    priced = price_targets(
        report.inventory.items, report.mapping, report.meta.target_region, offers, today
    )
    return PricedReport(priced, _hints(report.meta.mode, report.meta.tool_version, tool_version))
