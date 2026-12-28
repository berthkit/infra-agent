"""The gaps of settings and of conditions in a readiness report, and the verdict of all of it.

The rules here say whether the rows of settings are all there, which of them need a gap and
how heavy that gap is at least. The same goes for a condition of the chosen option that is not
met or not known, and for a protection of that option that nobody assessed; the gap of a
protection that is absent and that of a weaker aspect are in ``rules.py``. The verdict stands
beside them, because an open row limits it. This module names no setting, group, service or
text of a report: it knows the words of the format only, and the order of the weights stands
nowhere else.

``infra`` checks the file against itself, not against its catalogue. Lookups go through maps
and sets, so the cost grows with the size of the file.
"""

from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Final, Literal

from infra.domain.readiness import models as m
from infra.domain.readiness import values as v
from infra.domain.yaml_input import DataPath

type Hit = tuple[str, DataPath, str]  # code, place in the file, message
Verdict = Literal["not_assessed", "blocked", "feasible_with_changes", "feasible"]

SWITCH: Final = "READINESS-SWITCH-001"
GAP: Final = "READINESS-GAP-001"
WEIGHT: Final = "READINESS-WEIGHT-001"
_LIGHTEST_FIRST: Final[tuple[v.Severity, ...]] = ("accept", "redesign", "blocker")
_PEOPLE: Final = ("manual", "customer")  # who may declare restores and consent


@dataclass(frozen=True)
class SwitchRow:
    """The use of one setting by one resource, with its facts and its effect at the chosen
    option. ``None`` stands for a part that the file does not have."""

    path: DataPath
    item: str
    use: m.SwitchUse
    switch: m.Switch | None
    fact: m.SwitchOption | None
    assessment: m.SwitchAssessment | None
    effect: m.SwitchEffect | None

    @property
    def is_open(self) -> bool:
        """Used or not read, and not the same at the target or with an assessed effect."""
        effect = self.effect
        felt = effect is not None and (effect.impact != "none" or effect.blocks_when is not None)
        return self.use.used != "no" and (self.fact is None or self.fact.state != "same" or felt)


def switch_rows(report: m.Readiness) -> Iterator[SwitchRow]:
    """Every row of use in the order of the file."""
    effects = {
        (one.switch, effect.option): (one, effect)
        for one in report.switch_assessments
        for effect in one.options
    }
    for index, mapped in enumerate(report.mapping):
        if isinstance(mapped.switches, m.NotCompared):
            continue
        option = mapped.option or ""
        for number, use in enumerate(mapped.switches.rows):
            switch = report.switches.get(use.switch)
            fact = None if switch is None else switch.options.get(option)
            found = effects.get((use.switch, option), (None, None))
            path: DataPath = ("mapping", index, "switches", "rows", number)
            yield SwitchRow(path, mapped.item, use, switch, fact, *found)


def _is_none(row: m.Mapping) -> bool:
    return isinstance(row.equivalent, m.Equivalent) and row.equivalent.value == "none"


def _complete(report: m.Readiness) -> Iterator[Hit]:
    """Each setting of the service has one row, and its facts fit the chosen option."""
    service_of = {item.id: item.aws_service for item in report.inventory.items}
    table: dict[str, set[str]] = defaultdict(set)
    for key, switch in report.switches.items():
        for service in switch.applies_to:
            table[service].add(key)
    for index, mapped in enumerate(report.mapping):
        if mapped.item not in service_of:
            continue  # its own finding
        path: DataPath = ("mapping", index, "switches")
        expected = table.get(service_of[mapped.item], set())
        if isinstance(mapped.switches, m.NotCompared):
            if expected and mapped.option is not None and not _is_none(mapped):
                message = "The service of this resource has settings in switches. Write a row each."
                yield SWITCH, (*path, "status"), message
            continue
        if not expected:
            message = "No entry of switches applies to this service. Write not_compared and a gap."
            yield SWITCH, (*path, "status"), message
            continue
        seen: set[str] = set()
        fits = mapped.option is not None
        for number, use in enumerate(mapped.switches.rows):
            here = (*path, "rows", number, "switch")
            if use.switch in seen:
                yield SWITCH, here, "An earlier row already has this setting. Keep one of them."
            elif use.switch in expected:
                fits = fits and mapped.option in report.switches[use.switch].options
            elif use.switch in report.switches:
                yield SWITCH, here, "This setting does not apply to the service of the resource."
            seen.add(use.switch)
        if not expected <= seen:
            message = "A setting that applies to this service has no row here. Add one for each."
            yield SWITCH, (*path, "rows"), message
        if not fits:
            message = "Rows of settings need an option that every setting of the service has."
            yield SWITCH, ("mapping", index, "option"), message


def _proven(report: m.Readiness) -> Iterator[Hit]:
    """What was read has a source, and an effect fits the state of its setting."""
    for row in switch_rows(report):
        if (row.use.used == "unknown") == bool(row.use.sources):
            message = "The values yes and no need a source, and unknown has none."
            yield SWITCH, (*row.path, "sources"), message
    states = {"none": "same", "unknown": "not-assessed"}
    for index, one in enumerate(report.switch_assessments):
        switch = report.switches.get(one.switch)
        for number, effect in enumerate(one.options):
            fact = None if switch is None else switch.options.get(effect.option)
            if fact is not None and states.get(effect.impact, fact.state) != fact.state:
                message = "none belongs to the state same only, and unknown to not-assessed only."
                here: DataPath = ("switchAssessments", index, "options", number, "impact")
                yield SWITCH, here, message


def _lowest(row: SwitchRow, gaps: list[m.Gap], uncritical: bool) -> v.Severity:
    """The lowest weight of the heaviest gap of an open row: the strictest rule that fits."""
    effect, unread = row.effect, row.use.used == "unknown"
    if effect is None or row.fact is None:
        return "redesign"
    if effect.impact == "blocks" or (unread and effect.blocks_when is not None):
        restored = any(gap.restores and gap.treatment is not None for gap in gaps)
        return "redesign" if restored or (unread and uncritical) else "blocker"
    known = not unread and row.fact.state in ("differs", "absent")
    small = effect.impact in ("changes", "work") and effect.blocks_when is None
    agreed = all(gap.consent is not None for gap in gaps)
    return "accept" if known and small and agreed else "redesign"


_HEAVIER: Final[dict[v.Severity, str]] = {
    "blocker": (
        "This setting blocks the exit: one of its gaps is a blocker, or has a treatment with "
        "restores true. For a setting that was not read, redesign is enough when the customer "
        "declared criticalFunction no."
    ),
    "redesign": (
        "The heaviest gap of this setting is at least redesign. accept needs the consent of the "
        "customer in each gap, a used setting that differs or is absent, and the impact changes "
        "or work without blocksWhen."
    ),
}


def _covered(report: m.Readiness) -> Iterator[Hit]:
    """Each open row and each resource without a table has its gap, heavy enough."""
    by_item: dict[str, set[int]] = defaultdict(set)
    by_switch: dict[str, set[int]] = defaultdict(set)
    for index, gap in enumerate(report.gaps):
        for item in gap.items:
            by_item[item].add(index)
        for switch in gap.switches:
            by_switch[switch].add(index)
        if gap.kind == "not_compared" and gap.severity == "accept":
            message = "A gap of the kind not_compared is at least redesign."
            yield WEIGHT, ("gaps", index, "severity"), message
        for name in ("restores", "consent"):
            if gap.origin not in _PEOPLE and getattr(gap, name) is not None:
                message = "Only a gap of the origin manual or customer has this value: write null."
                yield WEIGHT, ("gaps", index, name), message
    critical = {item.id: item.critical_function for item in report.inventory.items}
    for row in switch_rows(report):
        if not row.is_open or row.fact is None or row.item not in critical:
            continue  # a row without facts or without a resource has its own finding
        here = (*row.path, "switch")
        gaps = [report.gaps[n] for n in by_item[row.item] & by_switch[row.use.switch]]
        if not gaps:
            message = "This setting is used or not read, and differs or has an effect: add a gap."
            yield GAP, here, message
            continue
        declared = critical[row.item]
        uncritical = declared.value == "no" and declared.origin == "customer"
        lowest = _lowest(row, gaps, uncritical)
        heaviest = max(_LIGHTEST_FIRST.index(gap.severity) for gap in gaps)
        if heaviest < _LIGHTEST_FIRST.index(lowest):
            yield WEIGHT, here, _HEAVIER[lowest]
    missing = critical.keys() - {
        item for gap in report.gaps if gap.kind == "not_compared" for item in gap.items
    }
    for index, mapped in enumerate(report.mapping):
        left_out = isinstance(mapped.switches, m.NotCompared) and not _is_none(mapped)
        if left_out and mapped.item in missing:
            message = "A resource that was not compared needs a gap of the kind not_compared."
            yield GAP, ("mapping", index, "switches", "status"), message


def _unsure(report: m.Readiness) -> Iterator[Hit]:
    """Of an option that was chosen: a condition that is not met or not known, and a
    protection that nobody assessed, has a gap of its resource, never one to be accepted."""
    weights = [_LIGHTEST_FIRST.index(gap.severity) for gap in report.gaps]
    by_item: dict[str, set[int]] = defaultdict(set)
    by_condition: dict[str, set[int]] = defaultdict(set)
    protected: dict[tuple[str, str], int] = {}  # the heaviest gap of a resource and protection
    for index, gap in enumerate(report.gaps):
        covers = [one for one in v.PROTECTIVE if one in gap.covers]
        for condition in gap.conditions:
            by_condition[condition].add(index)
        for item in gap.items:
            by_item[item].add(index)
            for one in covers:
                protected[item, one] = max(weights[index], protected.get((item, one), 0))
    items = {item.id for item in report.inventory.items}
    for index, mapped in enumerate(report.mapping):
        if mapped.option is None or mapped.item not in items:
            continue  # nothing was chosen, or the row has its own finding
        path: DataPath = ("mapping", index)
        needed: list[tuple[DataPath, list[int | None]]] = []  # a place and its heaviest gaps
        for number, row in enumerate(mapped.conditions):
            if row.met != "yes" and row.condition in report.differences:
                gaps = by_item[mapped.item] & by_condition[row.condition]
                here = (*path, "conditions", number, "condition")
                needed.append((here, [max((weights[n] for n in gaps), default=None)]))
        unassessed: dict[DataPath, tuple[str, ...]] = {}
        if isinstance(mapped.parameters, m.NotAssessed):
            unassessed["parameters", "status"] = v.PROTECTIVE
        else:
            for number, state in enumerate(mapped.parameters.rows):
                if state.state == "not-assessed" and state.parameter in v.PROTECTIVE:
                    unassessed["parameters", "rows", number, "state"] = (state.parameter,)
        if not _is_none(mapped):
            for place, names in unassessed.items():
                heaviest = [protected.get((mapped.item, name)) for name in names]
                needed.append(((*path, *place), heaviest))
        for here, heaviest in needed:
            if None in heaviest:
                message = (
                    "Nobody knows this about the chosen option, or the resource does not fit it: "
                    "add a gap for this resource that names the condition in conditions, or each "
                    "protection in covers."
                )
                yield GAP, here, message
            elif _LIGHTEST_FIRST.index("accept") in heaviest:
                message = (
                    "The heaviest gap of a condition that is not met or not known, and of a "
                    "protection that nobody assessed, is at least redesign."
                )
                yield WEIGHT, here, message


def switch_hits(report: m.Readiness) -> Iterator[Hit]:
    yield from _complete(report)
    yield from _proven(report)
    yield from _covered(report)
    yield from _unsure(report)


def verdict(report: m.Readiness, ratings: Iterable[v.Rating | None]) -> Verdict:
    """The first rule that fits. ``feasible`` has conditions of its own, and an open row or a
    resource that was not compared excludes it; whatever fits no rule is not assessed."""
    rated, severe = set(ratings), {gap.severity for gap in report.gaps}
    if rated <= {None}:
        return "not_assessed"
    if "blocker" in severe:
        return "blocked"
    if rated & {"partial", "none"} or "redesign" in severe:
        return "feasible_with_changes"
    if rated != {"full"}:
        return "not_assessed"
    left_out = any(isinstance(row.switches, m.NotCompared) for row in report.mapping)
    if left_out or any(row.is_open for row in switch_rows(report)):
        return "feasible_with_changes"
    return "feasible"
