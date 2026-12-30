"""What a readiness report shows, as lists and texts for the template (plan Z2.7b.2a, part c).

The view has sections, a section has blocks, and a block has lines and a table. A line is a
list of spans. A span has one of four kinds: ``plain`` for fixed words, identifiers and
numbers, ``free`` for a text of the author, ``note`` for where a value comes from and
``strong``; ``to`` makes it a link inside the page. Everything is ``str``, ``list`` or
``dict``, so nothing passes the escaping of the template.

Three rules hold for every section. A text of the author never stands without a note that
says so (condition 22). A value that is missing or was not assessed has a visible text (W7).
A comparison that nobody made is never shown as "nothing found" (W5).
"""

import datetime as dt
import unicodedata
from collections.abc import Callable, Iterable
from decimal import Decimal
from typing import Any, Final

from pydantic import BaseModel, ConfigDict

from infra.domain.readiness import models as m
from infra.domain.readiness import values as v
from infra.domain.readiness.model_text import Letters, Settled
from infra.domain.readiness.summary import Summary, Total
from infra.domain.readiness.switches import SwitchRow, switch_rows

type Span = dict[str, str]
type Line = list[Span]
type Cell = list[Line]
type Row = dict[str, Any]  # its anchor, or "", and its cells
type Block = dict[str, Any]

_LOGS: Final = "scaleway/docs-content@11781ff3f1df:pages/"
_FIELDS: Final = f"{_LOGS}object-storage/optimization-monitoring/monitor-usage.mdx"
_RETENTION: Final = f"{_LOGS}cockpit/concepts.mdx"
_LOGS_READ: Final = "2026-12-22"
# The statements that no report can leave out, with the pages they stand on (M12, condition
# 35). L11 was withdrawn and does not come back.
FIXED: Final[dict[str, tuple[str, ...]]] = {
    **dict.fromkeys(("L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "L9"), ()),
    "L10": (
        _FIELDS,
        _RETENTION,
        f"{_LOGS}audit-trail/reference-content/resource-integration-with-adt.mdx",
        f"{_LOGS}cockpit/how-to/change-data-retention.mdx",
    ),
    "L12": (),
}
FIXED_DATA: Final[dict[str, tuple[str, ...]]] = {"F1": (_FIELDS, _RETENTION), "F2": (), "F3": ()}


class Texts(BaseModel):
    """The fixed texts of one language."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    text: dict[str, str]
    section: dict[str, str]
    label: dict[str, str]
    words: dict[str, dict[str, str]]
    fixed: dict[str, str]
    letters: Letters  # what a text of a model may hold
    settled: Settled  # and what it may not say about a gap or a risk


def _span(kind: str, text: object, to: str = "") -> Span:
    return {"kind": kind, "text": str(text), "to": to}


def _plain(text: object, to: str = "") -> Line:
    return [_span("plain", text, to)]


def _strong(text: object) -> Line:
    return [_span("strong", text)]


def _is_blank(text: str) -> bool:
    """Whether a text shows nothing, e.g. marks without a letter."""
    return not any(unicodedata.category(char)[0] in "LNPS" for char in text)


def _day(value: object) -> str:
    return value.isoformat() if isinstance(value, dt.date) else str(value)


def _block(
    title: str = "",
    lines: Iterable[Line] = (),
    head: Iterable[str] = (),
    rows: Iterable[Row] = (),
    key: str = "",
) -> Block:
    return {"id": key, "title": title, "lines": [*lines], "head": [*head], "rows": [*rows]}


class View:
    def __init__(self, report: m.Readiness, summary: Summary, texts: Texts) -> None:
        self.report, self.summary, self.texts = report, summary, texts
        self.labels = {item.id: item.label for item in report.inventory.items}
        self.settings: dict[str, list[SwitchRow]] = {}
        for row in switch_rows(report):
            self.settings.setdefault(row.item, []).append(row)
        self.all_compared = bool(report.mapping) and all(map(self.compared, report.mapping))

    # --- words and texts ---------------------------------------------------------------

    def text(self, key: str, **values: object) -> str:
        return self.texts.text[key].format(**values)

    def word(self, group: str, value: object) -> str:
        return self.texts.words[group].get(str(value), str(value))

    def kind(self, group: str, value: object) -> Line:
        return _plain(self.word(group, value))

    def label(self, key: str) -> str:
        return self.texts.label[key]

    def link(self, text: str, to: str = "") -> Line:
        """An identifier, a number or a word, as a link when ``to`` names a place."""
        return _plain(text, to)

    def lines(self, *lines: Line) -> Block:
        return _block(lines=lines)

    def say(self, key: str, **values: object) -> Line:
        return _plain(self.text(key, **values))

    def note(self, key: str, **values: object) -> Span:
        return _span("note", self.text(key, **values))

    def free(self, text: str, note: Span | None = None) -> Line:
        """A text of the author with its note."""
        shown = self.note("invisible") if _is_blank(str(text)) else _span("free", text)
        return [shown, note or self.note("author")]

    def either(self, value: Any, shown: Callable[[Any], Cell], absent: str = "") -> Cell:
        """``shown`` of a value, the text ``absent`` of null, and the reason of a value that
        was not assessed."""
        if value is None:
            return [self.say(absent)]
        if isinstance(value, m.NotAssessed | m.UntilNotAssessed):
            return [self.say("not_assessed", reason=self.word("Reason", value.reason))]
        return shown(value)

    def text_or(self, value: str | None, absent: str) -> Line:
        return self.say(absent) if value is None else self.free(value)

    # --- links, sources and origins ----------------------------------------------------

    def item(self, key: str) -> Line:
        label = self.labels.get(key)
        return _plain(f"{key} ({label})" if label else key, f"item-{key}")

    def items(self, keys: Iterable[str]) -> Cell:
        return [self.item(key) for key in keys]

    def sources(self, keys: tuple[str, ...], *, fact: bool = False) -> Line:
        """The sources with the date each was read. A fact that stands on search results only
        has to be confirmed."""
        found: Line = []
        known = [self.report.sources[key] for key in keys if key in self.report.sources]
        for key in keys:
            found += _plain(key, f"src-{key}")
            if key in self.report.sources:
                found.append(self.note("read", date=_day(self.report.sources[key].read)))
        if fact and known and all(source.via == "search_snippet" for source in known):
            found.append(self.note("snippet"))
        return found or [self.note("no_source")]

    def origin(self, row: Any) -> Span:
        origin = self.word("Origin", row.origin)
        if getattr(row, "claim", None) is None:
            return self.note("origin", origin=origin)
        return self.note("provenance", claim=self.word("Claim", row.claim), origin=origin)

    def based(self, row: Any) -> Line:
        """Where a row comes from and what it stands on."""
        fact = getattr(row, "claim", None) == "fact"
        return [self.origin(row), *self.sources(row.sources, fact=fact)]

    def claimed(self, text: str, row: Any) -> Cell:
        fact = row.claim == "fact"
        return [self.free(text, self.origin(row)), self.sources(row.sources, fact=fact)]

    # --- tables ------------------------------------------------------------------------

    def row(self, anchor: str, *cells: Cell) -> Row:
        """A row of a table; a cell without content says so."""
        return {"id": anchor, "cells": [cell or [self.say("nothing_named")] for cell in cells]}

    def table(self, title: str, head: str, rows: Iterable[Row]) -> Block:
        """``head``: keys of labels. A table without rows says so."""
        shown, filled = self.label(title) if title else "", list(rows)
        if not filled:
            return _block(shown, [self.say("none_recorded")])
        return _block(shown, (), map(self.label, head.split()), filled)

    def facts(self, facts: Iterable[tuple[str, Cell]], title: str = "", key: str = "") -> Block:
        """A table of two columns: a label and its value."""
        rows = [self.row("", [_strong(self.label(name))], cell) for name, cell in facts]
        return _block(title, rows=rows, key=key)

    def rows_of(self, section: Any, title: str, head: str, row: Callable[[Any], Row]) -> Block:
        """The table of a list that can be not assessed."""
        if isinstance(section, m.NotAssessed):
            return _block(self.label(title), self.either(section, lambda _: []))
        return self.table(title, head, map(row, section.rows))

    # --- the first page ----------------------------------------------------------------

    def first_page(self, remark: str | None = None) -> list[Block]:
        meta, counted = self.report.meta, self.summary
        ratings = {str(rating): count for rating, count in counted.ratings.items()}
        word = self.word("Verdict", counted.verdict)
        verdict = self.text("verdict", **{**vars(counted), "verdict": word})
        confirm: Cell = [
            [*self.item(item), *_plain(self.word("Parameter", one))]
            for item, one in counted.to_confirm
        ]
        confirm.append(self.say("not_applicable_count", count=counted.protection_not_applicable))
        confirm.append(self.say("parameters_count", count=counted.parameters_not_assessed))
        untested = counted.critical_without_test
        critical = self.say("critical", count=counted.critical, untested=untested)
        remains = self.either(
            self.report.data_and_state.remains_in_aws,
            lambda found: [self.say("remains_count", count=len(found.rows))],
        )
        none = self.text("no_version")
        versions = f"{meta.tool_version or none}; {meta.catalog_version or none}"
        lines = [_strong(verdict), self.say("ratings", **ratings), self.say("definition")]
        if remark is not None:
            lines.append(self.say(remark))
        facts: list[tuple[str, Cell]] = [
            ("customer", [self.free(meta.customer)]),
            ("id", [_plain(meta.report_id)]),
            ("state_of", [_plain(_day(meta.scan_date))]),
            ("target", [_plain(f"{meta.target}, {meta.target_region}")]),
            ("mode", [_plain(self.word("Mode", meta.mode))]),
            ("versions", [_plain(versions)]),
            ("priority", [_plain(self.word("Priority", meta.priority))]),
            ("confirm", confirm),
            (
                "switches",
                [
                    self.say("switches_count", **vars(counted)),
                    self.say("not_compared_count", count=counted.not_compared),
                    self.say("own_facts"),
                ],
            ),
            ("conditions", [self.say("conditions_count", **vars(counted))]),
            ("critical", [critical]),
            ("amount_aws", self.total(counted.source)),
            ("amount_target", self.total(counted.target)),
            ("one_off", self.total(counted.one_off)),
            ("tested", [self.tested()]),
            ("duration", self.duration()),
            ("remains", remains),
            ("payment", self.compensation()),
        ]
        return [_block(lines=lines), self.decisions(), self.facts(facts)]

    def decisions(self) -> Block:
        """Blockers first, also when the verdict is not_assessed (condition 30). The gaps to be
        accepted stand here too, so the page never says that nothing is missing (41)."""
        gaps = sorted(self.summary.decisions, key=lambda gap: gap.severity != "blocker")
        accepted = [gap.id for gap in self.report.gaps if gap.severity == "accept"]
        lines = [self.say("accepted", count=len(accepted))]
        lines[0] += [_span("plain", one, f"gap-{one}") for one in accepted]
        if not self.report.gaps:
            lines = [self.nothing(self.all_compared)]
        rows = [self.gap("", _plain(gap.id, f"gap-{gap.id}"), gap) for gap in gaps]
        head = map(self.label, ("id", "items", "covers", "text", "treatment"))
        return _block(self.label("blockers"), lines, head, rows)

    def gap(self, anchor: str, name: Line, gap: m.Gap) -> Row:
        kinds = [("Parameter" if one in v.PARAMETERS else "Aspect", one) for one in gap.covers]
        way = [self.text_or(gap.treatment, "no_solution")]
        if gap.restores is not None:
            said = self.say("restores" if gap.restores else "restores_not")
            way.append([*said, self.origin(gap)])
        if gap.consent is not None:
            agreed = self.say("consent", date=_day(gap.consent.date))
            way.append([*agreed, self.origin(gap), *self.sources(gap.consent.sources)])
        return self.row(
            anchor,
            [name, _strong(self.word("Severity", gap.severity)), self.kind("GapKind", gap.kind)],
            self.items(gap.items),
            [
                *(self.kind(group, one) for group, one in kinds),
                *map(_plain, (*gap.switches, *gap.conditions)),
            ],
            self.claimed(gap.text, gap),
            way,
        )

    def nothing(self, compared: bool) -> Line:
        return self.say("none_recorded" if compared else "not_compared")

    def total(self, total: Total) -> Cell:
        if total.reason is not None:
            return [self.say("not_assessed", reason=self.word("Reason", total.reason))]
        cell = [_plain(self.money(one.amount, one.currency, one.period)) for one in total.sums]
        if len(total.sums) > 1:
            cell.append(self.say("sum_mixed"))
        if total.unknown or total.missing:
            cell.append(self.say("sum_missing", unknown=total.unknown, missing=total.missing))
        elif len(total.sums) < 2:
            cell.append(self.say("sum_whole" if total.sums else "no_costs"))
        return cell

    def tested(self) -> Line:
        if not self.summary.tested:
            return self.say("not_tested")
        items = self.summary.tested_items
        return self.say("tested", items=items) if items else self.say("tested_nothing")

    def duration(self) -> Cell:
        return self.either(self.summary.duration, lambda found: self.claimed(found.text, found))

    def compensation(self) -> Cell:
        found = self.report.attestation.vendor_compensation
        if isinstance(found, m.NoCompensation):
            return [self.say("no_compensation")]
        return [self.say("compensation"), self.free(found.text)]

    # --- scope and inventory -----------------------------------------------------------

    def scope(self) -> list[Block]:
        scope = self.report.scope
        identity = self.either(
            scope.identity_check,
            lambda x: [self.kind("Identity", x.result), _plain(_day(x.date)), self.free(x.method)],
        )
        proof = self.either(
            scope.data_read_check,
            lambda x: [self.kind("DataReadCheck", x.status), self.free(x.evidence)],
        )
        accounts = [self.row("", [_plain(x.label)], [self.free(x.role)]) for x in scope.accounts]
        facts: list[tuple[str, Cell]] = [
            ("regions", [_plain(one) for one in scope.regions]),
            ("access", [self.kind("Access", one) for one in scope.access]),
            ("identity", identity),
            ("call_list", self.either(scope.call_list, lambda x: [_plain(x)], "no_call_list")),
            ("data_read", proof),
            ("not_examined", [self.free(one) for one in scope.not_examined]),
        ]
        redaction = _block(lines=[self.say("redaction")])
        return [redaction, self.table("accounts", "id text", accounts), self.facts(facts)]

    def inventory(self) -> list[Block]:
        found = self.report.inventory
        listed = [
            self.row(
                "",
                [_plain(row.aws_service)],
                [_plain(row.resource_type)],
                [_plain(row.count)],
                [[self.origin(row)]],
            )
            for row in found.unassessed
        ]
        head = "resource service attributes declarations volume provenance"
        return [
            self.table("", head, map(self.resource, found.items)),
            self.table("unassessed", "service kind items provenance", listed),
            self.rows_of(
                found.dependencies,
                "dependencies",
                "from to kind provenance",
                lambda row: self.row(
                    "",
                    [self.item(row.from_)],
                    [self.item(row.to)],
                    [_plain(row.kind)],
                    [[self.origin(row)]],
                ),
            ),
        ]

    def resource(self, item: m.Item) -> Row:
        declared: Cell = []
        for group, value in (
            ("DataClass", item.data_class),
            ("Critical", item.critical_function),
            ("ManagedBy", item.managed_by),
        ):
            unknown = isinstance(value, m.Undeclared | m.Unknown)
            stands = [self.origin(value)] if unknown else self.based(value)
            declared.append([*self.kind(group, value.value), *stands])
        number = getattr(item.data_volume, "object_count", None)
        objects = self.either(number, lambda x: [self.say("objects", count=x)], "no_objects")
        return self.row(
            f"item-{item.id}",
            [
                _strong(item.id),
                _plain(item.label),
                *self.either(item.component, lambda x: [self.kind("Component", x)], "no_component"),
            ],
            [
                _plain(f"{item.aws_service}, {item.resource_type}"),
                self.say("resources", count=item.count, region=item.region),
            ],
            self.attributes(item.attributes),
            declared,
            self.either(
                item.data_volume,
                lambda x: [self.say("volume", size=x.size_gb), *objects, self.based(x)],
            ),
            [self.based(item)],
        )

    def attributes(self, found: m.Attributes) -> Cell:
        cell: Cell = []
        groups = {"aurora_mode": "AuroraMode", "size_class": "SizeClass"}
        for name in type(found).model_fields:
            value = getattr(found, name)
            if value is None:
                continue
            shown = self.word(groups[name], value) if name in groups else str(value)
            if isinstance(value, bool):
                shown = self.word("Flag", "yes" if value else "no")
            cell.append(_plain(f"{self.word('Attribute', name)}: {shown}"))
        return cell or [self.say("not_read")]

    # --- mapping and gaps --------------------------------------------------------------

    @staticmethod
    def compared(row: m.Mapping) -> bool:
        return row.option is not None and not isinstance(row.parameters, m.NotAssessed)

    def mapping(self) -> list[Block]:
        blocks = [_block(lines=[self.say("definition"), self.say("support_axis")])]
        for row in self.report.mapping:
            compared = self.compared(row)
            has_table = not isinstance(row.switches, m.NotCompared)
            region = row.target_region or self.report.meta.target_region
            weaker = [self.kind("Aspect", one) for one in row.weaker] or [self.nothing(compared)]
            if compared and not row.weaker:
                weaker.append(self.say("weaker_first"))
            facts: list[tuple[str, Cell]] = [
                ("resource", [self.item(row.item)]),
                ("target", [self.text_or(row.target_service, "no_service"), _plain(region)]),
                ("equivalent", self.rating(row.equivalent)),
                ("infra", self.support(row.supported)),
                ("option", self.choice(row)),
                ("conditions", self.conditions(row)),
                ("profile", self.profile(row)),
                ("weaker", weaker),
                ("differences", self.differences(row.differences, compared)),
                ("parameters", self.parameters(row.parameters)),
                ("switches", [self.say("own_facts" if has_table else "switches_not_compared")]),
            ]
            for other in row.alternatives:
                has_states = not isinstance(other.parameters, m.NotAssessed)
                cell = [
                    _strong(other.id),
                    self.text_or(other.target_service, "no_service"),
                    *self.rating(other.equivalent),
                    *self.differences(other.differences, has_states),
                    *self.parameters(other.parameters),
                    self.sources(other.sources),
                ]
                facts.append(("alternative", cell))
            for target in row.other_targets:
                name = [*self.say("other_target", provider=target.provider), self.note("author")]
                service = self.text_or(target.target_service, "no_service")
                cell = [name, service, *self.rating(target.equivalent)]
                facts.append(("other_target", cell))
            title = f"{row.item} ({self.labels.get(row.item, '')})"
            blocks.append(self.facts(facts, title, f"map-{row.item}"))
            blocks += self.switches(row.item)
        return blocks

    def switches(self, item: str) -> Iterable[Block]:
        """A table for each group of settings. The title of a group is its identifier, because
        the file has no text for one."""
        groups: dict[str, list[Row]] = {}
        rows = self.settings.get(item, [])
        for row in sorted(rows, key=lambda row: row.switch.row if row.switch else 0):
            group = row.switch.group if row.switch else ""
            groups.setdefault(group, []).append(self.switch(row))
        for group, shown in groups.items():
            title = group.replace("-", " ").capitalize()
            head = map(self.label, ("setting", "used", "target", "effect"))
            yield _block(title, (), head, shown)

    def switch(self, row: SwitchRow) -> Row:
        """One setting: what stands in the facts of the file, and what the customer loses or
        that nobody assessed it. The use and the state of an open row are strong."""
        mark = _strong if row.is_open else _plain
        name, state = [_strong(row.use.switch)], []
        if row.switch is not None:
            origin = self.origin(row.switch)
            aspects = ", ".join(self.word("SwitchAspect", one) for one in row.switch.aspects)
            name += [self.free(row.switch.name, origin), _plain(aspects)]
            name.append(self.sources(row.switch.aws_sources, fact=True))
            if row.fact is not None:
                state.append(mark(self.word("SwitchState", row.fact.state)))
                if row.fact.basis is not None:
                    state.append([_span("note", self.word("SwitchBasis", row.fact.basis))])
                if row.fact.difference is not None:
                    state.append(self.free(row.fact.difference, origin))
                if row.fact.caveat is not None:
                    state.append([*self.say("caveat"), *self.free(row.fact.caveat, origin)])
                state.append(self.sources(row.fact.sources, fact=True))
        used = [[*mark(self.word("Used", row.use.used)), self.origin(row.use)]]
        if row.use.sources:
            used.append(self.sources(row.use.sources, fact=True))
        effect = [self.say("effect_not_assessed")]
        if row.assessment is not None and row.effect is not None:
            note = self.origin(row.assessment)
            effect = [
                [*self.say("gives"), *self.free(row.assessment.gives, note)],
                [*self.say("loses"), *self.free(row.effect.loses, note)],
                self.kind("Impact", row.effect.impact),
            ]
            if row.effect.blocks_when is not None:
                effect.append([*self.say("blocks_when"), *self.free(row.effect.blocks_when, note)])
        return self.row("", name, used, state, effect)

    def rating(self, found: m.Equivalent | m.NotAssessed) -> Cell:
        return self.either(
            found, lambda x: [[*_strong(self.word("Rating", x.value)), *self.based(x)]]
        )

    def support(self, found: m.ModuleSupport | m.PlannedSupport | m.OutsideSupport) -> Cell:
        cell = [[*self.kind("Support", found.status), self.origin(found)]]
        if isinstance(found, m.ModuleSupport):
            cell.append(self.say("module", module=found.module, version=found.min_tool_version))
        elif isinstance(found, m.PlannedSupport):
            cell.append(self.say("milestone", milestone=found.milestone))
        if self.report.meta.mode != "tool":
            cell.append([self.note("support_by_author")])
        return cell

    def choice(self, row: m.Mapping) -> Cell:
        reason, priority = row.option_reason, self.report.meta.priority
        option = self.say("no_option") if row.option is None else _plain(row.option)
        if reason.value == "priority":
            why = self.say("by_priority", priority=self.word("Priority", priority))
        elif reason.value == "author":
            why = self.say("by_author")
        else:
            why = self.say("first_option" if priority == "undeclared" else "by_default")
        if reason.text is None:
            return [option, why]
        return [option, why, self.free(reason.text, self.note("author_assessment"))]

    def conditions(self, row: m.Mapping) -> Cell:
        """Each condition with its state, where that comes from and its source. A condition
        that is not met or not known is strong, and an empty list says that it proves nothing.
        What comes from the file and not from the catalogue says so, also for the profile."""
        if row.option is None:
            return [self.nothing(compared=False)]
        cell: Cell = []
        for one in row.conditions:
            fact = self.report.differences.get(one.condition)
            cell.append(_plain(one.condition) if fact is None else self.free(fact.text))
            mark = _plain if one.met == "yes" else _strong
            sources = self.sources(one.sources, fact=True)
            cell.append([*mark(self.word("Met", one.met)), self.origin(one), *sources])
        own = [self.say("own_conditions")] if row.conditions or row.profile else []
        return (cell or [self.say("no_conditions")]) + own

    def profile(self, row: m.Mapping) -> Cell:
        """The chosen option against AWS, aspect by aspect, also when it is the first one."""
        if row.option is None:
            return [self.nothing(compared=False)]
        if row.profile is None:
            return [self.say("no_profile")]
        cell: Cell = [[self.origin(row.profile)]]
        for name in type(row.profile).model_fields:
            one = getattr(row.profile, name)
            if not isinstance(one, m.AspectEffect | m.ProtectionEffect):
                continue
            words = "Effect" if isinstance(one, m.AspectEffect) else "ProtectionEffect"
            aspect = _plain(f"{self.texts.words['ProfileAspect'][name]}:")
            line = [*aspect, *_strong(self.word(words, one.effect))]
            if isinstance(one, m.AspectEffect):
                line += self.free(one.text, self.origin(row.profile))
            cell.append(line + (self.sources(one.sources) if one.sources else []))
            if isinstance(one, m.ProtectionEffect) and one.differences:
                cell += self.differences(one.differences, compared=True)
        return cell

    def differences(self, keys: Iterable[str], compared: bool) -> Cell:
        cell: Cell = []
        for key in keys:
            found = self.report.differences.get(key)
            if found is None:
                cell.append(_plain(key))
                continue
            kind = _span("note", self.word("DifferenceKind", found.kind))
            cell.append([*self.free(found.text), kind])
            cell.append(self.sources(found.sources, fact=found.kind == "fact"))
        return cell or [self.nothing(compared)]

    def parameters(self, found: m.ParameterRows | m.NotAssessed) -> Cell:
        if isinstance(found, m.NotAssessed):
            return [self.say("no_parameters"), *self.either(found, lambda _: [])]
        cell: Cell = []
        for row in found.rows:
            state = self.word("ParameterState", row.state)
            line = _plain(f"{self.word('Parameter', row.parameter)}: {state}")
            if row.reason is not None:
                line += self.free(row.reason)
            cell.append(line + (self.sources(row.sources, fact=True) if row.sources else []))
        return cell

    def gaps(self) -> list[Block]:
        if not self.report.gaps:
            return [_block(lines=[self.nothing(self.all_compared)])]
        rows = [self.gap(f"gap-{gap.id}", _strong(gap.id), gap) for gap in self.report.gaps]
        return [self.table("", "id items covers text treatment", rows)]

    # --- data, costs and plan ----------------------------------------------------------

    def data(self) -> list[Block]:
        found = self.report.data_and_state
        return [
            self.rows_of(found.stores, "stores", "resource method downtime no_return", self.store),
            self.rows_of(
                found.remains_in_aws,
                "remains",
                "resource until provenance",
                lambda row: self.row(
                    "", [self.free(row.resource)], self.until(row.until), [self.based(row)]
                ),
            ),
            self.fixed(FIXED_DATA),
        ]

    def store(self, row: m.Store) -> Row:
        return self.row(
            "",
            [self.item(row.item)],
            [self.kind("CopyMethod", row.method), self.kind("Verification", row.verification)],
            self.either(row.downtime_tolerance, lambda found: self.claimed(found.text, found)),
            self.either(
                row.point_of_no_return,
                lambda seq: [_plain(self.text("step", seq=seq), f"step-{seq}")],
                "no_point",
            ),
        )

    def until(self, until: m.UntilDate | m.UntilAfterLastWrite | m.UntilNotAssessed) -> Cell:
        if isinstance(until, m.UntilAfterLastWrite):
            return [self.say("until_write", days=until.days)]
        return self.either(until, lambda found: [_plain(_day(found.date))])

    def fixed(self, statements: dict[str, tuple[str, ...]]) -> Block:
        """Each statement with its pages; one without a text is a ``KeyError``."""
        rows: list[Row] = []
        for key, pages in statements.items():
            cell = [_plain(self.texts.fixed[key])]
            cell += [[*_plain(page), self.note("read", date=_LOGS_READ)] for page in pages]
            rows.append(self.row(f"fixed-{key}", [_plain(key)], cell))
        return self.table("", "id text", rows)

    def money(self, amount: Decimal | str, currency: str, period: str | None) -> str:
        shown = f"{amount:f} {currency}" if isinstance(amount, Decimal) else f"{amount} {currency}"
        if period is None:
            return shown
        return self.text("each_period", amount=shown, period=self.word("Period", period))

    def cost(self, found: m.KnownAmount | m.UnknownAmount | None) -> Cell:
        if found is None:
            return [self.say("no_row")]
        if isinstance(found, m.UnknownAmount):
            return [self.say("unknown", reason=self.word("Reason", found.reason))]
        period = found.period if isinstance(found, m.Monthly) else None
        cell = [_strong(self.money(found.amount, found.currency, period))]
        if isinstance(found, m.Monthly):
            cell.append(self.kind("CostMethod", found.method))
        return cell + self.claimed(found.basis, found)

    def comparison(self, source: object, target: object) -> Line:
        """The difference of one resource, never of a sum or a whole service (condition 24)."""
        if (
            isinstance(source, m.Monthly)
            and isinstance(target, m.Monthly)
            and (source.currency, source.period) == (target.currency, target.period)
        ):
            amount = Decimal(target.amount) - Decimal(source.amount)
            return _plain(self.money(amount, target.currency, target.period))
        return self.say("not_compared")

    def costs(self) -> list[Block]:
        cost = self.report.cost
        blocks = [_block(lines=[self.say("cost_note")])]
        for name, side in (("amount_aws", cost.source), ("amount_target", cost.target)):
            if isinstance(side, m.NotAssessed):
                blocks.append(_block(self.label(name), self.either(side, lambda _: [])))
        source = cost.source.rows if isinstance(cost.source, m.Rows) else ()
        target = cost.target.rows if isinstance(cost.target, m.Rows) else ()
        not_compared = [self.say("not_compared")]
        rows: list[Row] = []
        for row in source:
            if row.item is None:
                service = [self.say("whole_service", service=row.aws_service)]
                rows.append(
                    self.row("", service, self.cost(row.monthly), not_compared, not_compared)
                )
        left = {row.item: row.monthly for row in source if row.item is not None}
        right = {row.item: row.monthly for row in target}
        for item in sorted({*left, *right}):
            pair = left.get(item), right.get(item)
            costs = map(self.cost, pair)
            rows.append(self.row("", [self.item(item)], *costs, [self.comparison(*pair)]))
        return [
            *blocks,
            self.table("", "resource amount_aws amount_target comparison", rows),
            self.rows_of(
                cost.one_off,
                "one_off",
                "kind text sum",
                lambda row: self.row(
                    "",
                    [self.kind("OneOffKind", row.kind)],
                    [self.free(row.text)],
                    self.cost(row.cost),
                ),
            ),
            self.rows_of(
                cost.commitments,
                "commitments",
                "kind ends provenance",
                lambda row: self.row(
                    "", [self.free(row.kind)], [_plain(_day(row.ends))], [self.based(row)]
                ),
            ),
        ]

    def plan(self) -> list[Block]:
        plan = self.report.exit_plan
        if isinstance(plan, m.NotAssessed):
            return [_block(lines=self.either(plan, lambda _: []))]
        steps = {f"step-{step.seq}" for step in plan.steps}
        rows: list[Row] = []
        for step in plan.steps:
            name = [_strong(self.text("step", seq=step.seq)), self.kind("StepKind", step.kind)]
            if step.point_of_no_return:
                name.append(_strong(self.label("no_return")))
            needs = [_plain(one, one if one in steps else f"gap-{one}") for one in step.requires]
            back = [self.free(step.rollback)]
            rows.append(self.row(f"step-{step.seq}", name, self.items(step.items), back, needs))
        table = self.table("", "step items rollback requires", rows)
        return [self.facts([("duration", self.duration())]), table]

    def tests(self) -> list[Block]:
        plan = self.report.test_plan
        if isinstance(plan, m.NotAssessed):
            return [_block(lines=[self.say("material"), *self.either(plan, lambda _: [])])]
        rows = [
            self.row(
                f"plan-{row.id}",
                [_strong(row.id), *self.items(row.items)],
                self.claimed(row.scenario, row),
                self.either(row.expected_evidence, lambda x: [self.free(x.text)]),
                [self.free(row.responsible_role)],
                [_plain(one, f"gap-{one}") for one in row.requires],
            )
            for row in plan.rows
        ]
        table = self.table("", "items scenario expected role requires", rows)
        return [_block(lines=[self.say("material")]), table]

    # --- evidence, limitations, sources and statements ---------------------------------

    def evidence(self) -> list[Block]:
        found = self.report.evidence
        tests = map(self.test, found.tests)
        requirements = map(self.requirement, found.requirements)
        return [
            _block(lines=[self.tested()]),
            self.table("tested", "id items result manifests role", tests),
            self.table("requirements", "requirement expected text", requirements),
        ]

    def test(self, test: m.Test) -> Row:
        ran = f"{_day(test.executed_on)}, {test.environment}, {test.data_kind}"
        digests = self.either(
            test.manifests,
            lambda x: [
                self.say("manifest", source=x.source, target=x.target, count=x.object_count)
            ],
            "no_manifests",
        )
        entries = [self.free(one) for one in test.log_entries] or [self.say("no_log_entries")]
        versions = [_plain(f"{one.name} {one.version}") for one in test.tool_versions]
        planned = self.either(test.plan, lambda x: [_plain(x, f"plan-{x}")], "no_plan")
        return self.row(
            f"test-{test.id}",
            [_strong(test.id), *planned],
            self.items(test.scope),
            [_strong(self.word("TestResult", test.result)), _plain(ran)],
            [*digests, self.text_or(test.row_checks, "no_row_checks"), *entries],
            [self.free(test.executor), *versions],
        )

    def requirement(self, row: m.Requirement) -> Row:
        proofs: Cell = []
        for one in row.evidence:
            section = one.removeprefix("section:")
            if section == one:
                proofs.append(_plain(one, f"test-{one}"))
            else:
                proofs.append(_plain(self.texts.section.get(section, section), f"sec-{section}"))
        return self.row(
            "",
            [self.free(row.requirement), self.sources((row.source,))],
            proofs,
            [self.free(row.text, self.note("author_assessment"))],
        )

    def limitations(self) -> list[Block]:
        rows = [
            self.row(f"lim-{row.id}", [_plain(row.id)], [self.free(row.text, self.origin(row))])
            for row in self.report.limitations.manual
        ]
        return [self.fixed(FIXED), self.table("", "id text", rows)]

    def references(self) -> list[Block]:
        rows: list[Row] = []
        for key, source in self.report.sources.items():
            ref = [_plain(source.ref)]
            if str(source.ref).startswith("customer:"):
                ref.append([self.note("customer_document")])
            read = [_plain(_day(source.read))]
            if source.via is not None:
                read.append(self.kind("Via", source.via))
            title = [self.free(source.title)]
            rows.append(self.row(f"src-{key}", [_strong(key)], title, ref, read))
        return [self.table("", "id text ref read", rows)]

    def attestation(self) -> list[Block]:
        found = self.report.attestation
        facts: list[tuple[str, Cell]] = [
            ("prepared", [self.free(found.prepared_by)]),
            ("reviewed", [self.text_or(found.reviewed_by, "no_reviewer")]),
            (
                "proof",
                self.either(
                    found.declaration_proof,
                    lambda x: [self.free(x.method), _plain(x.digest)],
                    "no_proof",
                ),
            ),
            ("payment", self.compensation()),
        ]
        return [self.facts(facts)]


def build_view(
    report: m.Readiness,
    summary: Summary,
    texts: Texts,
    remark: str | None = None,
    analysis: Callable[[View], list[Block]] | None = None,
) -> dict[str, Any]:
    """``remark``: the text about the analysis on the first page; ``analysis``: its section."""
    view = View(report, summary, texts)
    sections = {
        "summary": lambda: view.first_page(remark),
        "scope": view.scope,
        "inventory": view.inventory,
        "mapping": view.mapping,
        "gaps": view.gaps,
        **({} if analysis is None else {"analysis": lambda: analysis(view)}),
        "dataAndState": view.data,
        "cost": view.costs,
        "exitPlan": view.plan,
        "testPlan": view.tests,
        "evidence": view.evidence,
        "limitations": view.limitations,
        "sources": view.references,
        "attestation": view.attestation,
    }
    # Every section repeats both: a printed report comes apart into pages.
    notices = [view.text("confidential")]
    if report.meta.synthetic:
        notices.append(view.text("synthetic"))
    shown = [
        {"id": f"sec-{name}", "title": texts.section[name], "blocks": blocks()}
        for name, blocks in sections.items()
    ]
    return {"title": view.text("title"), "notices": notices, "sections": shown}
