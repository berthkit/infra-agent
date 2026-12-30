"""The rules between the sections of a readiness report, and redaction (plan Z2.7b.2a, part d).

``redaction_findings`` reads the file as it is written: resolved values, keys and comments.
``rule_findings`` reads the model before its lists are sorted, so a finding points at the
place in the file. Both only add findings; ``check_readiness`` gives no report with any.

A message is fixed text, and the field of a finding shows ``<key>`` in place of a key of the
file: a key can be the very identifier that has to go (condition 15). Lookups go through
dictionaries and sets, so the cost grows with the size of the file (condition 8).
"""

import re
from collections import defaultdict
from collections.abc import Iterable, Iterator
from typing import Final

from infra.domain.readiness import models as m
from infra.domain.readiness import values as v
from infra.domain.readiness.analysis import FIELD_NAMES
from infra.domain.readiness.switches import GAP, Hit, switch_hits
from infra.domain.results import Finding, Location
from infra.domain.tenancy.secrets import render_path
from infra.domain.yaml_input import DataPath, Parsed, Scalar

REDACTION: Final = "READINESS-REDACTION-001"
REF: Final = "READINESS-REF-001"
SOURCE: Final = "READINESS-SOURCE-001"
EQUIVALENT: Final = "READINESS-EQUIVALENT-001"
OPTION: Final = "READINESS-OPTION-001"
COST: Final = "READINESS-COST-001"
PLAN: Final = "READINESS-PLAN-001"
EVIDENCE: Final = "READINESS-EVIDENCE-001"

_HIDDEN = ""  # no field and no identifier, so a path shows <key>


def _finding(code: str, message: str, location: Location) -> Finding:
    return Finding(
        source="readiness", severity="error", code=code, message=message, location=location
    )


def _location(parsed: Parsed, path: DataPath, *, key: bool = False) -> Location:
    """Where ``path`` is written; ``key``: the last step is a key that must not be shown."""
    line, column = parsed.position(path) or (None, None)
    shown = [_HIDDEN if m.is_identifier_map(path[:n]) else step for n, step in enumerate(path)]
    if key:
        shown[-1] = _HIDDEN
    field = render_path(shown, FIELD_NAMES)
    return Location(path=parsed.path, line=line, column=column, field=field)


# --- redaction ----------------------------------------------------------------------------

# No letter or digit right before and right after: a number inside a digest is no account.
_START, _END = r"(?<![^\W_])", r"(?![^\W_])"
_IDENTIFIERS: Final = tuple(
    (what, re.compile(pattern, re.IGNORECASE))
    for what, pattern in (
        ("an ARN", rf"{_START}arn:[a-z0-9-]*:"),
        # \d also matches the digits of other scripts. Letters in front of the number
        # (acct123456789012) do not hide it, and no digest of the format has that form.
        (
            "the number of an account",
            rf"{_START}[^\W\d_]*\d{{4}}(?:[ -]?\d{{4}}){{2}}{_END}",
        ),
        ("a UUID", rf"{_START}[0-9a-f]{{8}}(?:-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}{_END}"),
        ("an e-mail address", r"[^\s@]@(?:[\w-]+\.)+[^\W\d_]{2,}"),
        # 17 digits stand after any prefix. 8 digits can be a date, so only after a known one.
        (
            "the identifier of an AWS resource",
            rf"{_START}(?:[a-z]+-[0-9a-f]{{17}}|(?:acl|aclassoc|ami|cgw|dopt|eipalloc|eipassoc|eni"
            rf"|fs|i|igw|nat|pcx|r|rtb|rtbassoc|sg|snap|subnet|vgw|vol|vpc|vpce|vpn)"
            rf"-[0-9a-f]{{8}}){_END}",
        ),
        ("the name of an AWS host", rf"{_START}amazonaws\.com{_END}"),
        ("an IPv4 address", r"(?<!\d)(?<!\d\.)\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)"),
    )
)
# The commit in the ref of a source: 12 hex digits of it can all be decimal.
_COMMIT = re.compile(r"(?<=@)[0-9a-f]{12,64}(?=:)")
_NEW_LINE = re.compile(r"\r\n|\r|\n")  # as the YAML reader counts lines


def _identifier(text: str) -> str | None:
    return next((what for what, pattern in _IDENTIFIERS if pattern.search(text)), None)


def _strings(node: object, path: DataPath = ()) -> Iterator[tuple[DataPath, bool, str]]:
    """Every key (True) and every text of the data, without amounts: they are numbers."""
    if isinstance(node, dict):
        for key, value in node.items():
            step = key if isinstance(key, (str, int)) else str(key)
            yield (*path, step), True, str(key)
            yield from _strings(value, (*path, step))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _strings(value, (*path, index))
    elif isinstance(node, str) and path[-1:] != ("amount",):
        is_ref = path[:1] == ("sources",) and path[-1] == "ref"
        yield path, False, _COMMIT.sub("", node) if is_ref else node


def _between(text: str, scalars: Iterable[Scalar]) -> Iterator[tuple[int, str]]:
    """The lines of the file without their keys and values: signs of YAML and comments."""
    cuts: dict[int, list[tuple[int, int | None]]] = defaultdict(list)
    for scalar in scalars:
        (first, start), (last, end) = scalar.start, scalar.end
        for line in range(first, last + 1):
            low = start - 1 if line == first else 0
            cuts[line].append((low, end - 1 if line == last else None))
    for number, line_text in enumerate(_NEW_LINE.split(text), 1):
        pieces, at = [], 0
        for low, high in cuts[number]:
            pieces.append(line_text[at:low])
            at = len(line_text) if high is None else high
        yield number, ",".join([*pieces, line_text[at:]])


def redaction_findings(text: str, parsed: Parsed) -> list[Finding]:
    """Identifiers of the account in a value, a key or a comment, also in a file whose shape
    is wrong. The patterns find a known form only; docs/formats/readiness.md says what they
    miss."""
    if parsed.data is None:
        return []
    message = "This looks like {}. Write a label in its place, e.g. account-1 or bucket-3."
    found = [
        _finding(REDACTION, message.format(what), _location(parsed, path, key=key))
        for path, key, value in _strings(parsed.data)
        if (what := _identifier(value)) is not None
    ]
    found.extend(
        _finding(REDACTION, message.format(what), Location(path=parsed.path, line=number))
        for number, rest in _between(text, parsed.scalars)
        if (what := _identifier(rest)) is not None
    )
    return found


# --- helpers of the rules -----------------------------------------------------------------


def _rows[R: m.Model](section: m.Rows[R] | m.NotAssessed) -> tuple[R, ...]:
    return section.rows if isinstance(section, m.Rows) else ()


def _steps(report: m.Readiness) -> tuple[m.Step, ...]:
    return report.exit_plan.steps if isinstance(report.exit_plan, m.ExitPlan) else ()


def _nodes(node: object, path: DataPath = ()) -> Iterator[tuple[DataPath, m.Model]]:
    """Every object of the report with its place in the file."""
    if isinstance(node, m.Model):
        yield path, node
        for name, info in type(node).model_fields.items():
            yield from _nodes(getattr(node, name), (*path, info.alias or name))
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _nodes(value, (*path, key))
    elif isinstance(node, tuple):
        for index, value in enumerate(node):
            yield from _nodes(value, (*path, index))


# --- identifiers --------------------------------------------------------------------------

# What the fields with an identifier point at. Fields that depend on the object (requires,
# evidence, source, pointOfNoReturn) are in _pointers.
_POINTS_AT: Final = {
    "item": "item",
    "items": "item",
    "from_": "item",
    "to": "item",
    "scope": "item",
    "sources": "source",
    "differences": "difference",
    "plan": "plan",
    "aws_sources": "source",
    "switch": "switch",
    "switches": "switch",
    "condition": "difference",
    "conditions": "difference",
}
_NOWHERE: Final = {
    "item": "No resource in inventory.items has this id. Correct it, or add the resource.",
    "source": "sources has no entry with this id. Correct it, or add the source.",
    "difference": "differences has no entry with this id. Correct it, or add the difference.",
    "gap": "No gap has this id. Correct it, or add the gap.",
    "step": "exitPlan has no step with this seq. Correct it, or add the step.",
    "plan": "testPlan has no row with this id. Correct it, or write null.",
    "test": "evidence.tests has no test with this id. Correct it, or name a section.",
    "switch": "switches has no entry with this id. Correct it, or add the setting.",
}
_STEP = re.compile(r"step-[0-9]+")


def _pointers(report: m.Readiness) -> Iterator[tuple[DataPath, str, str]]:
    """Every identifier that points at something: its place, the kind and the identifier."""
    for path, row in _nodes(report):
        for name, info in type(row).model_fields.items():
            value = getattr(row, name)
            here = (*path, info.alias or name)
            kind = _POINTS_AT.get(name)
            if isinstance(row, m.Requirement) and name == "source":
                kind = "source"
            elif isinstance(row, m.Requirement) and name == "evidence":
                kind = "test"
            elif name == "requires":
                kind = "gap"
            elif isinstance(row, m.Store) and name == "point_of_no_return" and value is not None:
                yield here, "step", f"step-{value}"
            if kind is not None and isinstance(value, str):
                yield here, kind, value
            elif kind is not None and isinstance(value, tuple):
                for index, one in enumerate(value):
                    if not isinstance(one, str) or one.startswith("section:"):
                        continue
                    is_step = isinstance(row, m.Step) and _STEP.fullmatch(one)
                    yield (*here, index), "step" if is_step and kind == "gap" else kind, one


def _identifiers(report: m.Readiness) -> Iterator[Hit]:
    items, tests = report.inventory.items, report.evidence.tests
    plans, steps = _rows(report.test_plan), _steps(report)
    source_costs, stores = _rows(report.cost.source), _rows(report.data_and_state.stores)
    once: list[tuple[DataPath, str, Iterable[object]]] = [
        (("inventory", "items"), "id", [row.id for row in items]),
        (("mapping",), "item", [row.item for row in report.mapping]),
        (("gaps",), "id", [row.id for row in report.gaps]),
        (("dataAndState", "stores", "rows"), "item", [row.item for row in stores]),
        (("cost", "source", "rows"), "item", [row.item for row in source_costs]),
        (("cost", "source", "rows"), "awsService", [row.aws_service for row in source_costs]),
        (("cost", "target", "rows"), "item", [row.item for row in _rows(report.cost.target)]),
        (("exitPlan", "steps"), "seq", [row.seq for row in steps]),
        (("testPlan", "rows"), "id", [row.id for row in plans]),
        (("evidence", "tests"), "id", [row.id for row in tests]),
        (("limitations", "manual"), "id", [row.id for row in report.limitations.manual]),
        (("switchAssessments",), "switch", [row.switch for row in report.switch_assessments]),
    ]
    for index, assessed in enumerate(report.switch_assessments):
        path: DataPath = ("switchAssessments", index, "options")
        once.append((path, "option", [effect.option for effect in assessed.options]))
        for number, effect in enumerate(assessed.options):
            switch = report.switches.get(assessed.switch)
            if switch is not None and effect.option not in switch.options:
                message = "The setting has no such option in switches. Correct it, or add it."
                yield REF, (*path, number, "option"), message
    for index, row in enumerate(report.mapping):
        conditions = [one.condition for one in row.conditions]
        once.append((("mapping", index, "conditions"), "condition", conditions))
        used = {row.option}  # the chosen option is no alternative to itself
        for number, other in enumerate(row.alternatives):
            if other.id in used:
                message = "This option is already in the row, chosen or as an alternative."
                yield REF, ("mapping", index, "alternatives", number, "id"), message
            used.add(other.id)
    for rows, field, values in once:
        seen: set[object] = set()
        for index, value in enumerate(values):
            if value is not None and value in seen:
                message = "An earlier row already has this value. Each stands once in this list."
                yield REF, (*rows, index, field), message
            seen.add(value)
    mapped = {row.item for row in report.mapping}
    for index, item in enumerate(items):
        if item.id not in mapped:
            message = "This resource has no row in mapping. Add one, also when it is not assessed."
            yield REF, ("inventory", "items", index, "id"), message
    known: dict[str, set[str]] = {
        "item": {row.id for row in items},
        "source": set(report.sources),
        "difference": set(report.differences),
        "gap": {row.id for row in report.gaps},
        "step": {f"step-{row.seq}" for row in steps},
        "plan": {row.id for row in plans},
        "test": {row.id for row in tests},
        "switch": set(report.switches),
    }
    for here, kind, one in _pointers(report):
        if one not in known[kind]:
            yield REF, here, _NOWHERE[kind]


# --- sources and origins ------------------------------------------------------------------


def _needs_source(row: m.Model) -> bool:
    """A fact, a number, a rating and a compared state of a parameter or a setting."""
    if getattr(row, "claim", None) == "fact":
        return True
    if isinstance(row, m.Difference):
        return row.kind == "fact"
    if isinstance(row, m.ParameterRow | m.SwitchOption):
        return row.state in {"same", "differs", "absent"}
    return isinstance(row, (m.KnownAmount, m.DataVolume, m.Equivalent, m.AspectEffect))


def _sources(report: m.Readiness) -> Iterator[Hit]:
    meta = report.meta
    for path, row in _nodes(report):
        if _needs_source(row) and not getattr(row, "sources", ()):
            message = (
                "This value needs a source: a fact, an amount, a volume, a rating and a compared "
                "parameter, setting or aspect name at least one entry of sources."
            )
            yield SOURCE, (*path, "sources"), message
        if isinstance(row, m.Condition) and (row.met == "unknown") == bool(row.sources):
            message = "The values yes and no need a source, and unknown has none."
            yield SOURCE, (*path, "sources"), message
        if isinstance(row, m.ProtectionEffect):
            carried = (row.effect == "loss", row.effect == "neutral")
            if carried != (bool(row.differences), bool(row.sources)):
                message = "loss has differences and no sources, neutral the reverse, unknown none."
                yield SOURCE, (*path, "effect"), message
        origin = getattr(row, "origin", None)
        if origin == "tool" and meta.mode == "manual":
            message = "A report with the mode manual has no value from the tool. Correct one."
            yield SOURCE, (*path, "origin"), message
        elif origin == "tool" and meta.tool_version is None:
            yield SOURCE, (*path, "origin"), "The origin tool needs meta.toolVersion."
        elif origin == "catalog" and meta.catalog_version is None:
            message = "The origin catalog needs meta.catalogVersion; a value of the author: manual."
            yield SOURCE, (*path, "origin"), message
        if isinstance(row, m.Monthly) and row.method == "billing" and origin != "customer":
            message = "An amount from billing comes from the customer: write the origin customer."
            yield SOURCE, (*path, "origin"), message


# --- ratings and gaps ---------------------------------------------------------------------


def _protections(option: m.Mapping | m.Alternative) -> Iterator[tuple[str, m.ProtectionEffect]]:
    for name in m.Profile.model_fields:
        effect = getattr(getattr(option, "profile", None), name, None)
        if isinstance(effect, m.ProtectionEffect):
            yield name, effect


def _proof(report: m.Readiness, path: DataPath, option: m.Mapping | m.Alternative) -> Iterator[Hit]:
    """M11: what excludes the rating of one option. ``otherTargets`` have no differences and
    do not count for the verdict, so they have no such rule."""
    if isinstance(option.equivalent, m.NotAssessed) or option.equivalent.value == "none":
        return
    facts = [
        index
        for index, one in enumerate(option.differences)
        if one in report.differences and report.differences[one].kind == "fact"
    ]
    if option.target_service is None:
        message = "Without a service of the target the rating is none, or it is not assessed."
        yield EQUIVALENT, (*path, "targetService"), message
    if option.equivalent.value == "partial":
        if not facts:
            message = "The rating partial needs a difference of the kind fact. Name what differs."
            yield EQUIVALENT, (*path, "differences"), message
        return
    for index in facts:
        message = "The rating full excludes a difference of the kind fact. Write partial."
        yield EQUIVALENT, (*path, "differences", index), message
    if isinstance(option, m.Mapping) and option.weaker:
        message = "The rating full excludes a weaker aspect. Write partial."
        yield EQUIVALENT, (*path, "weaker"), message
    for aspect, effect in _protections(option):
        if effect.effect != "neutral":
            message = "The rating full excludes a loss or an unknown effect of a protection."
            yield EQUIVALENT, (*path, "profile", aspect, "effect"), message
    if isinstance(option.parameters, m.NotAssessed):
        message = "The rating full needs the state of every parameter. Assess them or the rating."
        yield EQUIVALENT, (*path, "parameters", "status"), message
        return
    for index, row in enumerate(option.parameters.rows):
        here = (*path, "parameters", "rows", index, "state")
        if row.state == "not-applicable":
            if row.parameter in v.PROTECTIVE:
                message = (
                    "The rating full needs this protection in the state same; not-applicable is "
                    "no proof of it."
                )
                yield EQUIVALENT, here, message
        elif row.state != "same":
            message = (
                "The rating full excludes a parameter that differs, is absent or not assessed."
            )
            yield EQUIVALENT, here, message


def _ratings(report: m.Readiness) -> Iterator[Hit]:
    for index, row in enumerate(report.mapping):
        yield from _proof(report, ("mapping", index), row)
        for number, other in enumerate(row.alternatives):
            yield from _proof(report, ("mapping", index, "alternatives", number), other)


def _gaps(report: m.Readiness) -> Iterator[Hit]:
    """The gaps that a chosen option must have. A gap counts for its own resources only (W2)."""
    without_service = {i for gap in report.gaps if gap.kind == "no_equivalent" for i in gap.items}
    covered: dict[str, set[str]] = defaultdict(set)
    for gap in report.gaps:
        for item in gap.items:
            covered[item].update(gap.covers)
    for index, row in enumerate(report.mapping):
        path = ("mapping", index)
        rating = row.equivalent
        is_none = isinstance(rating, m.Equivalent) and rating.value == "none"
        if is_none and row.item not in without_service:
            message = "The rating none needs a gap of the kind no_equivalent for this resource."
            yield GAP, (*path, "equivalent", "value"), message
        rows = row.parameters.rows if isinstance(row.parameters, m.ParameterRows) else ()
        for number, one in enumerate(rows):
            missing = one.parameter in v.PROTECTIVE and one.state == "absent"
            if missing and one.parameter not in covered[row.item]:
                message = (
                    "This protection is absent at the target: add a gap for this resource with "
                    "the parameter in covers."
                )
                yield GAP, (*path, "parameters", "rows", number, "state"), message
        for number, aspect in enumerate(row.weaker):
            if aspect not in covered[row.item]:
                message = "A weaker aspect needs a gap for this resource with the aspect in covers."
                yield GAP, (*path, "weaker", number), message


def _options(report: m.Readiness) -> Iterator[Hit]:
    declared = report.meta.priority != "undeclared"
    service_of = {item.id: item.aws_service for item in report.inventory.items}
    sets: dict[tuple[str, str], set[str]] = {}
    for index, row in enumerate(report.mapping):
        path, reason = ("mapping", index), row.option_reason
        if reason.value == "priority" and not declared:
            message = "Nobody declared a priority in meta.priority. Declare it, or write default."
            yield OPTION, (*path, "optionReason", "value"), message
        if reason.text is None and (
            reason.value == "author" or (reason.value == "default" and declared)
        ):
            message = (
                "Write why this option was chosen: a choice of the author, and the default "
                "despite a priority, need a text."
            )
            yield OPTION, (*path, "optionReason", "text"), message
        unmet = any(one.met == "no" for one in row.conditions)
        if reason.value == "priority" and unmet:
            message = (
                "The resource does not meet a condition of this option, so the priority is no "
                "reason for it. Name another reason, or another option."
            )
            yield OPTION, (*path, "optionReason", "value"), message
        named = set(row.differences)
        for number, one in enumerate(row.conditions):
            found = report.differences.get(one.condition)
            fits = found is None or (one.condition in named and found.kind == "fact")
            if row.option is not None and not fits:
                message = "A condition is a fact that stands in differences of the same row."
                yield OPTION, (*path, "conditions", number, "condition"), message
        for aspect, effect in _protections(row):
            for number, key in enumerate(effect.differences):
                if key in report.differences and key not in named:
                    message = "A profile names only what stands in differences of the same row."
                    yield OPTION, (*path, "profile", aspect, "differences", number), message
        if row.option is None and row.profile is not None:
            yield OPTION, (*path, "profile"), "Without an option of the catalogue write null."
        if row.option is not None and row.item in service_of:
            mine = {one.condition for one in row.conditions}
            if sets.setdefault((service_of[row.item], row.option), mine) != mine:
                message = (
                    "An earlier resource of this service has other conditions for the same "
                    "option. Write the same list in both rows."
                )
                yield OPTION, (*path, "conditions"), message
        for name in ("weaker", "alternatives", "conditions"):
            if row.option is None and getattr(row, name):
                message = "Without an option of the catalogue this list is empty."
                yield OPTION, (*path, name), message


# --- costs, plan and evidence -------------------------------------------------------------


def _costs(report: m.Readiness) -> Iterator[Hit]:
    service_of = {item.id: item.aws_service for item in report.inventory.items}
    source, target = _rows(report.cost.source), _rows(report.cost.target)
    services = {row.aws_service for row in source if row.aws_service is not None}
    for index, row in enumerate(source):
        path = ("cost", "source", "rows", index)
        if (row.item is None) == (row.aws_service is None):
            message = "Exactly one of item and awsService has a value; the other one is null."
            yield COST, path, message
        elif row.item is not None and service_of.get(row.item) in services:
            message = (
                "Another row has the amount of the whole service of this resource, so it would "
                "count twice. Keep one of the two."
            )
            yield COST, (*path, "item"), message
    sides: tuple[tuple[str, tuple[m.SourceCost | m.TargetCost, ...]], ...] = (
        ("source", source),
        ("target", target),
    )
    for side, rows in sides:
        currency: str | None = None
        for index, one in enumerate(rows):
            if isinstance(one.monthly, m.UnknownAmount):
                continue
            currency = currency or one.monthly.currency
            if one.monthly.currency != currency:
                message = "All amounts of one side have one currency; infra converts none."
                yield COST, ("cost", side, "rows", index, "monthly", "currency"), message


def _plan(report: m.Readiness) -> Iterator[Hit]:
    steps = _steps(report)
    points = [index for index, step in enumerate(steps) if step.point_of_no_return]
    cutovers = [index for index, step in enumerate(steps) if step.kind == "cutover"]
    flag = "pointOfNoReturn"
    for index in points[1:]:
        message = "A plan has at most one point of no return."
        yield PLAN, ("exitPlan", "steps", index, flag), message
    if cutovers and (not points or steps[points[0]].kind != "cutover"):
        message = "In a plan with a cutover, the cutover is the point of no return."
        yield PLAN, ("exitPlan", "steps", (points or cutovers)[0], flag), message
    seq_of = {f"step-{step.seq}": step.seq for step in steps}
    for index, step in enumerate(steps):
        for number, one in enumerate(step.requires):
            if seq_of.get(one, 0) >= step.seq:
                message = "A step can only require an earlier step."
                yield PLAN, ("exitPlan", "steps", index, "requires", number), message
    others = {step.seq for step in steps if not step.point_of_no_return}
    for index, store in enumerate(_rows(report.data_and_state.stores)):
        if store.point_of_no_return in others:
            message = "This step is not the point of no return of exitPlan. Correct one of them."
            yield PLAN, ("dataAndState", "stores", "rows", index, flag), message


def _evidence(report: m.Readiness) -> Iterator[Hit]:
    if report.evidence.tested != any(t.result == "verified" for t in report.evidence.tests):
        message = "Must be true when a test has the result verified, and false when none has it."
        yield EVIDENCE, ("evidence", "tested"), message


_RULES: Final = (
    _identifiers,
    _sources,
    _ratings,
    _gaps,
    switch_hits,
    _options,
    _costs,
    _plan,
    _evidence,
)


def rule_findings(report: m.Readiness, parsed: Parsed) -> list[Finding]:
    """The findings of every rule; ``report`` has its lists as they are in the file."""
    return [
        _finding(code, message, _location(parsed, path))
        for rule in _RULES
        for code, path, message in rule(report)
    ]
