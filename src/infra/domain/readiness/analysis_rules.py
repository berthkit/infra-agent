"""The checks of ``analysis`` in a readiness file (ADR-055, points 5 to 9).

Everything fails closed: one hit takes the whole part away, and nothing here corrects a value.
A hit has a code, a place in the file and a fixed text, never a value of the file. The checks
of one piece alone (``__all__``) let a caller that has no whole file yet use the same rules.
"""

from collections import Counter
from collections.abc import Callable, Iterator
from typing import Final

from infra.domain.human_file import HumanFile, validate_part
from infra.domain.readiness import analysis as a
from infra.domain.readiness import models as m
from infra.domain.readiness.model_names import known_model
from infra.domain.readiness.model_text import TextRules, text_problem
from infra.domain.readiness.switches import Hit, switch_rows
from infra.domain.yaml_input import DataPath

PROPOSAL: Final = "READINESS-PROPOSAL-001"
COMPLETE: Final = "READINESS-PROPOSAL-002"
TEXT: Final = "READINESS-TEXT-001"
REVIEW: Final = "READINESS-REVIEW-001"
DIGEST: Final = "READINESS-DIGEST-001"

# Whether a claim of the kind has to stand on something open. A kind without an entry here is
# a KeyError, so no kind works without its rule.
NEEDS_OPEN: Final[dict[str, bool]] = {"loss": True, "risk": False}

_PROPOSAL: Final[DataPath] = (a.ANALYSIS, "proposal")
_BLIND: Final[DataPath] = (a.ANALYSIS, "review", "blindList")
_RESULT: Final[DataPath] = (a.ANALYSIS, "review", "result")

_FORMAT = HumanFile(
    source="readiness",
    key_name_code="READINESS-SECRET-001",
    value_code="READINESS-SECRET-002",
    credentials="a readiness report never holds one.",
    field_names=a.FIELD_NAMES,
    quote_example="claim-1",
    selector_missing=lambda _: "This field is required: it selects the other fields of a ref.",
)

# ("switch", item, switch), ("condition", item, condition) or ("gap", id)
type _Target = tuple[str, ...]


def _target(ref: a.Ref) -> _Target:
    match ref:
        case a.SwitchRef():
            return ("switch", ref.item, ref.switch)
        case a.ConditionRef():
            return ("condition", ref.item, ref.condition)
        case a.GapRef():
            return ("gap", ref.gap)


class _Report:
    """What a claim can point at, by its target, and what of it needs a claim."""

    def __init__(self, report: m.Readiness) -> None:
        protections = {
            name
            for name, info in m.Profile.model_fields.items()
            if info.annotation is m.ProtectionEffect
        }
        self.items: dict[_Target, frozenset[str]] = {}
        self.open: set[_Target] = set()
        self.needed: dict[_Target, DataPath] = {}
        self.blockers: list[tuple[DataPath, m.Gap]] = []
        for row in switch_rows(report):
            target: _Target = ("switch", row.item, row.use.switch)
            self.items[target] = frozenset({row.item})
            if row.is_open:
                self.open.add(target)
                aspects = set() if row.switch is None else {*row.switch.aspects}
                if row.use.used == "yes" and aspects & protections:
                    self.needed[target] = (*row.path, "switch")
        for index, mapped in enumerate(report.mapping):
            for number, one in enumerate(mapped.conditions):
                target = ("condition", mapped.item, one.condition)
                self.items[target] = frozenset({mapped.item})
                if one.met != "yes":
                    self.open.add(target)
                    self.needed[target] = ("mapping", index, "conditions", number, "condition")
        for index, gap in enumerate(report.gaps):
            target = ("gap", gap.id)
            self.items[target] = frozenset(gap.items)
            self.open.add(target)
            if gap.severity == "blocker":
                self.blockers.append((("gaps", index, "id"), gap))

    def unnamed(self, named: set[_Target]) -> Iterator[DataPath]:
        """What needs a claim and has none; a blocker also has it through its rows."""
        yield from (path for target, path in self.needed.items() if target not in named)
        for path, gap in self.blockers:
            items, facts = {*gap.items}, {"switch": {*gap.switches}, "condition": {*gap.conditions}}
            through = any(
                kind != "gap" and rest[0] in items and rest[1] in facts[kind]
                for kind, *rest in named
            )
            if ("gap", gap.id) not in named and not through:
                yield path

    def refs(self, code: str, refs: tuple[a.Ref, ...], path: DataPath) -> Iterator[Hit]:
        for number, ref in enumerate(refs):
            if _target(ref) not in self.items:
                message = "This names no setting, condition or gap of the report."
                yield code, (*path, "refs", number), message


def _twice(code: str, ids: list[str], path: DataPath) -> Iterator[Hit]:
    for number, one in enumerate(ids):
        if one in ids[:number]:
            yield code, (*path, number, "id"), "An earlier entry already has this id."


def _text(text: str, text_rules: TextRules, path: DataPath) -> Iterator[Hit]:
    problem = text_problem(text, text_rules)
    if problem is not None:
        yield TEXT, (*path, "text"), f"A text of a model {problem}"


def _proposal(proposal: a.Proposal, report: m.Readiness, text_rules: TextRules) -> Iterator[Hit]:
    known, path = _Report(report), (*_PROPOSAL, "claims")
    yield from _twice(PROPOSAL, [one.id for one in proposal.claims], path)
    counted: Counter[str] = Counter()
    named: set[_Target] = set()
    for number, claim in enumerate(proposal.claims):
        here = (*path, number)
        yield from known.refs(PROPOSAL, claim.refs, here)
        yield from _text(claim.text, text_rules, here)
        targets = {_target(ref) for ref in claim.refs}
        named |= targets
        counted[claim.item] += 1
        if counted[claim.item] == a.CLAIMS_OF_ITEM_MAX + 1:
            message = f"A resource has at most {a.CLAIMS_OF_ITEM_MAX} claims."
            yield PROPOSAL, (*here, "item"), message
        if not any(claim.item in known.items.get(target, ()) for target in targets):
            message = "The resource of a claim is one of those that its refs name."
            yield PROPOSAL, (*here, "item"), message
        if NEEDS_OPEN[claim.kind] and not targets & known.open:
            message = (
                "A loss names an open setting, a condition that is not met or known, or a gap."
            )
            yield PROPOSAL, (*here, "refs"), message
    for place in known.unnamed(named):
        message = (
            "No claim names this. A used setting that is open and protects data, a condition "
            "that is not met or not known, and a blocker each need one."
        )
        yield COMPLETE, place, message


def _blind_list(blind: a.BlindList, report: m.Readiness, text_rules: TextRules) -> Iterator[Hit]:
    known, path = _Report(report), (*_BLIND, "combinations")
    yield from _twice(REVIEW, [one.id for one in blind.combinations], path)
    for number, one in enumerate(blind.combinations):
        yield from known.refs(REVIEW, one.refs, (*path, number))
        yield from _text(one.text, text_rules, (*path, number))


def _result(
    result: a.ReviewResult, proposal: a.Proposal, blind: a.BlindList, text_rules: TextRules
) -> Iterator[Hit]:
    path = (*_RESULT, "notes")
    yield from _twice(REVIEW, [one.id for one in result.notes], path)
    claims = {one.id for one in proposal.claims}
    for number, note in enumerate(result.notes):
        if note.claim_id not in claims:
            yield REVIEW, (*path, number, "claimId"), "A note names a claim of the proposal."
        if note.severity == "blocking":
            message = "A note that blocks is still open, so the claims are not ready."
            yield REVIEW, (*path, number, "severity"), message
        yield from _text(note.text, text_rules, (*path, number))
    combinations = {one.id for one in blind.combinations}
    for number, missed in enumerate(result.undescribed):
        if missed not in combinations:
            message = "This names a combination of blindList."
            yield REVIEW, (*_RESULT, "undescribed", number), message


def _record(part: a.Analysis, report: m.Readiness) -> Iterator[Hit]:
    """Two models, and digests that fit what stands in the file."""
    review, path = part.review, (a.ANALYSIS, "review")
    if known_model(review.author.model) == known_model(review.reviewer.model):
        message = "The reviewer is another model than the author, also under another name."
        yield REVIEW, (*path, "reviewer", "model"), message
    made = {
        "proposal": a.digest_of(part.proposal),
        "reviewResult": a.digest_of(review.result),
        "report": a.digest_of(report),
        "blindList": a.digest_of(review.blind_list),
    }
    noted = review.digests.model_dump(by_alias=True)
    accepted = review.acceptance.model_dump(by_alias=True)
    for name, digest in made.items():
        if noted[name] != digest:
            message = "The digest does not fit the file: this part changed after the review."
            yield DIGEST, (*path, "digests", name), message
        if accepted.get(name, digest) != digest:
            message = "The digest does not fit the file: this part changed after it was accepted."
            yield DIGEST, (*path, "acceptance", name), message


def _checked[M: m.Model](
    data: object, model: type[M], base: DataPath, rules: Callable[[M], Iterator[Hit]]
) -> tuple[M | None, tuple[Hit, ...]]:
    part, problems = validate_part(data, model, _FORMAT, base)
    if part is None:
        return None, tuple(
            (REVIEW if path[1:2] == ("review",) else PROPOSAL, path, message)
            for path, message in problems
        )
    hits = tuple(rules(part))
    return (None if hits else part), hits


def check_proposal(
    data: object, report: m.Readiness, text_rules: TextRules
) -> tuple[a.Proposal | None, tuple[Hit, ...]]:
    """The claims of the author alone."""
    return _checked(data, a.Proposal, _PROPOSAL, lambda one: _proposal(one, report, text_rules))


def check_blind_list(
    data: object, report: m.Readiness, text_rules: TextRules
) -> tuple[a.BlindList | None, tuple[Hit, ...]]:
    """The combinations that the reviewer named before it saw the claims."""
    return _checked(data, a.BlindList, _BLIND, lambda one: _blind_list(one, report, text_rules))


def check_review_result(
    data: object, proposal: a.Proposal, blind: a.BlindList, text_rules: TextRules
) -> tuple[a.ReviewResult | None, tuple[Hit, ...]]:
    """The notes of the reviewer, and the combinations that no claim describes."""
    return _checked(
        data, a.ReviewResult, _RESULT, lambda one: _result(one, proposal, blind, text_rules)
    )


def check_analysis(
    data: object, report: m.Readiness, text_rules: TextRules
) -> tuple[a.Analysis | None, tuple[Hit, ...]]:
    """The whole part of a file; None in its place with any hit."""

    def rules(part: a.Analysis) -> Iterator[Hit]:
        blind, result = part.review.blind_list, part.review.result
        yield from _proposal(part.proposal, report, text_rules)
        yield from _blind_list(blind, report, text_rules)
        yield from _result(result, part.proposal, blind, text_rules)
        yield from _record(part, report)

    return _checked(data, a.Analysis, (a.ANALYSIS,), rules)


digest_of = a.digest_of

# For a caller that has the pieces and no whole file yet.
__all__ = [
    "check_analysis",
    "check_blind_list",
    "check_proposal",
    "check_review_result",
    "digest_of",
]
