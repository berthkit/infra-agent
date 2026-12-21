"""The table of transitions of a stage's status (ADR-013 r7) as data (plan Z1.11.1a).

``TRANSITIONS`` holds every edge of ADR-013 with its command and the name of its condition,
in the order of precedence: within one pair (status, command) the first row whose condition
holds wins. The rule "a command that sees a changed ``spec_hash`` records ``expanded``"
(ADR-013:33) is data too, one row per status and command. The page
``docs/formats/stage-transitions.md`` shows the same rows.

This module never imports ``infra.domain.log``: the log imports the statuses, so the table
takes pairs of statuses, not entries (plan, D1).
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Annotated, Final, Literal, NamedTuple, get_args

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator

from infra.domain.digests import Sha256Hex
from infra.domain.stage.status import STATUSES, Status

# The commands that change a status: the CLI path joined with "-" (``infra stage hold`` is
# ``stage-hold``). Reading and local commands have no row (ADR-013, ADR-017).
Command = Literal[
    "stage-new",
    "bootstrap",
    "spec-approve",
    "plan",
    "package",
    "guard",
    "verify",
    "stage-hold",
    "stage-resume",
    "retire",
]
COMMANDS: Final[tuple[Command, ...]] = get_args(Command)

# The target of ``stage resume`` when the spec_hash did not change: the status the stage had
# before the hold, the ``from`` of the entry ``-> held`` (plan, D6).
BEFORE_HOLD: Final = "before-hold"
Target = Status | Literal["before-hold"]

# The names of the conditions (the predicates of ``decide``). ``spec-hash-changed`` is the
# condition of the rule of ADR-013:33; ``Refused("spec-changed")`` is a refusal of
# ``retire`` and a different thing (review R2-D1).
Condition = Literal[
    "always",
    "bootstrap-stage",
    "approval-confirmed",
    "plan-to-package",
    "empty-plan-verified",
    "execution-proved",
    "verification-ok",
    "drift",
    "planned-first",
    "spec-hash-changed",
    "hold-hash-matches",
    "hold-hash-differs",
    "retirement-verified",
    "never-had-state",
    "retirement-plan-empty",
]


class Edge(NamedTuple):
    """One row: from ``source`` the ``command`` goes to ``target`` when ``condition`` holds."""

    source: Status
    command: Command
    target: Target
    condition: Condition


# The statuses a stage can change from (ADR-013: "any but retired and held").
ACTIVE: Final[tuple[Status, ...]] = (
    "planned",
    "expanded",
    "spec-approved",
    "package-ready",
    "applied",
    "verified",
)
# The closed list of ADR-013:33: the commands that record a changed spec_hash (plan, D3).
SPEC_CHANGE_COMMANDS: Final[tuple[Command, ...]] = (
    "spec-approve",
    "plan",
    "package",
    "guard",
    "verify",
)

TRANSITIONS: Final[tuple[Edge, ...]] = (
    # Row 1: stage new; bootstrap only for the stages bootstrap* (N-013-6 a). blueprint
    # expand writes no entry (plan, D4): the rule of a changed spec_hash covers it.
    Edge("planned", "stage-new", "expanded", "always"),
    Edge("planned", "bootstrap", "expanded", "bootstrap-stage"),
    Edge("expanded", "spec-approve", "spec-approved", "approval-confirmed"),
    Edge("spec-approved", "package", "package-ready", "plan-to-package"),
    Edge("spec-approved", "verify", "verified", "empty-plan-verified"),
    Edge("package-ready", "package", "package-ready", "plan-to-package"),
    Edge("package-ready", "verify", "applied", "execution-proved"),
    Edge("package-ready", "verify", "verified", "empty-plan-verified"),
    # A repair package after a failed verify, an interrupted apply or drift; also a stage
    # out of date when a repeated verify showed a difference (N-013-5).
    Edge("applied", "package", "package-ready", "plan-to-package"),
    # A retirement package first (ADR-035): before the row of a successful verify.
    Edge("applied", "verify", "retired", "retirement-verified"),
    Edge("applied", "verify", "verified", "verification-ok"),
    # A repeated verify with a difference ("drift") or another result "not verified".
    Edge("verified", "verify", "applied", "drift"),
    Edge("verified", "verify", "verified", "empty-plan-verified"),
    Edge("verified", "package", "package-ready", "plan-to-package"),
    # ADR-013:33: in planned by the status, elsewhere on a changed spec_hash (plan, D3).
    *(
        Edge(
            source,
            command,
            "expanded",
            "planned-first" if source == "planned" else "spec-hash-changed",
        )
        for source in ACTIVE
        for command in SPEC_CHANGE_COMMANDS
    ),
    *(Edge(source, "stage-hold", "held", "always") for source in ACTIVE),
    Edge("held", "stage-resume", BEFORE_HOLD, "hold-hash-matches"),
    Edge("held", "stage-resume", "expanded", "hold-hash-differs"),
    # A stage that never had a state (ADR-013:38, ADR-035); none from package-ready (N-013-6 c).
    *(Edge(source, "retire", "retired", "never-had-state") for source in ACTIVE[:3]),
    # A stage with a state and a retirement spec whose plan is empty (ADR-013:39).
    Edge("spec-approved", "retire", "retired", "retirement-plan-empty"),
    Edge("package-ready", "retire", "retired", "retirement-plan-empty"),
)


def _concrete(edge: Edge) -> tuple[tuple[Status, Status], ...]:
    if edge.target == BEFORE_HOLD:
        return tuple((edge.source, status) for status in ACTIVE)
    return ((edge.source, edge.target),)


# The pairs (from, to) the tool may write: those of ADR-013 without expanded -> expanded,
# which ``decide`` never returns (plan, D5).
TRANSITION_PAIRS: Final[frozenset[tuple[Status, Status]]] = frozenset(
    pair for edge in TRANSITIONS for pair in _concrete(edge) if pair != ("expanded", "expanded")
)

StageKind = Literal["bootstrap", "stage"]
Serial = Annotated[StrictInt, Field(ge=0)]


class StageFacts(BaseModel):
    """What a command knows when it asks ``decide``: explicit facts, no defaults.

    ``None`` means "this command does not count it"; a row that needs such a fact raises
    ValueError, and ``None`` never satisfies a condition. ``decide`` validates the facts
    again, so ``model_copy(update=...)`` with a wrong value is a ValueError (review D1).
    Callers take the facts from the decision log after the check of its chain and from the
    state, never from ``stage.yaml`` (untrusted, ADR-013 "source of truth"). An entry of the
    queue ``.infra/pending-log/`` is a source of the status only for the stage ``bootstrap``
    before its bucket, and never of ``has_state`` or of the proof of execution for the
    stages that depend on it (ADR-013:52-55).

    - ``recorded_spec_hash``: the ``spec_hash`` of the last status entry of the stage;
      ``None`` only in ``planned`` and in ``held`` after a hold from ``planned`` (D3, D6).
    - ``before_hold``: the ``from`` of the entry ``-> held``; only in ``held``.
    - ``plan_empty`` and ``verification_ok``: every row to ``verified`` needs both, so a
      plan that is not empty is never a passed verification (ADR-013 "Drift", review S1).
    - ``has_state``: the stage has a ``state record`` entry or a result of ``verify`` in the
      log (ADR-013:24, :38), never only a state object that exists now (review S3).
    - ``state_serial``, ``manifest_serial``, ``lineage_matches``, ``first_state_of_package``:
      the raw inputs of ``execution_proved`` (D7). ``manifest_serial`` is the ``serial`` of
      the ``package`` entry of the package in the log, or compared with it; never only the
      number in the manifest file of the working copy, which a lower number (7 to 3) would
      turn into a proof without an apply (review R2-W1). ``lineage_matches`` is computed by
      the caller after the state guard, and nobody asks ``decide`` after its refusal: with
      an empty plan ``False`` does not stop ``-> verified`` (review S4).
      ``first_state_of_package`` means that a ``state record`` entry took the first state of
      this package, after its ``guard`` entry with its ``plan_hash``.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    kind: StageKind
    spec_hash: Sha256Hex
    recorded_spec_hash: Sha256Hex | None
    before_hold: Status | None
    plan_empty: StrictBool | None
    checks_green: StrictBool | None
    approval_confirmed: StrictBool | None
    has_state: StrictBool | None
    verification_ok: StrictBool | None
    retirement_spec: StrictBool | None
    retirement_checks_ok: StrictBool | None
    state_serial: Serial | None
    manifest_serial: Serial | None
    lineage_matches: StrictBool | None
    first_state_of_package: StrictBool

    @field_validator("before_hold")
    @classmethod
    def _held_returns_to_an_active_status(cls, value: Status | None) -> Status | None:
        if value in ("held", "retired"):
            raise ValueError("before_hold must be a status a stage can be held from")
        return value


def current_status(last_to: Status | None) -> Status:
    """The status of a stage: the ``to`` of its last status entry; no entry is ``planned``."""
    return "planned" if last_to is None else last_to


def stage_kind(stage_id: str) -> StageKind:
    """``bootstrap`` for the stages ``bootstrap`` and ``bootstrap-<environment>``; the only
    place that tells the kind (ADR-035; no other stage starts with ``bootstrap``)."""
    return "bootstrap" if stage_id.startswith("bootstrap") else "stage"


def execution_proved(
    state_serial: int | None,
    manifest_serial: int | None,
    lineage_matches: bool,
    first_state_of_package: bool,
) -> bool:
    """Whether the state proves that this package ran (ADR-013, "proof of execution", D7).

    No state is no proof. Without a ``serial`` in the package's ``package`` entry (the first
    package of a stage without a state) the proof is the first state of this package taken
    by a ``state record`` entry. Otherwise the state must have the same ``lineage`` and a
    higher ``serial``, and the flag does not count. A higher serial proves a change of the
    state, not that this package made it; ``infra guard`` binds the apply to the package
    (ADR-044). A ``bool`` or a negative ``serial`` is a ValueError (review S2).
    """
    for serial in (state_serial, manifest_serial):
        if serial is not None and (type(serial) is not int or serial < 0):
            raise ValueError("a serial is a whole number of at least 0")
    if state_serial is None:
        return False
    if manifest_serial is None:
        return first_state_of_package is True
    return lineage_matches is True and state_serial > manifest_serial


def _need(value: bool | None, name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"the fact {name} is needed by this transition, true or false")
    return value is True


def _proved(f: StageFacts) -> bool:
    # A state and a known manifest serial need the lineage (review R2-W3): unknown is an
    # error; without one of the two the lineage does not count.
    if f.state_serial is None or f.manifest_serial is None:
        lineage = f.lineage_matches is True
    else:
        lineage = _need(f.lineage_matches, "lineage_matches")
    return execution_proved(f.state_serial, f.manifest_serial, lineage, f.first_state_of_package)


def _empty_plan_verified(f: StageFacts) -> bool:
    return (
        _need(f.plan_empty, "plan_empty")
        and _need(f.has_state, "has_state")
        and _need(f.verification_ok, "verification_ok")
        and not _need(f.retirement_spec, "retirement_spec")
    )


def _hold_hash_matches(f: StageFacts) -> bool:
    # A hold from planned carries no hash, so resume from it always records expanded and
    # never the pair held -> planned (D6, review R2-D2).
    return (
        f.before_hold != "planned"
        and f.recorded_spec_hash is not None
        and f.recorded_spec_hash == f.spec_hash
    )


_PREDICATES: Final[dict[Condition, Callable[[StageFacts], bool]]] = {
    "always": lambda f: True,
    "bootstrap-stage": lambda f: f.kind == "bootstrap",
    "approval-confirmed": lambda f: _need(f.approval_confirmed, "approval_confirmed"),
    "plan-to-package": lambda f: (
        not _need(f.plan_empty, "plan_empty") and _need(f.checks_green, "checks_green")
    ),
    "empty-plan-verified": _empty_plan_verified,
    "execution-proved": _proved,
    # A plan that is not empty is a difference, never a passed verification: a drift stays
    # until a verify shows none (ADR-013 "Drift", review S1).
    "verification-ok": lambda f: (
        _need(f.plan_empty, "plan_empty")
        and _need(f.verification_ok, "verification_ok")
        and not _need(f.retirement_spec, "retirement_spec")
    ),
    "drift": lambda f: (
        not _need(f.plan_empty, "plan_empty") or not _need(f.verification_ok, "verification_ok")
    ),
    "planned-first": lambda f: True,
    # None is "different" (D3): a hash nobody recorded is never the same.
    "spec-hash-changed": lambda f: f.recorded_spec_hash != f.spec_hash,
    "hold-hash-matches": _hold_hash_matches,
    "hold-hash-differs": lambda f: not _hold_hash_matches(f),
    "retirement-verified": lambda f: (
        _need(f.retirement_spec, "retirement_spec")
        and _need(f.retirement_checks_ok, "retirement_checks_ok")
    ),
    # ADR-013:38, review R2-W2: no state and a confirmed approval, both known.
    "never-had-state": lambda f: (
        not _need(f.has_state, "has_state") and _need(f.approval_confirmed, "approval_confirmed")
    ),
    "retirement-plan-empty": lambda f: (
        _need(f.has_state, "has_state")
        and _need(f.retirement_spec, "retirement_spec")
        and _need(f.plan_empty, "plan_empty")
        and _need(f.retirement_checks_ok, "retirement_checks_ok")
    ),
}


def condition_holds(condition: Condition, facts: StageFacts) -> bool:
    """Whether the condition of a row holds; ValueError when it needs an unknown fact."""
    return _PREDICATES[condition](facts)


HashSource = Literal["recorded", "current"]
RefusalKind = Literal["no-edge", "condition", "held", "retired", "bootstrap-retire", "spec-changed"]
StayReason = Literal["no-change", "not-applied", "use-retire", "nothing-to-record"]


@dataclass(frozen=True, slots=True)
class Step:
    """One entry to write. ``recorded``: the ``spec_hash`` of the last status entry;
    ``current``: the hash of the current spec, only for ``-> expanded`` and for
    ``expanded -> spec-approved`` (D14). The caller never chooses the hash itself."""

    source: Status
    target: Status
    spec_hash_source: HashSource


@dataclass(frozen=True, slots=True)
class Moved:
    """Write these entries, in this order (one or two)."""

    entries: tuple[Step, ...]


@dataclass(frozen=True, slots=True)
class Stayed:
    """Nothing to write, and the command did what it should."""

    reason: StayReason


@dataclass(frozen=True, slots=True)
class Refused:
    """The command may not change the status here; its code belongs to the command."""

    kind: RefusalKind


Outcome = Moved | Stayed | Refused


class Refusal(NamedTuple):
    """A refusal as data, checked before the rows of the pair (D8)."""

    source: Status
    command: Command
    condition: Condition
    kind: RefusalKind


REFUSALS: Final[tuple[Refusal, ...]] = (
    # ADR-035: infra retire of the stages bootstrap* ends with code 2.
    *(Refusal(source, "retire", "bootstrap-stage", "bootstrap-retire") for source in ACTIVE),
    # A changed spec is approved first: retire never carries a status onto it (ADR-043).
    Refusal("spec-approved", "retire", "spec-hash-changed", "spec-changed"),
    Refusal("package-ready", "retire", "spec-hash-changed", "spec-changed"),
)
_SPEC_CHANGE_CONDITIONS: Final = ("planned-first", "spec-hash-changed")


def _rows(status: Status, command: Command, *, spec_change: bool) -> tuple[Edge, ...]:
    return tuple(
        edge
        for edge in TRANSITIONS
        if (edge.source, edge.command) == (status, command)
        and (edge.condition in _SPEC_CHANGE_CONDITIONS) is spec_change
    )


def _step(edge: Edge, facts: StageFacts) -> Step:
    target = facts.before_hold if edge.target == BEFORE_HOLD else edge.target
    if target is None:
        raise ValueError("before_hold is needed to resume")
    confirm = (edge.source, target) == ("expanded", "spec-approved")
    return Step(edge.source, target, "current" if target == "expanded" or confirm else "recorded")


def _check(status: Status, facts: StageFacts) -> None:
    if status == "held":
        if facts.before_hold is None:
            raise ValueError("a held stage needs before_hold")
        if facts.recorded_spec_hash is None and facts.before_hold != "planned":
            raise ValueError("recorded_spec_hash is unknown only after a hold from planned")
    elif facts.before_hold is not None:
        raise ValueError("before_hold belongs only to a held stage")
    elif facts.recorded_spec_hash is None and status != "planned":
        raise ValueError("recorded_spec_hash is unknown only in planned")


def decide(status: Status, command: Command, facts: StageFacts) -> Outcome:
    """The outcome of ``command`` on a stage in ``status``: the only place of the rules.

    The steps are fixed, the rows are data (plan, D2): (0) ``retired`` and ``held`` refuse
    every command but ``stage-resume``, then ``REFUSALS``; (1) ``verify`` in
    ``package-ready`` settles the package first (proof -> ``applied``, ADR-013:33);
    (2) the row of a changed ``spec_hash`` records ``-> expanded`` (in ``planned`` always,
    D3; in ``expanded`` without an entry, D5); (3) the first own row of the status reached
    whose condition holds. Never more than two entries. An unknown status or command, facts
    that do not fit the status, or a fact a row needs and the caller left unknown, are a
    ValueError, never a move.
    """
    if status not in STATUSES or command not in COMMANDS:
        raise ValueError("unknown status or command")
    facts = StageFacts.model_validate(dict(facts))
    if status == "retired":
        return Refused("retired")
    _check(status, facts)
    if status == "held" and command != "stage-resume":
        return Refused("held")
    for refusal in REFUSALS:
        if (refusal.source, refusal.command) == (status, command) and condition_holds(
            refusal.condition, facts
        ):
            return Refused(refusal.kind)
    entries: list[Step] = []
    current = status
    if (
        command == "verify"
        and current == "package-ready"
        and condition_holds("execution-proved", facts)
    ):
        entries.append(Step("package-ready", "applied", "recorded"))
        current = "applied"
    for edge in _rows(current, command, spec_change=True):
        if current != "expanded" and condition_holds(edge.condition, facts):
            entries.append(_step(edge, facts))
            current = "expanded"
    own = _rows(current, command, spec_change=False)
    for edge in own:
        if condition_holds(edge.condition, facts):
            entries.append(_step(edge, facts))
            break
    if entries:
        return Moved(tuple(entries))
    return _no_move(status, command, facts, own)


def _no_move(status: Status, command: Command, facts: StageFacts, own: tuple[Edge, ...]) -> Outcome:
    """Why nothing is written: the closed lists of D10."""
    if command in ("plan", "guard"):
        return Stayed("nothing-to-record")
    if not own:
        return Refused("no-edge")
    if command == "package" and facts.plan_empty is True:
        return Stayed("no-change")
    if command == "verify":
        verified_but_retiring = (
            facts.retirement_spec is True
            and (facts.plan_empty, facts.has_state, facts.verification_ok) == (True, True, True)
            and any(edge.condition == "empty-plan-verified" for edge in own)
        )
        if verified_but_retiring:
            return Stayed("use-retire")
        if status == "package-ready" and facts.plan_empty is False:
            return Stayed("not-applied")
    return Refused("condition")


# The closed list of the problems of a history (D9), in the order they are checked.
HistoryRule = Literal[
    "unknown-status",
    "after-retired",
    "first-from",
    "chain",
    "not-a-transition",
    "resume-target",
]
HISTORY_RULES: Final[tuple[HistoryRule, ...]] = get_args(HistoryRule)


def history_problem(pairs: Sequence[tuple[Status, Status]]) -> str | None:
    """The first problem of the pairs (from, to) of one stage's status entries, or ``None``.

    The pairs come in the order of ``seq``: the first ``from`` is ``planned``, each ``from``
    is the previous ``to``, each pair is in ``TRANSITION_PAIRS``, a resume goes back to the
    status before its hold or to ``expanded``, and nothing follows ``retired`` (plan, D9).
    The problem is ``"pair <n>: <rule>"`` with ``n`` counted from 1 and the rule from
    ``HISTORY_RULES``; never a value of the log, which is untrusted.

    Each pair is a tuple or a list (as read from JSON) of two values; anything else is a
    ValueError of the caller (reviews D6, S5).

    ``None`` means the pairs agree with the table, not where they came from: it proves no
    status. The caller gives the pairs of one stage after the check of the log's chain, and
    applies the rule of the queue ``.infra/pending-log/`` itself.
    """
    previous: tuple[Status, Status] | None = None
    for number, pair in enumerate(pairs, start=1):
        rule = _history_rule(previous, pair)
        if rule is not None:
            return f"pair {number}: {rule}"
        previous = pair
    return None


def _history_rule(previous: tuple[Status, Status] | None, pair: object) -> HistoryRule | None:
    if not isinstance(pair, tuple | list) or len(pair) != 2:
        raise ValueError("each item of a history is a pair (from, to)")
    source, target = pair
    if source not in STATUSES or target not in STATUSES:
        return "unknown-status"
    if previous is None:
        if source != "planned":
            return "first-from"
    elif previous[1] == "retired":
        return "after-retired"
    elif source != previous[1]:
        return "chain"
    if (source, target) not in TRANSITION_PAIRS:
        return "not-a-transition"
    # A held source has a previous pair: the first one starts in planned.
    if previous is not None and source == "held" and target not in ("expanded", previous[0]):
        return "resume-target"
    return None
