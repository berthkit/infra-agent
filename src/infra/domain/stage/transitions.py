"""The table of transitions of a stage's status (ADR-013 r7) as data (plan Z1.11.1a).

``TRANSITIONS`` holds every edge of ADR-013 with its command and the name of its condition,
in the order of precedence: within one pair (status, command) the first row whose condition
holds wins. The rule "a command that sees a changed ``spec_hash`` records ``expanded``"
(ADR-013:33) is data too, one row per status and command. The page
``docs/formats/stage-transitions.md`` shows the same rows.

This module never imports ``infra.domain.log``: the log imports the statuses, so the table
takes pairs of statuses, not entries (plan, D1).
"""

from typing import Final, Literal, NamedTuple, get_args

from infra.domain.stage.status import Status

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
