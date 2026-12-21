"""The data of the table against ADR-013 r7, written out by hand (plan Z1.11.1a, I-1, D2, D5).

The oracle is the list of concrete pairs read from the table of ADR-013 (lines 21-39), with
"any but retired and held" and "held → the status before the hold" spelled out. It is not
derived from ``TRANSITIONS``, so a row added, removed or retargeted in the data fails here.
"""

from typing import get_args

from infra.domain.stage import COMMANDS, TRANSITION_PAIRS, TRANSITIONS, Command, Edge, Status
from infra.domain.stage.transitions import ACTIVE, BEFORE_HOLD, SPEC_CHANGE_COMMANDS, Condition

ORACLE: list[tuple[str, str]] = [
    # -> expanded: stage new / blueprint (row 1) and the rule of a changed spec_hash (row 13)
    ("planned", "expanded"),
    ("expanded", "expanded"),
    ("spec-approved", "expanded"),
    ("package-ready", "expanded"),
    ("applied", "expanded"),
    ("verified", "expanded"),
    ("held", "expanded"),
    # -> spec-approved
    ("expanded", "spec-approved"),
    ("held", "spec-approved"),
    # -> package-ready
    ("spec-approved", "package-ready"),
    ("package-ready", "package-ready"),
    ("applied", "package-ready"),
    ("verified", "package-ready"),
    ("held", "package-ready"),
    # -> applied
    ("package-ready", "applied"),
    ("verified", "applied"),
    ("held", "applied"),
    # -> verified
    ("spec-approved", "verified"),
    ("package-ready", "verified"),
    ("applied", "verified"),
    ("verified", "verified"),
    ("held", "verified"),
    # -> held
    ("planned", "held"),
    ("expanded", "held"),
    ("spec-approved", "held"),
    ("package-ready", "held"),
    ("applied", "held"),
    ("verified", "held"),
    # -> planned
    ("held", "planned"),
    # -> retired
    ("applied", "retired"),
    ("planned", "retired"),
    ("expanded", "retired"),
    ("spec-approved", "retired"),
    ("package-ready", "retired"),
]

SOURCES_OF_A_CHANGE: tuple[Status, ...] = (
    "planned",
    "expanded",
    "spec-approved",
    "package-ready",
    "applied",
    "verified",
)

SINGLE_ROWS = [
    Edge("planned", "stage-new", "expanded", "always"),
    Edge("planned", "bootstrap", "expanded", "bootstrap-stage"),
    Edge("expanded", "spec-approve", "spec-approved", "approval-confirmed"),
    Edge("spec-approved", "package", "package-ready", "plan-to-package"),
    Edge("spec-approved", "verify", "verified", "empty-plan-verified"),
    Edge("package-ready", "package", "package-ready", "plan-to-package"),
    Edge("package-ready", "verify", "applied", "execution-proved"),
    Edge("package-ready", "verify", "verified", "empty-plan-verified"),
    Edge("applied", "package", "package-ready", "plan-to-package"),
    Edge("applied", "verify", "retired", "retirement-verified"),
    Edge("applied", "verify", "verified", "verification-ok"),
    Edge("verified", "verify", "applied", "drift"),
    Edge("verified", "verify", "verified", "empty-plan-verified"),
    Edge("verified", "package", "package-ready", "plan-to-package"),
]
SPEC_CHANGE_ROWS = [
    Edge(
        source, command, "expanded", "planned-first" if source == "planned" else "spec-hash-changed"
    )
    for source in SOURCES_OF_A_CHANGE
    for command in ("spec-approve", "plan", "package", "guard", "verify")
]
HOLD_ROWS = [Edge(source, "stage-hold", "held", "always") for source in SOURCES_OF_A_CHANGE]
LAST_ROWS = [
    Edge("held", "stage-resume", "before-hold", "hold-hash-matches"),
    Edge("held", "stage-resume", "expanded", "hold-hash-differs"),
    Edge("planned", "retire", "retired", "never-had-state"),
    Edge("expanded", "retire", "retired", "never-had-state"),
    Edge("spec-approved", "retire", "retired", "never-had-state"),
    Edge("spec-approved", "retire", "retired", "retirement-plan-empty"),
    Edge("package-ready", "retire", "retired", "retirement-plan-empty"),
]


def concrete(edge: Edge) -> list[tuple[str, str]]:
    if edge.target == BEFORE_HOLD:
        return [(edge.source, status) for status in ACTIVE]
    return [(edge.source, edge.target)]


def test_the_rows_in_the_order_of_precedence() -> None:
    assert list(TRANSITIONS) == SINGLE_ROWS + SPEC_CHANGE_ROWS + HOLD_ROWS + LAST_ROWS


def test_the_pairs_of_the_table_are_the_pairs_of_adr_013() -> None:
    assert len(ORACLE) == len(set(ORACLE))
    assert {pair for edge in TRANSITIONS for pair in concrete(edge)} == set(ORACLE)


def test_the_pairs_the_tool_writes_leave_out_expanded_to_expanded() -> None:
    assert set(ORACLE) - TRANSITION_PAIRS == {("expanded", "expanded")}
    assert set(ORACLE) >= TRANSITION_PAIRS


def test_the_six_pairs_into_and_out_of_held() -> None:
    into = {pair for pair in TRANSITION_PAIRS if pair[1] == "held"}
    out = {pair for pair in TRANSITION_PAIRS if pair[0] == "held"}
    assert into == {
        ("planned", "held"),
        ("expanded", "held"),
        ("spec-approved", "held"),
        ("package-ready", "held"),
        ("applied", "held"),
        ("verified", "held"),
    }
    assert out == {
        ("held", "planned"),
        ("held", "expanded"),
        ("held", "spec-approved"),
        ("held", "package-ready"),
        ("held", "applied"),
        ("held", "verified"),
    }


def test_retired_has_no_way_out_and_nothing_enters_planned_but_resume() -> None:
    assert not [edge for edge in TRANSITIONS if edge.source == "retired"]
    assert {edge.source for edge in TRANSITIONS if edge.target == "planned"} == set()
    assert ("held", "planned") in TRANSITION_PAIRS


def test_the_commands_and_the_rule_of_a_changed_spec_hash() -> None:
    assert get_args(Command) == COMMANDS
    assert SPEC_CHANGE_COMMANDS == ("spec-approve", "plan", "package", "guard", "verify")
    assert set(ACTIVE) == set(SOURCES_OF_A_CHANGE)
    assert {edge.command for edge in TRANSITIONS} == set(COMMANDS)
    # plan and guard have no row of their own: they only record a changed spec_hash.
    own = {edge.command for edge in TRANSITIONS if edge not in SPEC_CHANGE_ROWS}
    assert set(COMMANDS) - own == {"plan", "guard"}


def test_every_condition_is_used() -> None:
    assert {edge.condition for edge in TRANSITIONS} == set(get_args(Condition))
