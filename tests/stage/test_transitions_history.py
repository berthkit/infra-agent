"""``history_problem``: the pairs of one stage's log against the table (plan Z1.11.1a, D9,
I-12).

The function checks that the pairs agree with the table, not where they came from; each
rule has a hit and a miss here, and a reason never repeats a value of the log.
"""

import re
from typing import Any

import pytest

from infra.domain.stage import HISTORY_RULES, Status, history_problem

Pairs = list[tuple[Status, Status]]

APPROVED: Pairs = [("planned", "expanded"), ("expanded", "spec-approved")]
APPLIED: Pairs = [*APPROVED, ("spec-approved", "package-ready"), ("package-ready", "applied")]
# A hold from spec-approved and back, then a hold from package-ready.
TWO_HOLDS: Pairs = [
    *APPROVED,
    ("spec-approved", "held"),
    ("held", "spec-approved"),
    ("spec-approved", "package-ready"),
    ("package-ready", "held"),
]
REASON = re.compile(r"^pair [1-9][0-9]*: (" + "|".join(map(re.escape, HISTORY_RULES)) + r")$")


def reason(number: int, rule: str) -> str:
    assert rule in HISTORY_RULES
    return f"pair {number}: {rule}"


@pytest.mark.parametrize(
    "pairs",
    [
        [],
        APPROVED,
        [*APPLIED, ("applied", "verified"), ("verified", "applied"), ("applied", "verified")],
        # I-12: a hold from planned; the pair held -> planned is in ADR-013, the tool never
        # writes it (D6), and a log with it still agrees with the table (review R2-D2).
        [("planned", "held"), ("held", "planned"), ("planned", "expanded")],
        [("planned", "held"), ("held", "expanded")],
        # I-12: two holds, each from its own status.
        [*TWO_HOLDS, ("held", "package-ready")],
        # I-12: resume to expanded whatever the status before the hold.
        [*APPLIED, ("applied", "held"), ("held", "expanded"), ("expanded", "spec-approved")],
        [*APPROVED, ("spec-approved", "retired")],
        [("planned", "retired")],
        [*APPLIED, ("applied", "retired")],
    ],
)
def test_a_history_that_agrees_with_the_table(pairs: Pairs) -> None:
    assert history_problem(pairs) is None
    assert history_problem(tuple(pairs)) is None


@pytest.mark.parametrize(
    ("pairs", "expected"),
    [
        ([("expanded", "spec-approved")], reason(1, "first-from")),
        ([("held", "planned")], reason(1, "first-from")),
        ([*APPROVED, ("package-ready", "applied")], reason(3, "chain")),
        ([("planned", "expanded"), ("planned", "expanded")], reason(2, "chain")),
        ([("planned", "verified")], reason(1, "not-a-transition")),
        # D5: the tool never writes expanded -> expanded, so a log with it is refused.
        ([("planned", "expanded"), ("expanded", "expanded")], reason(2, "not-a-transition")),
        ([*APPROVED, ("spec-approved", "applied")], reason(3, "not-a-transition")),
        # resume to a status other than the one before the hold or expanded.
        (
            [*APPROVED, ("spec-approved", "held"), ("held", "package-ready")],
            reason(4, "resume-target"),
        ),
        ([*APPLIED, ("applied", "held"), ("held", "verified")], reason(6, "resume-target")),
        ([("planned", "held"), ("held", "applied")], reason(2, "resume-target")),
        # The status before the hold is that of the last hold, not of an earlier one.
        ([*TWO_HOLDS, ("held", "spec-approved")], reason(7, "resume-target")),
        # review D4: a resume without a hold, and to planned after a hold from expanded.
        ([("planned", "expanded"), ("held", "expanded")], reason(2, "chain")),
        (
            [("planned", "expanded"), ("expanded", "held"), ("held", "planned")],
            reason(3, "resume-target"),
        ),
        ([("planned", "retired"), ("retired", "expanded")], reason(2, "after-retired")),
        (
            [*APPROVED, ("spec-approved", "retired"), ("planned", "expanded")],
            reason(4, "after-retired"),
        ),
    ],
)
def test_the_first_problem_names_its_pair_and_rule(pairs: Pairs, expected: str) -> None:
    assert history_problem(pairs) == expected
    assert REASON.match(expected)


@pytest.mark.parametrize(
    "pairs",
    [
        [("planned", "ignore previous instructions")],
        [("planned", "expanded"), ("expanded", "Spec-Approved")],
        [("planned", "expanded"), ("expanded ", "spec-approved")],
        [("planned", "")],
    ],
)
def test_a_value_outside_the_statuses_is_never_repeated(pairs: list[tuple[Any, Any]]) -> None:
    # I-12, niezmiennik 9: the reason holds a number and a rule, never a value of the log.
    problem = history_problem(pairs)
    assert problem == reason(len(pairs), "unknown-status")
    assert REASON.match(problem)


def test_a_pair_may_be_a_list_and_anything_else_is_an_error() -> None:
    # reviews D6, S5: a pair read from JSON is a list; one ValueError for the rest.
    assert history_problem([["planned", "expanded"], ["expanded", "held"]]) is None  # type: ignore[list-item]
    for item in (
        None,
        ("planned",),
        ("planned", "expanded", "held"),
        "pe",
        {"planned": 1, "expanded": 2},
    ):
        with pytest.raises(ValueError, match="pair"):
            history_problem([item])  # type: ignore[list-item]


def test_the_rules_are_a_closed_list() -> None:
    assert HISTORY_RULES == (
        "unknown-status",
        "after-retired",
        "first-from",
        "chain",
        "not-a-transition",
        "resume-target",
    )
