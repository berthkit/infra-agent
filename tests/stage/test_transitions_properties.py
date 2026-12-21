"""The criterion of acceptance of Z1.11.1a and the table of outcomes of ``decide``
(plan Z1.11.1a, "Cel", D2, D3, D5, D10, D13, I-2, I-11).

"An illegal transition ends with an error; an exhaustive test of properties: from every
status but retired there is a way to verified, retired has no way out, held allows only
resume, an edge to verified with a state and an empty plan for the statuses where verify
is allowed; reading commands have no edge and never write spec_hash" (the last clause:
``test_stage_boundaries.py``).
"""

from collections import deque
from typing import Any, get_args

import pytest

from infra.domain.stage import (
    COMMANDS,
    STATUSES,
    TRANSITION_PAIRS,
    TRANSITIONS,
    Command,
    Edge,
    Moved,
    Refused,
    StageFacts,
    Status,
    Stayed,
    Step,
    condition_holds,
    decide,
)
from infra.domain.stage.transitions import (
    ACTIVE,
    BEFORE_HOLD,
    SPEC_CHANGE_COMMANDS,
    RefusalKind,
    StayReason,
)
from stage_facts import PROVEN, A, B, Stage, domain, facts

HIGHER: tuple[Status, ...] = ("spec-approved", "package-ready", "applied", "verified")


def successors(status: Status) -> set[Status]:
    found: set[Status] = set()
    for edge in TRANSITIONS:
        if edge.source == status:
            found |= set(ACTIVE) if edge.target == BEFORE_HOLD else {edge.target}
    return found


@pytest.mark.parametrize("start", [status for status in STATUSES if status != "retired"])
def test_every_status_but_retired_has_a_way_to_verified_in_the_table(start: Status) -> None:
    seen, todo = {start}, deque([start])
    while todo:
        for nxt in successors(todo.popleft()) - seen:
            seen.add(nxt)
            todo.append(nxt)
    assert "verified" in seen


@pytest.mark.parametrize(("status", "command"), [("bogus", "plan"), ("applied", "guards")])
def test_an_unknown_status_or_command_is_an_error(status: Any, command: Any) -> None:
    # review D2: never Stayed or Refused for a status or a command outside the lists.
    with pytest.raises(ValueError, match="unknown"):
        decide(status, command, facts())


def test_retired_has_no_way_out() -> None:
    assert successors("retired") == set()
    for command in COMMANDS:
        for stage_facts in (
            facts(),
            facts(recorded_spec_hash=B, **PROVEN),
            facts(kind="bootstrap"),
        ):
            assert decide("retired", command, stage_facts) == Refused("retired")


def test_held_allows_only_resume() -> None:
    assert {edge.command for edge in TRANSITIONS if edge.source == "held"} == {"stage-resume"}
    for command in COMMANDS:
        if command != "stage-resume":
            held = facts(before_hold="verified", recorded_spec_hash=B)
            assert decide("held", command, held) == Refused("held")


@pytest.mark.parametrize("status", HIGHER)
def test_verify_with_a_state_and_an_empty_plan_ends_in_verified(status: Status) -> None:
    outcome = decide(status, "verify", facts(**PROVEN))
    assert isinstance(outcome, Moved)
    assert outcome.entries[-1].target == "verified"


VERIFIED_PATH: list[tuple[Command, dict[str, object]]] = [
    ("stage-new", {}),
    ("spec-approve", {"approval_confirmed": True}),
    ("package", {"plan_empty": False, "checks_green": True}),
    (
        "verify",
        {
            "state_serial": 0,
            "first_state_of_package": True,
            "plan_empty": True,
            "verification_ok": True,
            "retirement_spec": False,
        },
    ),
]


def run(stage: Stage, steps: list[tuple[Command, dict[str, object]]], spec_hash: str) -> Stage:
    for command, known in steps:
        outcome = decide(stage.status, command, stage.facts(spec_hash, **known))
        assert isinstance(outcome, Moved), (command, outcome)
        stage = stage.after(outcome, spec_hash)
    return stage


def test_a_new_stage_reaches_verified_step_by_step() -> None:
    # The proof of the first package: the first state, without a manifest serial.
    assert run(Stage(), VERIFIED_PATH, A) == Stage("verified", A, None)


def test_a_stage_held_without_entries_reaches_verified() -> None:
    held = run(Stage(), [("stage-hold", {}), ("stage-resume", {})], A)
    assert held == Stage("expanded", A, None)
    assert run(held, VERIFIED_PATH[1:], A) == Stage("verified", A, None)


# The table of outcomes (plan, D2): plan and guard (I-2).
@pytest.mark.parametrize("command", ["plan", "guard"])
def test_plan_and_guard_record_only_a_changed_spec_hash(command: Command) -> None:
    for status in ACTIVE[1:]:
        assert decide(status, command, facts()) == Stayed("nothing-to-record")
    for status in HIGHER:
        changed = decide(status, command, facts(recorded_spec_hash=B))
        assert changed == Moved((Step(status, "expanded", "current"),))
    assert decide("expanded", command, facts(recorded_spec_hash=B)) == Stayed("nothing-to-record")
    for recorded in (A, B, None):
        planned = decide("planned", command, facts(recorded_spec_hash=recorded))
        assert planned == Moved((Step("planned", "expanded", "current"),))
    assert decide("held", command, facts(before_hold="applied")) == Refused("held")
    assert decide("retired", command, facts()) == Refused("retired")


OUTCOMES: list[tuple[Status, Command, dict[str, Any], object]] = [
    # spec-approve: a change, an unconfirmed one, none outside expanded
    (
        "spec-approved",
        "spec-approve",
        {"recorded_spec_hash": B, "approval_confirmed": True},
        Moved(
            (
                Step("spec-approved", "expanded", "current"),
                Step("expanded", "spec-approved", "current"),
            )
        ),
    ),
    (
        "verified",
        "spec-approve",
        {"recorded_spec_hash": B, "approval_confirmed": False},
        Moved((Step("verified", "expanded", "current"),)),
    ),
    ("verified", "spec-approve", {"approval_confirmed": True}, Refused("no-edge")),
    ("expanded", "spec-approve", {"approval_confirmed": False}, Refused("condition")),
    # package and verify in expanded, with or without a change (D5)
    ("expanded", "package", {"recorded_spec_hash": B}, Refused("no-edge")),
    ("expanded", "verify", {}, Refused("no-edge")),
    # the commands of their own rows elsewhere
    ("expanded", "stage-resume", {}, Refused("no-edge")),
    ("spec-approved", "stage-new", {}, Refused("no-edge")),
    ("expanded", "bootstrap", {"kind": "bootstrap"}, Refused("no-edge")),
    ("applied", "retire", {"has_state": True}, Refused("no-edge")),
    ("verified", "retire", {"has_state": True}, Refused("no-edge")),
    ("planned", "bootstrap", {}, Refused("condition")),
    # named stays
    ("spec-approved", "package", {"plan_empty": True}, Stayed("no-change")),
    ("verified", "package", {"plan_empty": True}, Stayed("no-change")),
    (
        "package-ready",
        "verify",
        {"plan_empty": False, "state_serial": 7, "manifest_serial": 7, "lineage_matches": True},
        Stayed("not-applied"),
    ),
    ("spec-approved", "verify", PROVEN | {"retirement_spec": True}, Stayed("use-retire")),
    ("package-ready", "verify", PROVEN | {"retirement_spec": True}, Stayed("use-retire")),
    # every condition false where no stay is named (review D3)
    ("spec-approved", "verify", PROVEN | {"plan_empty": False}, Refused("condition")),
    (
        "applied",
        "verify",
        PROVEN | {"plan_empty": False, "verification_ok": False},
        Refused("condition"),
    ),
    (
        "applied",
        "verify",
        PROVEN | {"retirement_spec": True, "retirement_checks_ok": False},
        Refused("condition"),
    ),
]


@pytest.mark.parametrize(("status", "command", "known", "expected"), OUTCOMES)
def test_the_table_of_outcomes(
    status: Status, command: Command, known: dict[str, object], expected: object
) -> None:
    assert decide(status, command, facts(**known)) == expected


PROVED = {"state_serial": 8, "manifest_serial": 7, "lineage_matches": True}


@pytest.mark.parametrize(
    ("known", "after"),
    [
        ({"recorded_spec_hash": B}, Step("applied", "expanded", "current")),
        (
            {"retirement_spec": True, "retirement_checks_ok": True},
            Step("applied", "retired", "recorded"),
        ),
        (PROVEN, Step("applied", "verified", "recorded")),
        # review S1: a proof and a plan that is not empty settle only the package.
        (PROVEN | {"plan_empty": False}, None),
        (PROVEN | {"verification_ok": False}, None),
    ],
)
def test_verify_settles_the_package_first_and_never_writes_three(
    known: dict[str, object], after: Step | None
) -> None:
    outcome = decide("package-ready", "verify", facts(**PROVED | known))
    settle = Step("package-ready", "applied", "recorded")
    assert outcome == Moved((settle,) if after is None else (settle, after))


def _row_of(step: Step, command: Command, stage_facts: StageFacts) -> Edge:
    """The first row that explains the step: its source, command and target, and a
    condition that holds."""
    for edge in TRANSITIONS:
        target = stage_facts.before_hold if edge.target == BEFORE_HOLD else edge.target
        if (edge.source, edge.command, target) != (step.source, command, step.target):
            continue
        try:
            if condition_holds(edge.condition, stage_facts):
                return edge
        except ValueError:
            continue
    raise AssertionError(step)


CHECKED, ERRORS = 50976, 18653


def test_the_exhaustive_review_of_the_reduced_domain() -> None:
    """Closure, chain, determinism, at most two entries, closed lists, one row per key, and
    every row hit (plan, D13, I-11)."""
    hit: set[Edge] = set()
    checked = errors = 0
    for status, command, stage_facts in domain():
        checked += 1
        try:
            outcome = decide(status, command, stage_facts)
        except ValueError:
            errors += 1
            continue
        assert outcome == decide(status, command, stage_facts)
        _check_one_row_per_key(status, command, stage_facts)
        if isinstance(outcome, Stayed):
            assert outcome.reason in get_args(StayReason)
            continue
        if isinstance(outcome, Refused):
            assert outcome.kind in get_args(RefusalKind)
            continue
        assert 1 <= len(outcome.entries) <= 2
        source = status
        for step in outcome.entries:
            assert step.source == source
            assert (step.source, step.target) in TRANSITION_PAIRS
            hit.add(_row_of(step, command, stage_facts))
            source = step.target
    assert (checked, errors) == (CHECKED, ERRORS)
    never = {edge for edge in TRANSITIONS if (edge.source, edge.target) == ("expanded", "expanded")}
    assert set(TRANSITIONS) - hit == never
    assert len(never) == len(SPEC_CHANGE_COMMANDS)


def _check_one_row_per_key(status: Status, command: Command, stage_facts: StageFacts) -> None:
    """At most one own row of a key holds; verify in package-ready settles the package
    before its other row (step 1 of decide), so the proof may hold next to it."""
    holding = []
    for edge in TRANSITIONS:
        if (edge.source, edge.command) != (status, command) or (
            edge.target == "expanded" and (edge.condition in ("planned-first", "spec-hash-changed"))
        ):
            continue
        try:
            if condition_holds(edge.condition, stage_facts):
                holding.append(edge.condition)
        except ValueError:
            continue
    if (status, command) == ("package-ready", "verify") and "execution-proved" in holding:
        holding.remove("execution-proved")
    assert len(holding) <= 1, (status, command, holding)
