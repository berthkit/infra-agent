"""What ``decide`` must never do, checked without the data of the table (plan Z1.11.1a,
I-3, I-4, I-6, I-7, I-8, I-9, I-10, D6, D8, D14; reviews R2-W2).

The rules below are written from ADR-013, ADR-035 and ADR-043, not read from
``TRANSITIONS``: a row with a weaker condition, a wrong target or a hash from the files
where the log's hash belongs fails here even when the data and the interpreter agree.
"""

from collections import deque
from itertools import product
from typing import Any

import pytest

from infra.domain.stage import (
    COMMANDS,
    Command,
    Moved,
    Refused,
    StageFacts,
    Status,
    Step,
    decide,
    execution_proved,
    history_problem,
    stage_kind,
)
from infra.domain.stage.transitions import ACTIVE, SPEC_CHANGE_COMMANDS, HashSource
from stage_facts import PROOF_CLASSES, A, B, Stage, domain, facts

HIGHER: tuple[Status, ...] = ("spec-approved", "package-ready", "applied", "verified")


def allowed(step: Step, command: Command, f: StageFacts) -> bool:
    """Whether ADR-013 allows the step for the command and the facts (I-6)."""
    s, t = step.source, step.target
    same = f.recorded_spec_hash is not None and f.recorded_spec_hash == f.spec_hash
    if s == "held":
        back = t == f.before_hold and same and f.before_hold != "planned"
        return command == "stage-resume" and (t == "expanded" or back)
    if t == "expanded":
        return (
            (command in SPEC_CHANGE_COMMANDS and (s == "planned" or not same))
            or (command == "stage-new" and s == "planned")
            or (command == "bootstrap" and s == "planned" and f.kind == "bootstrap")
        )
    if t == "held":
        return command == "stage-hold"
    if t == "spec-approved":
        return command == "spec-approve" and s == "expanded" and f.approval_confirmed is True
    if t == "package-ready":
        return command == "package" and f.checks_green is True and f.plan_empty is False
    if t == "applied" and s == "package-ready":
        lineage = f.lineage_matches is True
        proof = execution_proved(
            f.state_serial, f.manifest_serial, lineage, f.first_state_of_package
        )
        return command == "verify" and proof
    if t == "applied":
        drift = f.plan_empty is False or f.verification_ok is False
        return command == "verify" and s == "verified" and drift
    if t == "verified":
        # review S1: a plan that is not empty is a difference, never a passed verification.
        state = s == "applied" or f.has_state is True
        return (
            command == "verify"
            and f.plan_empty is True
            and f.verification_ok is True
            and f.retirement_spec is False
            and state
        )
    if t == "retired":
        retiring = f.retirement_spec is True and f.retirement_checks_ok is True
        never = f.has_state is False and f.approval_confirmed is True
        emptied = f.has_state is True and f.plan_empty is True and retiring and same
        by_retire = f.kind == "stage" and (
            (never and s in ("planned", "expanded", "spec-approved"))
            or (emptied and s in ("spec-approved", "package-ready"))
        )
        return (command == "retire" and by_retire) or (
            command == "verify" and s == "applied" and retiring
        )
    return False


def hash_source(step: Step) -> str:
    """D14: the hash of the current spec only for -> expanded and its confirmation."""
    confirm = (step.source, step.target) == ("expanded", "spec-approved")
    return "current" if step.target == "expanded" or confirm else "recorded"


def test_every_step_is_allowed_by_its_conditions_and_names_its_hash() -> None:
    moved = 0
    for status, command, f in domain():
        try:
            outcome = decide(status, command, f)
        except ValueError:
            continue
        if isinstance(outcome, Moved):
            moved += 1
            for step in outcome.entries:
                assert allowed(step, command, f), (status, command, step, f)
                assert step.spec_hash_source == hash_source(step), (status, command, step)
    assert moved > 0


@pytest.mark.parametrize("command", SPEC_CHANGE_COMMANDS)
def test_held_and_retired_never_record_a_changed_spec(command: Command) -> None:
    # I-7: no entry -> expanded from held or retired, whatever the facts.
    for before in ACTIVE:
        for recorded in (A, None):
            known: dict[str, Any] = {"spec_hash": B, "recorded_spec_hash": recorded}
            if recorded is None and before != "planned":
                continue
            assert decide("held", command, facts(before_hold=before, **known)) == Refused("held")
    assert decide("retired", command, facts(spec_hash=B)) == Refused("retired")


@pytest.mark.parametrize("stage", ["bootstrap", "bootstrap-prod", "bootstrap-dev"])
def test_retire_of_a_bootstrap_stage_is_refused(stage: str) -> None:
    # I-9: the kind comes only from stage_kind; ADR-035: no way to retire a bootstrap.
    for status in ACTIVE:
        for has_state, plan_empty in product((True, False), repeat=2):
            stage_facts = facts(
                kind=stage_kind(stage),
                recorded_spec_hash=None if status == "planned" else A,
                has_state=has_state,
                approval_confirmed=True,
                retirement_spec=True,
                plan_empty=plan_empty,
                retirement_checks_ok=True,
            )
            assert decide(status, "retire", stage_facts) == Refused("bootstrap-retire")


@pytest.mark.parametrize("status", ["spec-approved", "package-ready"])
def test_retire_after_a_change_of_the_spec_is_refused(status: Status) -> None:
    retiring = {"has_state": True, "retirement_spec": True, "plan_empty": True}
    known = retiring | {"retirement_checks_ok": True, "approval_confirmed": True}
    assert decide(status, "retire", facts(**known)) == Moved((Step(status, "retired", "recorded"),))
    assert decide(status, "retire", facts(spec_hash=B, **known)) == Refused("spec-changed")


@pytest.mark.parametrize("status", ["planned", "expanded", "spec-approved"])
def test_retire_without_a_state_needs_a_confirmed_approval(status: Status) -> None:
    # review R2-W2 (ADR-013:38): has_state False and approval_confirmed True, both known.
    recorded = None if status == "planned" else A

    def retire(**known: Any) -> object:
        return decide(status, "retire", facts(recorded_spec_hash=recorded, **known))

    assert retire(has_state=False, approval_confirmed=True) == Moved(
        (Step(status, "retired", "recorded"),)
    )
    assert retire(has_state=False, approval_confirmed=False) != Moved(
        (Step(status, "retired", "recorded"),)
    )
    for known in ({"has_state": False}, {"approval_confirmed": True}):
        with pytest.raises(ValueError):
            retire(**known)


def test_a_drift_stays_until_a_verify_shows_no_difference() -> None:
    # review S1 (ADR-013 "Drift"): the same facts again never give verified back.
    drift = facts(plan_empty=False, has_state=True, verification_ok=True, retirement_spec=False)
    assert decide("verified", "verify", drift) == Moved((Step("verified", "applied", "recorded"),))
    assert decide("applied", "verify", drift) == Refused("condition")
    fixed = drift.model_copy(update={"plan_empty": True})
    assert decide("applied", "verify", fixed) == Moved((Step("applied", "verified", "recorded"),))


def test_a_hold_without_entries_resumes_to_expanded() -> None:
    # I-3: planned -> held carries no hash, resume records expanded with the current hash,
    # and one confirmation moves it on.
    hold = decide("planned", "stage-hold", facts(recorded_spec_hash=None))
    assert hold == Moved((Step("planned", "held", "recorded"),))
    stage = Stage().after(hold, A)
    assert stage == Stage("held", None, "planned")
    resume = decide("held", "stage-resume", stage.facts(A))
    assert resume == Moved((Step("held", "expanded", "current"),))
    stage = stage.after(resume, A)
    approve = decide("expanded", "spec-approve", stage.facts(A, approval_confirmed=True))
    assert approve == Moved((Step("expanded", "spec-approved", "current"),))


@pytest.mark.parametrize("command", SPEC_CHANGE_COMMANDS)
@pytest.mark.parametrize("recorded", [A, B, None])
def test_planned_records_expanded_first_whatever_the_hash(command: Command, recorded: str) -> None:
    outcome = decide(
        "planned", command, facts(recorded_spec_hash=recorded, approval_confirmed=False)
    )
    assert isinstance(outcome, Moved)
    assert outcome.entries[0] == Step("planned", "expanded", "current")


def test_an_unknown_recorded_hash_is_planned_or_a_hold_from_planned() -> None:
    # I-4: anywhere else a stage has a status entry with a hash.
    for status in ("expanded", *HIGHER):
        for command in COMMANDS:
            with pytest.raises(ValueError, match="recorded_spec_hash"):
                decide(status, command, facts(recorded_spec_hash=None))
    for before in ACTIVE[1:]:
        with pytest.raises(ValueError, match="recorded_spec_hash"):
            decide("held", "stage-resume", facts(recorded_spec_hash=None, before_hold=before))
    with pytest.raises(ValueError, match="before_hold"):
        decide("held", "stage-resume", facts())
    with pytest.raises(ValueError, match="before_hold"):
        decide("applied", "verify", facts(before_hold="applied"))


@pytest.mark.parametrize("before", ACTIVE[1:])
def test_resume_returns_only_to_the_same_spec(before: Status) -> None:
    same = decide("held", "stage-resume", facts(before_hold=before))
    # Back to expanded the hash is the same either way; every -> expanded is "current".
    source: HashSource = "current" if before == "expanded" else "recorded"
    assert same == Moved((Step("held", before, source),))
    other = decide("held", "stage-resume", facts(before_hold=before, spec_hash=B))
    assert other == Moved((Step("held", "expanded", "current"),))


# I-10: the property of ADR-043 on the reduced domain. A replay writes each step with the
# hash its Step names; a status at or above spec-approved must carry a hash that a
# confirmed spec-approve saw as the current one.
COMMAND_FACTS: dict[Command, list[dict[str, Any]]] = {
    "stage-new": [{}],
    "bootstrap": [{}, {"kind": "bootstrap"}],
    "spec-approve": [{"approval_confirmed": True}, {"approval_confirmed": False}],
    "plan": [{}],
    "guard": [{}],
    "package": [
        {"plan_empty": empty, "checks_green": green}
        for empty, green in product((True, False), repeat=2)
    ],
    "verify": [
        {
            "plan_empty": empty,
            "has_state": state,
            "verification_ok": ok,
            "retirement_spec": retiring,
            "retirement_checks_ok": True,
            **proof,
        }
        for empty, state, ok, retiring in product((True, False), repeat=4)
        for proof in PROOF_CLASSES
    ],
    "stage-hold": [{}],
    "stage-resume": [{}],
    "retire": [
        {
            "has_state": state,
            "approval_confirmed": True,
            "retirement_spec": True,
            "plan_empty": True,
            "retirement_checks_ok": True,
        }
        for state in (True, False)
    ],
}


Node = tuple[Stage, frozenset[str]]


def test_only_a_confirmed_spec_reaches_spec_approved_or_higher() -> None:
    start: Node = (Stage(), frozenset())
    graph: dict[Node, set[Node]] = {start: set()}
    todo = deque([start])
    while todo:
        node = todo.popleft()
        stage, confirmed = node
        if stage.status in HIGHER or (stage.status == "held" and stage.before_hold in HIGHER):
            assert stage.recorded in confirmed, (stage, confirmed)
        for spec_hash, command in product((A, B), COMMANDS):
            for known in COMMAND_FACTS[command]:
                try:
                    outcome = decide(stage.status, command, stage.facts(spec_hash, **known))
                except ValueError:
                    continue
                if not isinstance(outcome, Moved):
                    continue
                confirm = command == "spec-approve" and known.get("approval_confirmed") is True
                nxt = (
                    stage.after(outcome, spec_hash),
                    confirmed | ({spec_hash} if confirm else set()),
                )
                graph[node].add(nxt)
                if nxt not in graph:
                    graph[nxt] = set()
                    todo.append(nxt)
    assert {stage.status for stage, _ in graph} == {
        "planned",
        "expanded",
        "held",
        "retired",
        *HIGHER,
    }
    # The criterion again, with facts: every reachable stage but a retired one has a way to
    # verified.
    good = {node for node in graph if node[0].status == "verified"}
    grown = True
    while grown:
        more = {node for node, nexts in graph.items() if nexts & good} - good
        good |= more
        grown = bool(more)
    assert {node for node in graph if node[0].status != "retired"} <= good


# I-8: a log for each status a stage can be in before a command; held adds its own hold.
LOG: dict[Status, list[tuple[Status, Status]]] = {
    "planned": [],
    "expanded": [("planned", "expanded")],
    "spec-approved": [("planned", "expanded"), ("expanded", "spec-approved")],
}
LOG["package-ready"] = [*LOG["spec-approved"], ("spec-approved", "package-ready")]
LOG["applied"] = [*LOG["package-ready"], ("package-ready", "applied")]
LOG["verified"] = [*LOG["applied"], ("applied", "verified")]


def test_an_interrupted_move_agrees_with_the_table_and_the_command_again_ends_it() -> None:
    # I-8: a write that stops after the first entry leaves a history that agrees with the
    # table and a status no higher than intended: expanded, or the package settled as
    # applied on its own proof; the same command with the same facts writes exactly the rest.
    interrupted = 0
    for status, command, f in domain():
        try:
            outcome = decide(status, command, f)
        except ValueError:
            continue
        if not isinstance(outcome, Moved):
            continue
        before = f.before_hold
        log = LOG[status] if before is None else [*LOG[before], (before, "held")]
        steps = [(step.source, step.target) for step in outcome.entries]
        assert history_problem(log + steps) is None, (status, command, steps)
        if len(steps) == 1:
            continue
        interrupted += 1
        first = outcome.entries[0]
        assert history_problem(log + steps[:1]) is None
        assert first.target in ("expanded", "applied"), (status, command, steps)
        recorded = f.spec_hash if first.spec_hash_source == "current" else f.recorded_spec_hash
        again = f.model_copy(update={"recorded_spec_hash": recorded, "before_hold": None})
        assert decide(first.target, command, again) == Moved(outcome.entries[1:])
    assert interrupted > 0
