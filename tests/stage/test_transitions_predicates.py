"""Every condition of the table hits and misses; the proof of execution at its edges
(plan Z1.11.1a, D7, I-5, I-6, I-9; R2-W3).

A condition passes only on the value it asks for (``is True`` / ``is False``); a fact it
needs and does not have is a ValueError of the caller, never a pass or a silent miss.
"""

from typing import get_args

import pytest
from pydantic import ValidationError

from infra.domain.stage import (
    StageFacts,
    condition_holds,
    current_status,
    decide,
    execution_proved,
    stage_kind,
)
from infra.domain.stage.transitions import Condition
from stage_facts import CASES, UNKNOWN, facts


def test_every_condition_has_a_case() -> None:
    assert set(CASES) == set(get_args(Condition))


@pytest.mark.parametrize("condition", sorted(CASES))
def test_the_condition_hits_misses_and_needs_its_facts(condition: Condition) -> None:
    hit, miss, needed = CASES[condition]
    assert condition_holds(condition, facts(**hit)) is True
    if miss is not None:
        assert condition_holds(condition, facts(**miss)) is False
    for name in needed:
        with pytest.raises(ValueError, match=name):
            condition_holds(condition, facts(**(hit | {name: None})))


def test_a_stage_with_a_state_needs_no_approval_to_miss_never_had_state() -> None:
    assert condition_holds("never-had-state", facts(has_state=True)) is False


def test_resume_to_planned_never_comes_from_the_table() -> None:
    # review R2-D2: the pair held -> planned is in TRANSITION_PAIRS, decide never returns it.
    planned = facts(before_hold="planned")
    assert condition_holds("hold-hash-matches", planned) is False
    assert condition_holds("hold-hash-differs", planned) is True
    unknown = facts(before_hold="planned", recorded_spec_hash=None)
    assert condition_holds("hold-hash-matches", unknown) is False
    assert condition_holds("hold-hash-differs", unknown) is True


SERIALS = (None, 6, 7, 8)
PROOFS = {
    # no manifest serial: the first state of this package, whatever lineage says
    (6, None, True, True),
    (6, None, False, True),
    (7, None, True, True),
    (7, None, False, True),
    (8, None, True, True),
    (8, None, False, True),
    # a known manifest serial: the same lineage and a higher serial, the flag does not count
    (8, 7, True, True),
    (8, 7, True, False),
}


@pytest.mark.parametrize("state", SERIALS)
@pytest.mark.parametrize("manifest", (None, 7))
@pytest.mark.parametrize("lineage", (True, False))
@pytest.mark.parametrize("first", (True, False))
def test_the_proof_of_execution(
    state: int | None, manifest: int | None, lineage: bool, first: bool
) -> None:
    proved = execution_proved(state, manifest, lineage, first)
    assert proved is ((state, manifest, lineage, first) in PROOFS)


def test_the_flag_of_the_first_state_with_an_equal_serial_is_no_proof() -> None:
    # A second package without an apply: the state keeps serial 7 (plan, S1 a).
    assert execution_proved(7, 7, True, True) is False
    assert (
        condition_holds(
            "execution-proved",
            facts(
                state_serial=7, manifest_serial=7, lineage_matches=True, first_state_of_package=True
            ),
        )
        is False
    )


def test_unknown_lineage_with_a_known_manifest_serial_never_proves() -> None:
    # review R2-W3: the table refuses to guess, the function never proves on it.
    with pytest.raises(ValueError, match="lineage_matches"):
        condition_holds("execution-proved", facts(state_serial=9, manifest_serial=7))
    assert (
        condition_holds("execution-proved", facts(manifest_serial=7, first_state_of_package=True))
        is False
    )
    # Without a manifest serial lineage does not count, unknown or not.
    assert (
        condition_holds("execution-proved", facts(state_serial=1, first_state_of_package=True))
        is True
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("state_serial", True),
        ("state_serial", -1),
        ("manifest_serial", False),
        ("manifest_serial", -7),
        ("state_serial", "8"),
        ("plan_empty", "yes"),
        ("plan_empty", 1),
        ("first_state_of_package", None),
        ("before_hold", "held"),
        ("before_hold", "retired"),
        ("before_hold", "unknown"),
        ("kind", "bootstraps"),
        ("spec_hash", None),
        ("recorded_spec_hash", "A" * 64),
    ],
)
def test_facts_reject_a_wrong_value(field: str, value: object) -> None:
    with pytest.raises(ValidationError):
        StageFacts.model_validate(UNKNOWN | {field: value})


@pytest.mark.parametrize(
    ("status", "command", "update"),
    [
        ("expanded", "spec-approve", {"approval_confirmed": "no"}),
        ("expanded", "retire", {"has_state": "", "approval_confirmed": "false"}),
        ("package-ready", "verify", {"state_serial": True, "manifest_serial": False}),
        ("package-ready", "verify", {"state_serial": 8, "manifest_serial": -1}),
        ("held", "stage-resume", {"before_hold": "held"}),
    ],
)
def test_facts_changed_without_validation_are_checked_again(
    status: str, command: str, update: dict[str, object]
) -> None:
    # reviews D1, S2: model_copy(update=...) does not validate, decide does it again.
    known = facts(plan_empty=True, has_state=True, verification_ok=True, retirement_spec=False)
    with pytest.raises(ValueError):
        decide(status, command, known.model_copy(update=update))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="has_state"):
        condition_holds("never-had-state", facts().model_copy(update={"has_state": ""}))


@pytest.mark.parametrize("serials", [(True, False), (0, -1), (-1, None), ("8", 7)])
def test_the_proof_takes_only_serials(serials: tuple[object, object]) -> None:
    with pytest.raises(ValueError, match="serial"):
        execution_proved(*serials, True, False)  # type: ignore[arg-type]


def test_facts_have_no_defaults_and_no_extra_fields() -> None:
    for name in UNKNOWN:
        with pytest.raises(ValidationError):
            StageFacts.model_validate({k: v for k, v in UNKNOWN.items() if k != name})
    with pytest.raises(ValidationError):
        StageFacts.model_validate(UNKNOWN | {"proved": True})
    with pytest.raises(ValidationError):
        facts().model_copy().__setattr__("has_state", True)


@pytest.mark.parametrize(
    ("stage", "kind"),
    [
        ("bootstrap", "bootstrap"),
        ("bootstrap-prod", "bootstrap"),
        ("bootstrap-dev", "bootstrap"),
        ("data", "stage"),
        ("boot", "stage"),
        ("app-bootstrap", "stage"),
    ],
)
def test_the_kind_of_a_stage_comes_from_its_identifier(stage: str, kind: str) -> None:
    assert stage_kind(stage) == kind


def test_a_stage_without_entries_is_planned() -> None:
    assert current_status(None) == "planned"
    assert current_status("held") == "held"
