"""Facts of a stage, a replay of outcomes and the reduced domain of the tests of the table of
transitions (plan Z1.11.1a, D13)."""

from collections.abc import Iterator
from dataclasses import dataclass
from itertools import product
from typing import Any

from infra.domain.stage import (
    COMMANDS,
    STATUSES,
    Command,
    Moved,
    StageFacts,
    Status,
)
from infra.domain.stage.transitions import ACTIVE

A = "a" * 64
B = "b" * 64

# Every fact unknown: a test sets only what its rows read, so a fact a row needs and the
# test forgot is a ValueError, never a silent default.
UNKNOWN: dict[str, Any] = {
    "kind": "stage",
    "spec_hash": A,
    "recorded_spec_hash": A,
    "before_hold": None,
    "plan_empty": None,
    "checks_green": None,
    "approval_confirmed": None,
    "has_state": None,
    "verification_ok": None,
    "retirement_spec": None,
    "retirement_checks_ok": None,
    "state_serial": None,
    "manifest_serial": None,
    "lineage_matches": None,
    "first_state_of_package": False,
}


def facts(**update: Any) -> StageFacts:
    return StageFacts.model_validate(UNKNOWN | update)


PROVEN = {"plan_empty": True, "has_state": True, "verification_ok": True, "retirement_spec": False}
RETIRING = {"has_state": True, "retirement_spec": True, "plan_empty": True}

# condition: (facts that hit, facts that miss, the facts it needs on the way to the hit)
CASES: dict[str, tuple[dict[str, Any], dict[str, Any] | None, tuple[str, ...]]] = {
    "always": ({}, None, ()),
    "bootstrap-stage": ({"kind": "bootstrap"}, {"kind": "stage"}, ()),
    "approval-confirmed": (
        {"approval_confirmed": True},
        {"approval_confirmed": False},
        ("approval_confirmed",),
    ),
    "plan-to-package": (
        {"plan_empty": False, "checks_green": True},
        {"plan_empty": False, "checks_green": False},
        ("plan_empty", "checks_green"),
    ),
    "empty-plan-verified": (PROVEN, PROVEN | {"retirement_spec": True}, tuple(PROVEN)),
    "execution-proved": (
        {"state_serial": 8, "manifest_serial": 7, "lineage_matches": True},
        {"state_serial": 7, "manifest_serial": 7, "lineage_matches": True},
        ("lineage_matches",),
    ),
    "verification-ok": (
        {"plan_empty": True, "verification_ok": True, "retirement_spec": False},
        {"plan_empty": False, "verification_ok": True, "retirement_spec": False},
        ("plan_empty", "verification_ok", "retirement_spec"),
    ),
    "drift": (
        {"plan_empty": True, "verification_ok": False},
        {"plan_empty": True, "verification_ok": True},
        ("plan_empty", "verification_ok"),
    ),
    "planned-first": ({}, None, ()),
    "spec-hash-changed": ({"recorded_spec_hash": B}, {}, ()),
    "hold-hash-matches": (
        {"before_hold": "applied"},
        {"before_hold": "applied", "spec_hash": B},
        (),
    ),
    "hold-hash-differs": (
        {"before_hold": "applied", "spec_hash": B},
        {"before_hold": "applied"},
        (),
    ),
    "retirement-verified": (
        {"retirement_spec": True, "retirement_checks_ok": True},
        {"retirement_spec": True, "retirement_checks_ok": False},
        ("retirement_spec", "retirement_checks_ok"),
    ),
    "never-had-state": (
        {"has_state": False, "approval_confirmed": True},
        {"has_state": False, "approval_confirmed": False},
        ("has_state", "approval_confirmed"),
    ),
    "retirement-plan-empty": (
        RETIRING | {"retirement_checks_ok": True},
        RETIRING | {"plan_empty": False, "retirement_checks_ok": True},
        ("has_state", "retirement_spec", "plan_empty", "retirement_checks_ok"),
    ),
}


@dataclass(frozen=True)
class Stage:
    """A stage as its log would show it after the tool wrote the entries of each outcome
    with the hash its ``Step`` names."""

    status: Status = "planned"
    recorded: str | None = None
    before_hold: Status | None = None

    def facts(self, spec_hash: str, **update: Any) -> StageFacts:
        known = {"recorded_spec_hash": self.recorded, "before_hold": self.before_hold}
        return facts(spec_hash=spec_hash, **known | update)

    def after(self, outcome: Moved, spec_hash: str) -> Stage:
        stage = self
        for step in outcome.entries:
            assert step.source == stage.status
            recorded = spec_hash if step.spec_hash_source == "current" else stage.recorded
            before = step.source if step.target == "held" else None
            stage = Stage(step.target, recorded, before)
        return stage


# D13: the facts each command reads; the others stay unknown, so reading one of them is an
# error the domain shows. verify in package-ready also takes the classes of the proof.
RELEVANT: dict[Command, tuple[str, ...]] = {
    "stage-new": (),
    "bootstrap": (),
    "spec-approve": ("approval_confirmed",),
    "plan": (),
    "package": ("plan_empty", "checks_green"),
    "guard": (),
    "verify": (
        "plan_empty",
        "has_state",
        "verification_ok",
        "retirement_spec",
        "retirement_checks_ok",
    ),
    "stage-hold": (),
    "stage-resume": (),
    "retire": (
        "has_state",
        "approval_confirmed",
        "retirement_spec",
        "plan_empty",
        "retirement_checks_ok",
    ),
}
PROOF_CLASSES: tuple[dict[str, Any], ...] = (
    {},  # no state
    {"state_serial": 8, "manifest_serial": 7, "lineage_matches": True},  # higher
    {"state_serial": 7, "manifest_serial": 7, "lineage_matches": True},  # equal
    {"state_serial": 6, "manifest_serial": 7, "lineage_matches": True},  # lower
    {"state_serial": 8, "manifest_serial": 7, "lineage_matches": False},  # other lineage
    {"state_serial": 8, "manifest_serial": 7, "lineage_matches": None},  # unknown lineage
    {
        "state_serial": 7,
        "manifest_serial": 7,
        "lineage_matches": True,
        "first_state_of_package": True,
    },
    {"state_serial": 0, "first_state_of_package": True},  # the first state of this package
    {"state_serial": 0, "first_state_of_package": False},
)


def domain() -> Iterator[tuple[Status, Command, StageFacts]]:
    """Every status, command, kind, relation of the hashes and status before a hold, with
    every value (True, False, unknown) of the facts the command reads."""
    for status in STATUSES:
        for before in ACTIVE if status == "held" else (None,):
            for kind, recorded, command in product(("stage", "bootstrap"), (A, B, None), COMMANDS):
                names = RELEVANT[command]
                proofs = (
                    PROOF_CLASSES if (status, command) == ("package-ready", "verify") else ({},)
                )
                for values in product((True, False, None), repeat=len(names)):
                    for proof in proofs:
                        known = dict(zip(names, values, strict=True)) | proof
                        stage_facts = facts(
                            kind=kind, recorded_spec_hash=recorded, before_hold=before, **known
                        )
                        yield status, command, stage_facts
