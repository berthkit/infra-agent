"""Facts of a stage for the tests of the table of transitions (plan Z1.11.1a)."""

from typing import Any

from infra.domain.stage import StageFacts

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
