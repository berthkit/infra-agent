"""The closed tables of actions and modes (plan Z1.8.1, D1; review r2, C17).

The expected lists are written out here, not taken from the table under test.
"""

import pytest

from infra.domain.approval.resource import action_of
from infra.domain.plan.actions import (
    ALLOWED_PAIRS,
    PLAN_ACTION_NAMES,
    PLAN_ACTIONS,
    planned_action,
)

# OpenTofu 1.13.12, actionString in internal/command/jsonplan/plan.go (research F4).
NINE = {
    ("no-op",): "no-op",
    ("create",): "create",
    ("read",): "read",
    ("update",): "update",
    ("delete",): "delete",
    ("delete", "create"): "delete-create",
    ("create", "delete"): "create-delete",
    ("forget",): "forget",
    ("forget", "create"): "forget-create",
}
MANAGED = sorted(actions for actions in NINE if actions != ("read",))


def test_the_table_is_the_nine_lists_and_nothing_else() -> None:
    assert dict(PLAN_ACTIONS) == NINE
    assert set(PLAN_ACTION_NAMES) == set(NINE.values())
    assert len(PLAN_ACTION_NAMES) == 9


def test_the_pairs_are_written_out() -> None:
    expected = {("data", ("read",))} | {("managed", a) for a in MANAGED}
    assert set(ALLOWED_PAIRS) == expected


@pytest.mark.parametrize("actions", MANAGED)
def test_a_managed_resource_has_every_list_but_read(actions: tuple[str, ...]) -> None:
    assert planned_action("managed", actions) == NINE[actions]
    assert planned_action("data", actions) is None


def test_a_data_source_only_reads() -> None:
    assert planned_action("data", ("read",)) == "read"
    assert planned_action("managed", ("read",)) is None


@pytest.mark.parametrize("mode", ["ephemeral", "Managed", "", "data ", "resource"])
@pytest.mark.parametrize("actions", sorted(NINE))
def test_a_mode_outside_the_table_never_passes(mode: str, actions: tuple[str, ...]) -> None:
    """C17: the lock of the mode holds with every known list."""
    assert planned_action(mode, actions) is None


@pytest.mark.parametrize(
    "actions",
    [
        (),
        ("open",),
        ("delete", "delete"),
        ("create", "forget"),
        ("no-op", "create"),
        ("Create",),
        ("create ",),
        ("read", "read"),
        ("forget", "create", "delete"),
    ],
)
def test_a_list_outside_the_table_never_passes(actions: tuple[str, ...]) -> None:
    for mode in ("managed", "data"):
        assert planned_action(mode, actions) is None


def test_the_approvals_name_their_six_lists_like_the_table() -> None:
    """D10: the six lists of approvals mean the same action here; the other three are not
    approvable there (no-op, read and forget-create)."""
    named = {actions: action_of(list(actions)) for actions in NINE}
    assert {a: n for a, n in named.items() if n is not None} == {
        a: n for a, n in NINE.items() if a not in {("no-op",), ("read",), ("forget", "create")}
    }
