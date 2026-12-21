"""The types of a read plan: no values, counts that agree with the changes (plan Z1.8.1, D4)."""

from typing import Any

import pytest
from pydantic import ValidationError

from infra.domain.plan.changes import ActionCounts, PlanChanges, PlannedChange

SHA = "0" * 64


def change(address: str = "terraform_data.a", **fields: Any) -> PlannedChange:
    values: dict[str, Any] = {
        "address": address,
        "previous_address": None,
        "module_address": None,
        "mode": "managed",
        "type": "terraform_data",
        "name": address.rpartition(".")[2].partition("[")[0],
        "provider_name": "terraform.io/builtin/terraform",
        "deposed": None,
        "action": "create",
        "action_reason": None,
        "importing": False,
    }
    return PlannedChange(**(values | fields))


def plan(*changes: PlannedChange, counts: ActionCounts | None = None) -> PlanChanges:
    return PlanChanges(
        format_version="1.2",
        terraform_version="1.13.12",
        source_sha256=SHA,
        changes=changes,
        counts=ActionCounts.of(changes) if counts is None else counts,
    )


def test_the_change_carries_no_value() -> None:
    """D4, mutation 7: exactly these fields, none of before, after or their kin."""
    assert set(PlannedChange.model_fields) == {
        "address",
        "previous_address",
        "module_address",
        "mode",
        "type",
        "name",
        "provider_name",
        "deposed",
        "action",
        "action_reason",
        "importing",
    }
    with pytest.raises(ValidationError):
        change(after={"input": "x"})


def test_the_counts_of_every_action_and_of_imports() -> None:
    changes = (
        change("data.terraform_remote_state.e", mode="data", action="read"),
        change("terraform_data.a", action="no-op", importing=True),
        change("terraform_data.b", action="delete-create"),
        change("terraform_data.c", action="create-delete"),
        change("terraform_data.c", action="delete", deposed="00000001"),
        change("terraform_data.d", action="forget-create"),
    )
    counts = ActionCounts.of(changes)
    assert counts.model_dump() == {
        "no_op": 1,
        "create": 0,
        "read": 1,
        "update": 0,
        "delete": 1,
        "delete_create": 1,
        "create_delete": 1,
        "forget": 0,
        "forget_create": 1,
        "imports": 1,
    }
    assert counts.replace == 2
    assert plan(*changes).counts == counts


def test_counts_that_disagree_with_the_changes_are_refused() -> None:
    """Mutation 12."""
    one = change()
    with pytest.raises(ValidationError, match="counts"):
        plan(one, counts=ActionCounts.of(()))
    with pytest.raises(ValidationError, match="counts"):
        plan(counts=ActionCounts.of((one,)))


def test_the_changes_are_sorted_by_address_and_deposed_without_repeats() -> None:
    """C5: the current and a deposed object of one address are two changes; mutation 11."""
    current = change("terraform_data.a", action="no-op")
    deposed = change("terraform_data.a", action="delete", deposed="00000001")
    assert plan(current, deposed).changes == (current, deposed)
    for wrong in ((deposed, current), (current, current), (deposed, deposed)):
        with pytest.raises(ValidationError, match="sorted"):
            plan(*wrong)


def test_a_data_source_only_reads_and_a_resource_never() -> None:
    with pytest.raises(ValidationError):
        change("data.x.y", mode="data", action="delete")
    with pytest.raises(ValidationError):
        change(action="read")
    with pytest.raises(ValidationError):
        change(mode="ephemeral")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("source_sha256", "0" * 63),
        ("source_sha256", "A" * 64),
        ("terraform_version", "1.13"),
        ("terraform_version", "1.13.12 "),
        ("format_version", "1.3"),
    ],
)
def test_the_plan_fields_have_their_form(field: str, value: str) -> None:
    values: dict[str, Any] = {
        "format_version": "1.2",
        "terraform_version": "1.13.12",
        "source_sha256": SHA,
        "changes": (),
        "counts": ActionCounts.of(()),
    }
    PlanChanges(**values)
    with pytest.raises(ValidationError):
        PlanChanges(**(values | {field: value}))


def test_the_types_are_frozen_and_serialize() -> None:
    read = plan(change())
    with pytest.raises(ValidationError):
        read.changes[0].address = "terraform_data.b"  # type: ignore[misc]
    assert PlanChanges.model_validate_json(read.model_dump_json()) == read
