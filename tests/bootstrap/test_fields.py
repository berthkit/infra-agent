"""The table of classes against Project and the specification, both ways (plan Z1.3.10b,
D4, "Testy", row "strukturalny"), on a project of AWS and on one of AWS and the EU provider
(plan Z1.2.8b, W11, W20: a list may have a row per leaf of its entries, ``<list>[].<leaf>``;
the table says which, and every leaf of such an entry then needs its row)."""

import types
from collections.abc import Iterator
from typing import Annotated, Union, get_args, get_origin

import pytest
from pydantic import BaseModel

from bootstrap.bootstrap_data import (
    MONITORING_TEXT,
    SCW_CLIENT_TEXT,
    SCW_PROJECT_TEXT,
    SCW_STAGES,
    STAGES,
    specs,
    tenancy,
)
from infra.domain.bootstrap.fields import FIELDS, FIXED_PART, NEVER_CHANGED, FieldRow
from infra.domain.bootstrap.spec import BootstrapStack
from infra.domain.tenancy.models import Project


def _strip(tp: object) -> object:
    while True:
        if get_origin(tp) is Annotated:
            tp = get_args(tp)[0]
        elif get_origin(tp) in (Union, types.UnionType):
            members = [arg for arg in get_args(tp) if arg is not type(None)]
            assert len(members) == 1, tp  # a union of variants needs rows per variant
            tp = members[0]
        else:
            return tp


# The lists the table splits into a row per leaf of their entries (W20).
SPLIT = frozenset(row.field.split("[]")[0] for row in FIELDS if "[]" in row.field)


def leaves(model: type[BaseModel], prefix: str = "") -> Iterator[str]:
    """Every leaf of the model by alias: through None, into maps (``*``, and the map itself
    for its set of keys); a tuple is one leaf, or a leaf per leaf of its entries when the
    table splits it."""
    for name, info in model.model_fields.items():
        path = prefix + (info.alias or name)
        tp = _strip(info.annotation)
        if get_origin(tp) is dict:
            yield path
            tp, path = _strip(get_args(tp)[1]), path + ".*"
        if get_origin(tp) is tuple and path in SPLIT:
            yield from leaves(_strip(get_args(tp)[0]), path + "[].")  # type: ignore[arg-type]
        elif isinstance(tp, type) and issubclass(tp, BaseModel):
            yield from leaves(tp, path + ".")
        else:
            yield path


def test_every_field_of_project_has_one_row_and_every_row_a_field() -> None:
    fields = [row.field for row in FIELDS]
    assert len(fields) == len(set(fields))
    assert set(fields) == set(leaves(Project))
    assert {"identities.scaleway.operators"} == SPLIT


ABSENT = object()
CASES = [
    *(pytest.param("s3", stage, id=stage) for stage in STAGES),
    *(pytest.param("scaleway", stage, id=f"scaleway-{stage}") for stage in SCW_STAGES),
    # Routes of the project and of dev, none of prod (plan Z1.3.7, D4).
    *(pytest.param("monitoring", stage, id=f"monitoring-{stage}") for stage in STAGES),
]
TEXTS: dict[str, tuple[str, ...]] = {
    "s3": (),
    "scaleway": (SCW_PROJECT_TEXT, SCW_CLIENT_TEXT),
    "monitoring": (MONITORING_TEXT,),
}


def _case(fixture: str) -> tuple[Project, dict[str, BootstrapStack], list[str]]:
    """The project, the projections of its stages and its environments."""
    texts = TEXTS[fixture]
    project = tenancy(*texts).project
    return project, dict(specs(*texts)), sorted(project.environments)


def _value(data: object, path: str, env: str) -> object:
    """The value at ``path``, ``ABSENT`` for a section that is not there (null included);
    ``<list>[].<leaf>`` gives the leaf of every entry."""
    head, _, leaf = path.partition("[].")
    for step in head.split("."):
        if not isinstance(data, dict) or data.get(env if step == "*" else step) is None:
            return ABSENT
        data = data[env if step == "*" else step]
    if leaf:
        assert isinstance(data, list), path
        return [entry[leaf] for entry in data if leaf in entry]
    return data


def _dump(model: BaseModel) -> object:
    return model.model_dump(mode="json", by_alias=True, exclude_defaults=True)


def _rows(stage: str) -> list[tuple[FieldRow, str]]:
    return [(row, at) for row in FIELDS if (at := row.at(stage)) is not None]


@pytest.mark.parametrize(("fixture", "stage"), CASES)
def test_every_row_puts_the_value_of_project_yaml_in_the_specification(
    fixture: str, stage: str
) -> None:
    model, stacks, all_envs = _case(fixture)
    project, spec = _dump(model), _dump(stacks[stage])
    envs = all_envs if stage == "bootstrap" else [stage.removeprefix("bootstrap-")]
    for row, at in _rows(stage):
        for env in envs:
            want, got = _value(project, row.field, env), _value(spec, at, env)
            if row.field == "environments":
                assert sorted(got) == envs  # type: ignore[call-overload]
            elif want is ABSENT or got is ABSENT:
                assert want is got, (row, env)  # absent from both, never made up
            elif isinstance(want, list):
                assert sorted(map(str, want)) == sorted(map(str, got))  # type: ignore[call-overload]
            else:
                assert want == got, row


def _spec_leaves(data: object, prefix: str = "") -> Iterator[str]:
    if data is None:  # an absent section (an environment of the EU provider alone)
        return
    if not isinstance(data, dict) or not data:
        yield prefix.rstrip(".")
        return
    for key, value in data.items():
        step = "*" if prefix == "spec.environments." else key
        yield from _spec_leaves(value, f"{prefix}{step}.")


@pytest.mark.parametrize(("fixture", "stage"), CASES)
def test_every_leaf_of_the_specification_comes_from_a_row_or_the_fixed_part(
    fixture: str, stage: str
) -> None:
    model, stacks, all_envs = _case(fixture)
    project = _dump(model)
    # The environments of the stage: an environment's routes are in its own stage only.
    envs = all_envs if stage == "bootstrap" else [stage.removeprefix("bootstrap-")]
    # A row of a list's entries is at the list (W20).
    known = {at.split("[]")[0] for _, at in _rows(stage)} | set(FIXED_PART)
    found = set(_spec_leaves(_dump(stacks[stage])))
    assert found - known == set()
    # And every place a row with a value in project.yaml names is in the specification.
    present = {
        at.split("[]")[0]
        for row, at in _rows(stage)
        if any(_value(project, row.field, env) is not ABSENT for env in envs)
    } | set(FIXED_PART)
    assert present - {"spec.environments"} == found - {"spec.environments"}


def test_an_environment_stage_leaves_out_the_backend_budget_and_the_eu_provider() -> None:
    """The EU provider's part is in bootstrap only (plan Z1.2.8b, D18); application_id is an
    output field, in no specification (ADR-029 A6)."""
    eu = {row.field for row in FIELDS if "scaleway" in row.field}
    left_out = {row.field for row in FIELDS if row.environment is None}
    assert left_out == {
        "apiVersion",
        "kind",
        "backend.budget.amount",
        "backend.budget.currency",
        *eu,
    }
    outside = "identities.scaleway.operators[].application_id"
    assert {row.field for row in FIELDS if row.klass == "outside"} == {
        "apiVersion",
        "kind",
        outside,
    }
    assert {row.field for row in FIELDS if row.klass == "trust"} >= eu - {outside}


def test_fields_that_never_change_are_trust_fields() -> None:
    trust = {row.field for row in FIELDS if row.klass == "trust"}
    assert trust >= NEVER_CHANGED
    assert {row.field for row in FIELDS if row.klass == "warning"} == {
        "metadata.owner",
        "backend.budget.amount",
        "backend.budget.currency",
        "environments.*.budget.amount",
        "environments.*.budget.currency",
        # Notification routes and the list of allowed recipients (ADR-033; plan Z1.3.7, D5).
        "monitoring.routes",
        "monitoring.allowed_recipients.domains",
        "monitoring.allowed_recipients.addresses",
        "environments.*.monitoring.routes",
    }
