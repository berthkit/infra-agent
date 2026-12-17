"""The frozen names of a stage: which name wins, what stops the render and what a finding may
show (plan Z1.5.2a, D6-D8, D12, D13, T3, T6, T9)."""

from collections.abc import Sequence
from dataclasses import replace
from typing import Any

import pytest

from infra.cli.exit_codes import exit_code_for
from infra.domain.naming import (
    FrozenName,
    NameProblem,
    NamesLock,
    merged_lock,
    names_lock_bytes,
    read_names_lock,
    resource_name,
)
from infra.domain.results import Blocked, Failed
from render.render_data import ACCOUNT, OTHER_REGION, PATH, REGION, Checked, bucket, stage

TAIL = f"-{ACCOUNT}-{REGION}-an"
LOCK = PATH.replace("spec.yaml", "generated/names.lock.yaml")
MARK = "marker-old"
REGIONAL = "account-regional"
type Kinds = dict[str, tuple[str, str | None]]


def names(text: str) -> Kinds:
    """Both names of a bucket whose logical name is ``text``."""
    return {"base": (text, None), "bucket": (text + TAIL, REGIONAL)}


def computed(component: str) -> Kinds:
    return names(f"acme-shop-dev-{component}")


def lock_of(*, client: str = "acme", project: str = "shop", **components: Kinds) -> NamesLock:
    """The lock after its way through the file, as the caller of the mapping gets it."""
    entries = {
        component: {kind: {"name": name, "namespace": space} for kind, (name, space) in own.items()}
        for component, own in components.items()
    }
    data = {
        "apiVersion": "infra/v0",
        "kind": "NamesLock",
        "metadata": {"client": client, "project": project},
        "names": {"dev": entries},
    }
    lock, found = read_names_lock(names_lock_bytes(NamesLock.model_validate(data)), LOCK)
    assert lock is not None and found == ()
    return lock


def stopped(case: Checked, lock: NamesLock, code: str, exit_code: int) -> Sequence[str | None]:
    """The fields of the findings that stop the render; none of them shows a value."""
    with pytest.raises((Blocked, Failed)) as caught:
        case.mapping(lock)
    assert isinstance(caught.value, Blocked | Failed)
    findings = caught.value.findings
    assert {found.code for found in findings} == {code}
    assert exit_code_for(findings) == exit_code
    path = LOCK if code == "NAMES-LOCK-001" else PATH
    assert {found.location.path for found in findings if found.location} == {path}
    for value in (ACCOUNT, REGION, OTHER_REGION, MARK, "acme"):
        assert value not in repr(findings)
    return [found.location.field for found in findings if found.location]


def blocked_at(case: Checked, lock: NamesLock) -> Sequence[str | None]:
    return stopped(case, lock, "NAMES-LOCK-001", 2)


ASSETS = stage(bucket("assets"))
TWO = stage(bucket("assets"), bucket("logs"))


# --- the frozen name wins ---------------------------------------------------------------------


def test_a_frozen_name_wins_and_the_structure_stays() -> None:
    found = TWO.mapping(lock_of(assets=names(MARK)))
    assets, logs = found.inputs["component_assets"], found.inputs["component_logs"]
    assert (assets["base_name"], assets["bucket_name"]) == (MARK, MARK + TAIL)
    frozen = [name.name for _, component, name in found.names if component == "assets"]
    assert frozen == [MARK, MARK + TAIL]  # what merged_lock gets
    assert logs == TWO.mapping().inputs["component_logs"]
    assert found.calls == TWO.mapping().calls


def test_a_kind_without_an_entry_is_computed() -> None:
    found = ASSETS.mapping(lock_of(assets={"base": (MARK, None)})).inputs["component_assets"]
    assert (found["base_name"], found["bucket_name"]) == (MARK, "acme-shop-dev-assets" + TAIL)


def test_entries_the_stage_does_not_use_change_nothing() -> None:
    """A kind the type does not have and a component that is not in the stage (D8)."""
    lock = lock_of(assets={"role": (MARK, None)}, gone=names(MARK))
    assert ASSETS.mapping(lock) == ASSETS.mapping()


def test_the_names_go_into_the_lock_and_the_next_render_is_the_same() -> None:
    first = TWO.mapping()
    lock = merged_lock(None, "acme", "shop", first.names)
    again = TWO.mapping(lock)
    assert again == first
    assert names_lock_bytes(merged_lock(lock, "acme", "shop", again.names)) == names_lock_bytes(
        lock
    )


# --- a frozen name that does not fit its place --------------------------------------------------


@pytest.mark.parametrize("other", [{"client": "globex"}, {"project": "crm"}])
def test_the_lock_of_another_client_or_project(other: dict[str, str]) -> None:
    lock = lock_of(assets=names(MARK), logs=names("other"), **other)  # type: ignore[arg-type]
    assert blocked_at(TWO, lock) == [None]


def test_the_region_of_the_stage_changed() -> None:
    case = stage(bucket("assets"), region=OTHER_REGION)
    assert blocked_at(case, lock_of(assets=computed("assets"))) == ["names.dev.assets.bucket"]


def test_the_finding_shows_the_kind_with_the_problem() -> None:
    wrong_base = names(MARK) | {"base": (f"{MARK}.dot", None)}
    wrong_bucket = names(MARK) | {"bucket": (MARK, REGIONAL)}
    assert blocked_at(ASSETS, lock_of(assets=wrong_base)) == ["names.dev.assets.base"]
    assert blocked_at(ASSETS, lock_of(assets=wrong_bucket)) == ["names.dev.assets.bucket"]
    both = lock_of(assets=wrong_base, logs=wrong_bucket)
    assert blocked_at(TWO, both) == ["names.dev.assets.base", "names.dev.logs.bucket"]


@pytest.mark.parametrize("name", [MARK, "downloads.example.com"])
def test_a_global_bucket_is_refused(name: str) -> None:
    lock = lock_of(assets=names(MARK) | {"bucket": (name, "global")})
    assert blocked_at(ASSETS, lock) == ["names.dev.assets.bucket"]


def test_every_namespace_but_the_default_is_refused() -> None:
    """A value a later version may add to the format, past the validation of the lock."""
    lock = lock_of(assets=names(MARK))
    entry = lock.names["dev"]["assets"]["bucket"].model_copy(update={"namespace": "later"})
    changed = {"dev": {"assets": {"bucket": entry}}}
    assert blocked_at(ASSETS, lock.model_copy(update={"names": changed})) == [
        "names.dev.assets.bucket"
    ]


# --- equal and swapped names in the stage -------------------------------------------------------


def test_swapped_names_are_refused_at_every_entry() -> None:
    lock = lock_of(assets=computed("logs"), logs=computed("assets"))
    assert blocked_at(TWO, lock) == [
        "names.dev.assets.base",
        "names.dev.assets.bucket",
        "names.dev.logs.base",
        "names.dev.logs.bucket",
    ]


def test_the_name_of_another_component_without_a_collision() -> None:
    """logs has another frozen name, so no two final names are equal."""
    base = names(MARK) | {"base": ("acme-shop-dev-logs", None)}
    assert blocked_at(TWO, lock_of(assets=base, logs=names("other"))) == ["names.dev.assets.base"]


def test_a_name_of_another_kind_is_no_swap() -> None:
    """The scope of a name includes its kind, as in a collision."""
    lock = lock_of(assets={"base": ("acme-shop-dev-logs" + TAIL, None)})
    assert "component_assets" in TWO.mapping(lock).inputs


@pytest.mark.parametrize(
    "lock",
    [
        lock_of(assets=computed("logs")),  # logs is new: the advice is another identifier
        lock_of(assets=names(MARK), logs=names(MARK)),
    ],
)
def test_equal_names_are_a_collision(lock: NamesLock) -> None:
    fields = ["spec.components[0].name", "spec.components[1].name"]
    assert stopped(TWO, lock, "SPEC-NAME-001", 1) == fields


# --- past the validation of spec.yaml -----------------------------------------------------------


@pytest.mark.parametrize("lock", [None, lock_of(assets=computed("assets"))])
def test_a_stage_without_names_is_a_bug(lock: NamesLock | None) -> None:
    """A stage outside its place, and a region without a namespace of buckets."""
    spec = ASSETS.stack.spec.model_copy(update={"region": "mars-north-1"})
    unknown_region = replace(ASSETS, stack=ASSETS.stack.model_copy(update={"spec": spec}))
    elsewhere = replace(ASSETS, dirs=replace(ASSETS.dirs, stage="marker-stage"))
    for case in (unknown_region, elsewhere):
        with pytest.raises(ValueError, match="stage") as caught:
            case.mapping(lock)
        for value in ("mars", "marker", ACCOUNT, "assets"):
            assert value not in str(caught.value)


def test_a_frozen_name_with_a_problem_of_names_is_a_bug(monkeypatch: pytest.MonkeyPatch) -> None:
    def problem(*args: Any, frozen: FrozenName | None = None) -> Any:
        return resource_name(*args) if frozen is None else NameProblem(MARK, "name")

    monkeypatch.setattr("infra.domain.render.mapping.stage.resource_name", problem)
    with pytest.raises(ValueError, match="a frozen name with a problem of names") as caught:
        ASSETS.mapping(lock_of(assets=names(MARK)))
    assert MARK not in str(caught.value)
