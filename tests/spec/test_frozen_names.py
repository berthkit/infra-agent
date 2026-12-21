"""Frozen names between the stages of a project (plan Z1.3.9c, D1-D4, D8; T4-T6b, D3).

``project_names`` with the locks of the stages. shop of ``valid/s3`` with eu-west and eu in
the account of the backend (ADR-036); AWS names in eu-central-1 unless a test says other."""

import dataclasses
from collections.abc import Mapping, Sequence
from typing import Any

import pytest

from infra.domain.catalog.models import NameKind
from infra.domain.naming import LogicalName, NamesLock, Placement, ResourceName, resource_name
from infra.domain.results import Finding
from infra.domain.spec.check import check_stack_text
from infra.domain.spec.environment import ProjectNames, StageFile, project_names
from infra.domain.spec.frozen import StageLock, frozen_pairs
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.models import Environment
from naming.naming_data import AWS, SCALEWAY
from spec.eu_data import eu_catalogs
from spec.spec_repo import catalogs, tenancy
from spec.test_environment import bucket, postgres
from spec.test_names import shown, stage_file, stage_text

BACKEND, EU_PROJECT = "012345678901", "0b000000-0000-4000-8000-000000000001"
AWS_SECTION = {"aws": {"account": BACKEND, "region": "eu-central-1"}}
EU_SECTION = {"scaleway": {"project_id": EU_PROJECT, "region": "fr-par"}}
EU_PLACE = Placement("scaleway", EU_PROJECT, "fr-par")
Where = list[tuple[str, str | None, str | None]]


def own(**sections: Mapping[str, Any]) -> Tenancy:
    """shop with more environments (``eu_west`` is eu-west), by default eu-west and eu."""
    budget = {"amount": 10, "currency": "USD"}
    environments = dict(tenancy().project.environments)
    for name, section in (sections or {"eu_west": AWS_SECTION, "eu": AWS_SECTION}).items():
        environments[name.replace("_", "-")] = Environment.model_validate(
            {"production": False, "budget": budget, **section}
        )
    project = tenancy().project.model_copy(update={"environments": environments})
    return dataclasses.replace(tenancy(), project=project)


def computed(env: str, component: str, kind: NameKind, at: Placement | None = None) -> str:
    at = at or Placement("aws", BACKEND, "eu-central-1")
    logical = LogicalName("acme", "shop", env, component)
    named = resource_name(logical, kind, at, AWS if at.platform == "aws" else SCALEWAY)
    assert isinstance(named, ResourceName)
    return named.name


def regional(name: str) -> dict[str, str | None]:
    return {"name": name, "namespace": "account-regional"}


def plain(name: str) -> dict[str, str | None]:
    return {"name": name, "namespace": None}


def lock_at(env: str, stage: str) -> str:
    return f"projects/shop/envs/{env}/stages/{stage}/generated/names.lock.yaml"


def stage_lock(
    env: str, stage: str, names: Mapping[str, Any], *, key: str | None = None, **meta: str
) -> StageLock:
    metadata = {"client": "acme", "project": "shop", **meta}
    data = {"apiVersion": "infra/v0", "kind": "NamesLock", "metadata": metadata}
    lock = NamesLock.model_validate({**data, "names": {key or env: names}})
    return StageLock(env, stage, lock_at(env, stage), lock)


def spec(env: str, stage: str, *components: str, **place: str) -> StageFile:
    return stage_file(stage, *components, env=env, **({"region": "eu-central-1"} | place))


def raw(text: str, env: str = "eu-west", stage: str = "app") -> StageFile:
    return StageFile(shown(stage, env), check_stack_text(text, shown(stage, env)))


def names_of(
    files: Sequence[StageFile], locks: Sequence[StageLock], tenancy_: Tenancy | None = None
) -> ProjectNames:
    """The result, the same with the files and the locks in reverse order (M14)."""
    result = project_names(files, tenancy_ or own(), catalogs(), locks=locks)
    assert project_names(files[::-1], tenancy_ or own(), catalogs(), locks=locks[::-1]) == result
    return result


def where(found: Sequence[Finding]) -> Where:
    places = [(f.code, f.location) for f in found]
    return [(code, at.path, at.field) if at else (code, None, None) for code, at in places]


def entry(env: str, stage: str, component: str, kind: str) -> tuple[str, str, str]:
    return ("SPEC-NAME-001", lock_at(env, stage), f"names.{env}.{component}.{kind}")


def at_spec(env: str, stage: str, index: int = 0) -> tuple[str, str, str]:
    return ("SPEC-NAME-001", shown(stage, env), f"spec.components[{index}].name")


WEST_DATA = {
    "base": plain(computed("eu-west", "data", "base")),
    "bucket": regional(computed("eu-west", "data", "bucket")),
}
OF_DATA = [entry("eu-west", "app", "data", kind) for kind in ("base", "bucket")]
EU_APP = spec("eu", "app", bucket("west-data"))


# --- T4 and T6: the pairs of the locks and where an entry lies ----------------------------


@pytest.mark.parametrize(
    "west",
    [
        [],  # P1: a lock without spec.yaml
        [spec("eu-west", "app", bucket("other"))],  # P2: a component that is gone
        [raw("kind: [\n")],  # no model
        [raw(stage_text("other", bucket("data"), env="eu-west"))],  # no place of names
    ],
    ids=["no-spec", "gone", "no-model", "no-place"],
)
def test_eval_scenario_a_frozen_name_of_another_stage(west: list[StageFile]) -> None:
    result = names_of([*west, EU_APP], [stage_lock("eu-west", "app", {"data": WEST_DATA})])
    assert (where(result.findings), result.blocked) == ([*OF_DATA, at_spec("eu", "app")], ())


def test_eval_scenario_a_frozen_name_other_than_the_computed_one() -> None:
    """P3: store has the frozen bucket of west-data of eu; its computed name is the name due
    and collides with nothing (M5)."""
    frozen = {"store": {"bucket": regional(computed("eu", "west-data", "bucket"))}}
    files = [spec("eu-west", "app", bucket("store")), EU_APP]
    found = where(names_of(files, [stage_lock("eu-west", "app", frozen)]).findings)
    assert found == [entry("eu-west", "app", "store", "bucket"), at_spec("eu", "app")]


def test_frozen_names_in_two_locks_collide() -> None:
    same = {"bucket": regional(computed("eu", "xx", "bucket"))}
    locks = [stage_lock("eu-west", "aa", {"one": same}), stage_lock("eu", "bb", {"two": same})]
    found = where(names_of([], locks).findings)
    assert found == [entry("eu-west", "aa", "one", "bucket"), entry("eu", "bb", "two", "bucket")]


@pytest.mark.parametrize(
    ("frozen", "expected"),
    [
        ({"aa": "bb", "bb": "aa"}, []),  # D8: swapped, the render blocks (T16)
        ({"aa": "bb"}, ["aa", 1]),  # M17: bb has no entry
        ({"aa": "bb", "bb": "bb"}, ["aa", 1]),  # conditions 19 (1), R2-2: as the render
        ({"aa": "xx", "bb": "xx"}, ["aa", "bb"]),  # a third name, both frozen
        ({"aa": "aa", "bb": "bb"}, []),  # each equal to its computed name
    ],
    ids=["swapped", "new-component", "both-with-the-name-of-b", "a-third-name", "own-names"],
)
def test_frozen_names_within_one_stage(frozen: dict[str, str], expected: list[Any]) -> None:
    files = [spec("eu", "app", bucket("aa"), bucket("bb"))]
    names = {c: {"bucket": regional(computed("eu", name, "bucket"))} for c, name in frozen.items()}
    result = names_of(files, [stage_lock("eu", "app", names)])
    assert where(result.findings) == [
        entry("eu", "app", item, "bucket") if isinstance(item, str) else at_spec("eu", "app", item)
        for item in expected
    ]


def test_without_locks_the_result_is_the_one_of_today() -> None:
    files = [spec("eu-west", "app", bucket("data")), EU_APP]
    assert project_names(files, own(), catalogs()) == project_names(
        files, own(), catalogs(), locks=()
    )
    assert project_names(files, own(), catalogs()).blocked == ()


def test_an_entry_without_spec_yaml_takes_each_platform_of_its_environment() -> None:
    both = own(eu={**AWS_SECTION, **EU_SECTION})
    lock = stage_lock("eu", "old", {"xx": {"base": plain("acme-shop-eu-xx")}})
    scopes = [named.scope for _, named in frozen_pairs([lock], both, eu_catalogs(), {}).entries]
    assert scopes == [("aws", "base", BACKEND), ("scaleway", "base", EU_PROJECT)]
    alone = own(eu=EU_SECTION)  # the EU provider names no database today
    lock = stage_lock("eu", "old", {"xx": {"database": plain("acme-shop-eu-xx")}})
    result = names_of([], [lock], alone)
    assert result.findings == ()
    assert where(result.blocked) == [
        ("NAMES-LOCK-001", lock_at("eu", "old"), "names.eu.xx.database")
    ]


# --- T6b: S1, each condition of D2 alone (R2-3) ---------------------------------------------


@pytest.mark.parametrize(
    ("component", "base"),
    [(bucket("other"), []), (bucket("db"), [at_spec("eu-west", "app")])],
    ids=["a-component-that-is-gone", "a-kind-that-is-not-computed"],
)
def test_eval_scenario_a_database_after_a_change_of_the_region(component: str, base: Where) -> None:
    """(a), (b): eu-west/app moved to eu-west-1; west-db of eu keeps the database named as
    db of eu-west in eu-central-1 (a bucket db has its base name in the account too)."""
    files = [
        spec("eu-west", "app", component, region="eu-west-1"),
        spec("eu", "data", postgres("stage.net.main.privateNetwork", "west-db")),
    ]
    lock = stage_lock(
        "eu-west", "app", {"db": {"database": plain(computed("eu-west", "db", "database"))}}
    )
    found = where(names_of(files, [lock]).findings)
    assert found == [entry("eu-west", "app", "db", "database"), *base, at_spec("eu", "data")]


def test_eval_scenario_a_stage_moved_between_the_platforms() -> None:
    """(c): data stays in eu/app. Moved to the EU provider, its bucket with the namespace of
    AWS lies in the AWS section; moved to AWS, its bucket without one lies at the EU
    provider, and with no section of that platform it blocks (R2-1)."""
    both = own(eu_west=AWS_SECTION, eu={**AWS_SECTION, **EU_SECTION})
    to_eu = spec("eu", "app", bucket("data"), region="fr-par", cloud="scaleway")
    on_aws = spec("eu-west", "files", bucket("zz"))
    lock = stage_lock(
        "eu", "app", {"data": {"bucket": regional(computed("eu-west", "zz", "bucket"))}}
    )
    found = where(names_of([to_eu, on_aws], [lock], both).findings)
    assert found == [at_spec("eu-west", "files"), entry("eu", "app", "data", "bucket")]
    to_aws = spec("eu", "app", bucket("data"))
    there = spec("eu", "files", bucket("qq"), region="fr-par", cloud="scaleway")
    lock = stage_lock(
        "eu", "app", {"data": {"bucket": plain(computed("eu", "qq", "bucket", EU_PLACE))}}
    )
    found = where(names_of([to_aws, there], [lock], both).findings)
    assert found == [entry("eu", "app", "data", "bucket"), at_spec("eu", "files")]
    result = names_of([to_aws], [lock], own(eu=AWS_SECTION))
    assert (result.findings, where(result.blocked)) == (
        (),
        [("NAMES-LOCK-001", lock.path, "names.eu.data.bucket")],
    )


@pytest.mark.parametrize("at", [None, EU_PLACE], ids=["regional-null", "null-global"])
def test_eval_scenario_a_namespace_changed_in_an_environment_with_two_platforms(
    at: Placement | None,
) -> None:
    """The namespace fits one platform and never narrows the scope to it (both directions)."""
    two, place = {**AWS_SECTION, **EU_SECTION}, {"region": "fr-par", "cloud": "scaleway"}
    name = {"name": computed("eu", "xx", "bucket", at), "namespace": "global" if at else None}
    lock = stage_lock("eu-west", "old", {"data": {"bucket": name}})
    files = [spec("eu", "app", bucket("xx"), **(place if at else {}))]
    found = where(names_of(files, [lock], own(eu_west=two, eu=two)).findings)
    assert found == [entry("eu-west", "old", "data", "bucket"), at_spec("eu", "app")]


# --- D3: locks that infra never writes there -------------------------------------------------


@pytest.mark.parametrize(
    "lock",
    [
        stage_lock("eu", "app", {"xx": WEST_DATA}, client="zz"),
        stage_lock("eu", "app", {"xx": WEST_DATA}, project="zz"),
        stage_lock("eu", "app", {"xx": WEST_DATA}, key="zz"),
        stage_lock("eu", "app", {"xx": WEST_DATA}, key="project"),
        stage_lock("zz", "app", {"xx": WEST_DATA}),
    ],
    ids=["client", "project", "key", "project-level", "environment"],
)
def test_a_lock_infra_never_writes_there_blocks(lock: StageLock) -> None:
    result = names_of([], [lock])
    assert (result.findings, where(result.blocked)) == ((), [("NAMES-LOCK-001", lock.path, None)])


def test_within_takes_the_path_of_a_lock_and_bugs_of_the_caller() -> None:
    locks = [stage_lock("eu-west", "app", {"data": WEST_DATA})]
    whole = project_names([EU_APP], own(), catalogs(), locks=locks)
    within = {lock_at("eu-west", "app")}
    assert project_names([EU_APP], own(), catalogs(), locks=locks, within=within) == whole
    assert project_names([EU_APP], own(), catalogs(), locks=locks, within=()).findings == ()
    with pytest.raises(ValueError, match="not given"):
        project_names([EU_APP], own(), catalogs(), locks=locks, within={lock_at("eu", "app")})
    moved = dataclasses.replace(locks[0], path=lock_at("eu", "app"))
    for wrong in ([moved], locks * 2):
        with pytest.raises(ValueError, match="two of one stage"):
            frozen_pairs(wrong, own(), catalogs(), {})
