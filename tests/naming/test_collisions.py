"""Collisions of names and the identifiers reserved for bootstrap (plan Z1.3.6, D5, D8;
review r1, conditions 1, 8, 9)."""

import itertools

from infra.domain.catalog.models import NameKind
from infra.domain.naming import (
    BOOTSTRAP_COMPONENTS,
    LogicalName,
    Placement,
    ResourceName,
    collisions,
    component_names,
    name_scope,
    resource_name,
)
from naming.naming_data import ACCOUNT, AWS, FRANKFURT, PARIS, SCALEWAY, TOKYO, logical

OTHER_ACCOUNT = "111122223333"


def _named(name: LogicalName, kind: NameKind, place: Placement) -> ResourceName:
    named = resource_name(name, kind, place, AWS)
    assert isinstance(named, ResourceName)
    return named


def test_equal_names_in_one_scope_collide() -> None:
    name = logical("acme", "shop", "dev", "uploads")
    entries = [("net", _named(name, "base", FRANKFURT)), ("data", _named(name, "base", FRANKFURT))]
    assert collisions(entries) == [("data", "net")]


def test_eval_scenario_a_collision_after_shortening() -> None:
    """Review r1, condition 1: a real pair, no injected hash. In a region of 14 characters
    the component of 20 c is cut to cccccccccccc-59dc4e, which another component names whole."""
    long = _named(logical("acme", "web", "dev", "c" * 20), "bucket", TOKYO)
    short = _named(logical("acme", "web", "dev", "cccccccccccc-59dc4e"), "bucket", TOKYO)
    assert long.shortened and not short.shortened
    assert long.name == short.name
    assert collisions([(1, long), (0, short)]) == [(0, 1)]


def test_no_collision_in_another_account_or_region() -> None:
    name = logical("acme", "shop", "dev", "db")
    elsewhere = Placement("aws", OTHER_ACCOUNT, "eu-central-1")
    tokyo_db = _named(name, "database", TOKYO)
    for kind in ("base", "database", "role"):
        assert (
            collisions([(0, _named(name, kind, FRANKFURT)), (1, _named(name, kind, elsewhere))])
            == []
        )
    assert collisions([(0, _named(name, "database", FRANKFURT)), (1, tokyo_db)]) == []


def test_base_collides_between_regions_of_one_account() -> None:
    """Assumption 4: a dashboard is global in the account (F10), so base is account-wide."""
    name = logical("acme", "shop", "dev", "db")
    assert collisions([(0, _named(name, "base", FRANKFURT)), (1, _named(name, "base", TOKYO))]) == [
        (0, 1)
    ]


def test_different_kinds_never_collide() -> None:
    name = logical("acme", "shop", "dev", "db")
    named = [(kind, _named(name, kind, FRANKFURT)) for kind in ("base", "database", "role")]
    assert {item.name for _, item in named} == {"acme-shop-dev-db"}
    assert collisions(named) == []


def test_the_same_component_on_two_platforms_does_not_collide() -> None:
    """ADR-038, migration: the target stage on the EU provider keeps the component's name.
    The packaged rules of the EU provider (plan Z1.3.4c)."""
    name = logical("acme", "shop", "dev", "uploads")
    on_aws = component_names("bucket", name, FRANKFURT, AWS)
    on_eu = component_names("bucket", name, PARIS, SCALEWAY)
    assert isinstance(on_aws, tuple) and isinstance(on_eu, tuple)
    assert {named.name for named in on_eu} == {"acme-shop-dev-uploads-0b000000"}
    entries = [("aws", named) for named in on_aws] + [("eu", named) for named in on_eu]
    assert collisions(entries) == []


def test_the_order_does_not_depend_on_the_input() -> None:
    """Review r1, condition 8: a group of three and a group of two, in every order."""
    a = _named(logical("acme", "shop", "dev", "aa"), "base", FRANKFURT)
    b = _named(logical("acme", "shop", "dev", "bb"), "base", FRANKFURT)
    entries = [(("s1", 0), a), (("s2", 1), a), (("s3", 0), a), (("s1", 1), b), (("s0", 2), b)]
    expected = [(("s1", 0), ("s2", 1), ("s3", 0)), (("s0", 2), ("s1", 1))]
    for order in itertools.permutations(entries):
        assert collisions(order) == expected


def test_the_reserved_components_of_bootstrap() -> None:
    """D8, DC8: one source; the list lives with the names, not with the spec."""
    assert frozenset({"log", "state", "trail"}) == BOOTSTRAP_COMPONENTS
    assert ACCOUNT not in BOOTSTRAP_COMPONENTS


# --- a scope without the region (plan Z1.3.9c, D1; T1, T2, T17) -----------------------------


def _open(name: ResourceName, account: str = ACCOUNT) -> ResourceName:
    """``name`` where the region is not known, as for a frozen name of a lock alone."""
    scope = name_scope(name.kind, "aws", account, None, AWS)
    assert scope is not None
    return ResourceName(name.kind, name.name, False, name.namespace, scope)


def test_an_open_scope_joins_each_full_scope_it_starts() -> None:
    """T1: the open entry meets the name in each region, but never joins two regions."""
    name = logical("acme", "shop", "dev", "db")
    frankfurt, tokyo = _named(name, "database", FRANKFURT), _named(name, "database", TOKYO)
    opened = _open(frankfurt)
    assert opened.scope == ("aws", "database", ACCOUNT) == frankfurt.scope[:-1]
    entries = [("f", frankfurt), ("t", tokyo), ("o", opened)]
    for order in itertools.permutations(entries):  # by scope: ap-northeast-1 first
        assert collisions(order) == [("o", "t"), ("f", "o")]
    assert collisions([("f", frankfurt), ("t", tokyo)]) == []


def test_open_scopes_collide_with_each_other_and_alone_with_none() -> None:
    """T1: two locks without spec.yaml with one name collide; one entry alone does not."""
    opened = _open(_named(logical("acme", "shop", "dev", "db"), "database", FRANKFURT))
    assert collisions([("a", opened), ("b", opened)]) == [("a", "b")]
    assert collisions([("a", opened)]) == []
    other = _named(logical("acme", "shop", "dev", "dc"), "database", FRANKFURT)
    assert collisions([("a", opened), ("b", other)]) == []


def test_eval_scenario_a_database_without_a_region_and_its_account() -> None:
    """T2: a database without a region collides with the name in region A and in region B
    of its account, never with the name in another account or of another kind."""
    name = logical("acme", "shop", "dev", "db")
    opened = _open(_named(name, "database", FRANKFURT))
    for place in (FRANKFURT, TOKYO):
        assert collisions([("o", opened), ("x", _named(name, "database", place))]) == [("o", "x")]
    elsewhere = Placement("aws", OTHER_ACCOUNT, "eu-central-1")
    others: list[tuple[NameKind, Placement]] = [
        ("database", elsewhere),
        ("base", FRANKFURT),
        ("role", FRANKFURT),
    ]
    for kind, place in others:
        assert collisions([("o", opened), ("x", _named(name, kind, place))]) == []
    far = _open(_named(name, "database", elsewhere), OTHER_ACCOUNT)
    assert collisions([("o", opened), ("x", far)]) == []


def test_name_scope_follows_the_catalogue() -> None:
    """The scope of a kind from the catalogue; the region only where the kind has it."""
    full = ("aws", "database", ACCOUNT, "eu-central-1")
    assert name_scope("database", "aws", ACCOUNT, "eu-central-1", AWS) == full
    assert name_scope("bucket", "aws", ACCOUNT, None, AWS) == ("aws", "bucket")
    assert name_scope("base", "aws", ACCOUNT, "eu-central-1", AWS) == ("aws", "base", ACCOUNT)
    assert name_scope("database", "scaleway", ACCOUNT, None, SCALEWAY) is None


def test_many_equal_entries_take_linear_time() -> None:
    """T17: thousands of entries of one name in one lock, in a normal run (condition 11)."""
    full = _named(logical("acme", "shop", "dev", "db"), "database", FRANKFURT)
    opened = _open(full)
    groups = collisions([*((index, opened) for index in range(5000)), (-1, full)])
    assert [len(group) for group in groups] == [5000, 5001]
