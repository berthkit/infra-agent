"""The function of names (plan Z1.3.6, D2-D4, D9; review r1, conditions 2-6, 8; plan
Z1.3.4c, D1, D5: the suffix of the project of the EU provider).

The algorithm of D3 is restated here as a plain loop, one character at a time
(``_reference``), and the function under test must give the same text on a grid of
lengths. Names of every kind pass an oracle of the rules of AWS (``naming_data``).
"""

import hashlib
import itertools
from typing import Any

import pytest

from catalog.catalog_data import catalog, data
from infra.domain.catalog.models import NAME_KINDS, NameKind
from infra.domain.naming import (
    HASH_LENGTH,
    LOCK_PLACE,
    MIN_LOGICAL,
    PROJECT_LEVEL,
    FrozenName,
    LockProblem,
    LogicalName,
    NameProblem,
    Placement,
    ResourceName,
    component_names,
    name_hash,
    resource_name,
    shorten,
)
from infra.domain.tenancy import ids
from naming.naming_data import (
    ACCOUNT,
    AWS,
    EU_PROJECT,
    FRANKFURT,
    OTHER_PROJECT,
    PARIS,
    SCALEWAY,
    TOKYO,
    aws_problems,
    logical,
)


def _reference(members: tuple[str, ...], limit: int) -> tuple[str, bool]:
    """D3 word for word: cut the longest member (the earlier on a tie) by one character until
    the members, three '-' and '-<hash>' fit; then drop a '-' at the end of each member."""
    whole = "-".join(members)
    if len(whole) <= limit:
        return whole, False
    cut = list(members)
    while sum(len(member) for member in cut) + 3 + 1 + HASH_LENGTH > limit:
        longest = max(len(member) for member in cut)
        at = next(index for index, member in enumerate(cut) if len(member) == longest)
        cut[at] = cut[at][:-1]
    digest = hashlib.sha256(whole.encode("utf-8")).hexdigest()[:6]
    return "-".join([*(member.rstrip("-") for member in cut), digest]), True


def _member(length: int, first: str) -> str:
    """An identifier of ``length`` with a '-' at every second place, so cuts end on '-'."""
    text = (first + "a-b-c-d-e-f-g-h-i-j-k")[:length]
    return text[:-1] + "z" if text.endswith("-") else text


# --- the hash and the logical name ----------------------------------------------------------


def test_the_hash_is_six_hex_characters_of_sha256() -> None:
    name = logical("acme", "shop", "dev", "uploads")
    expected = hashlib.sha256(b"acme-shop-dev-uploads").hexdigest()[:6]
    assert name_hash(name) == expected
    assert len(expected) == HASH_LENGTH == 6


@pytest.mark.parametrize(
    "members",
    [
        ("Acme", "shop", "dev", "db"),
        ("acme", "shop", "dev", "d"),
        ("acme", "sh--op", "dev", "db"),
        ("acme", "shop", "Dev", "db"),
        ("acme", "shop", "dev", "con"),
    ],
)
def test_a_logical_name_takes_identifiers_only(members: tuple[str, str, str, str]) -> None:
    with pytest.raises(ValueError, match="identifier"):
        LogicalName(*members)


def test_the_project_level() -> None:
    """Review r1, condition 4: one source of the word, and no '-' in a component of the
    project level (the environment project-x with yy would equal x-yy)."""
    assert PROJECT_LEVEL == ids.PROJECT_LEVEL
    assert ids.PROJECT_LEVEL in ids.ENV_RESERVED
    assert logical("acme", "shop", PROJECT_LEVEL, "state").text() == "acme-shop-project-state"
    with pytest.raises(ValueError, match="project level"):
        logical("acme", "shop", PROJECT_LEVEL, "x-yy")
    assert logical("acme", "shop", "project-x", "yy").text() == "acme-shop-project-x-yy"


# --- shortening (D3) -------------------------------------------------------------------------


def test_the_vectors_of_the_review() -> None:
    """Review r1, condition 2: literals independent of the golden file (limit 32)."""
    assert shorten(logical("acme", "web", "dev", "c" * 20), 32) == (
        "acme-web-dev-cccccccccccc-59dc4e",
        True,
    )
    assert shorten(logical("a" * 20, "b" * 20, "c" * 20, "d" * 20), 32) == (
        "aaaaa-bbbbb-cccccc-dddddd-706247",
        True,
    )
    assert shorten(logical("a" * 20, "b" * 20, PROJECT_LEVEL, "state"), 32) == (
        "aaaaa-bbbbbb-projec-state-b3e3d3",
        True,
    )


def test_a_limit_below_the_minimum_is_a_bug_of_the_caller() -> None:
    """Review r1, condition 3."""
    assert MIN_LOGICAL == 14
    with pytest.raises(ValueError, match="at least 14"):
        shorten(logical("acme", "shop", "dev", "db"), 13)
    longest = logical("a" * 20, "b" * 20, "c" * 20, "d" * 20)
    assert shorten(longest, 14) == ("a-b-c-d-" + name_hash(longest), True)


def test_the_boundary_of_the_limit() -> None:
    fits = logical("acme", "web", "dev", "c" * 19)  # 32 characters
    assert shorten(fits, 32) == (fits.text(), False)
    over = logical("acme", "web", "dev", "c" * 20)  # 33
    name, shortened = shorten(over, 32)
    assert shortened and len(name) == 32


def test_a_member_cut_to_a_hyphen_drops_it() -> None:
    # Room for 19 characters of members: the component is cut to "abcdefg-", which loses
    # its '-', so the name is one character shorter than the limit.
    long = logical("acme", "shop", "dev", "abcdefg-hijklmnopqr")
    name, _ = shorten(long, 29)
    assert name == "acme-shop-dev-abcdefg-" + name_hash(long)
    assert len(name) == 28


def test_a_tie_cuts_the_earlier_member() -> None:
    name, _ = shorten(logical("aaaaaa", "bbbbbb", "cccccc", "dddddd"), 25)
    assert name.split("-")[:4] == ["aaa", "bbbb", "cccc", "dddd"]


_LIMITS = (14, 32, 34, 37, 63, 64)
_LENGTHS = (2, 3, 4, 5, 8, 13, 19, 20)


@pytest.mark.parametrize("limit", _LIMITS)
def test_shorten_is_the_algorithm_of_d3(limit: int) -> None:
    """The closed form equals the loop of D3 on a grid of lengths of the members."""
    for lengths in itertools.product(_LENGTHS, repeat=4):
        members = tuple(_member(n, first) for n, first in zip(lengths, "kpec", strict=True))
        name = LogicalName(*members)
        assert shorten(name, limit) == _reference(members, limit), (lengths, limit)


@pytest.mark.parametrize("limit", [14, 32])
def test_every_length_of_every_member(limit: int) -> None:
    """Every combination of lengths 2-20: within the limit, no '--', no '-' at the end, a
    letter first; whole and without a hash when it fits, with a hash otherwise."""
    for lengths in itertools.product(range(2, 21), repeat=4):
        members = tuple(_member(n, first) for n, first in zip(lengths, "kpec", strict=True))
        name = LogicalName(*members)
        text, shortened = shorten(name, limit)
        fits = sum(lengths) + 3 <= limit
        assert shortened is not fits
        assert len(text) <= limit
        assert "--" not in text and not text.endswith("-") and text[0].isalpha()
        assert text == name.text() if fits else text.endswith("-" + name_hash(name))


# --- kinds, the namespace of buckets and frozen names (D2, D4, D9) ----------------------------

_LOGS = logical("acme", "shop", "dev", "logs")


@pytest.mark.parametrize("kind", NAME_KINDS)
@pytest.mark.parametrize("placement", [FRANKFURT, TOKYO])
@pytest.mark.parametrize("lengths", [(4, 4, 3, 2), (20, 20, 20, 20), (20, 20, 19, 2), (2, 2, 2, 2)])
def test_every_kind_passes_the_rules_of_aws(
    kind: NameKind, placement: Placement, lengths: tuple[int, int, int, int]
) -> None:
    members = tuple(_member(n, first) for n, first in zip(lengths, "kpec", strict=True))
    named = resource_name(LogicalName(*members), kind, placement, AWS)
    assert isinstance(named, ResourceName)
    assert aws_problems(named, placement) == []
    assert named.namespace == ("account-regional" if kind == "bucket" else None)


def test_the_scope_of_each_kind() -> None:
    name = logical("acme", "shop", "dev", "db")
    scopes = {
        kind: named.scope
        for kind in NAME_KINDS
        if isinstance(named := resource_name(name, kind, FRANKFURT, AWS), ResourceName)
    }
    assert scopes == {
        "base": ("aws", "base", ACCOUNT),
        "bucket": ("aws", "bucket"),
        "database": ("aws", "database", ACCOUNT, "eu-central-1"),
        "role": ("aws", "role", ACCOUNT),
    }


@pytest.mark.parametrize(
    ("region", "known"),
    [
        ("me-south-1", True),
        ("me-central-1", True),
        ("eusc-de-east-1", False),
        ("us-gov-west-1", False),
        ("cn-north-1", False),
    ],
)
def test_a_region_without_the_namespace(region: str, known: bool) -> None:
    """D4, decision 3 of 2026-11-26: no global names for new buckets; the message points to
    docs/catalog.md and lists no regions (review r1, condition 14)."""
    place = Placement("aws", ACCOUNT, region)
    problem = resource_name(logical("acme", "shop", "dev", "logs"), "bucket", place, AWS)
    assert isinstance(problem, NameProblem)
    assert problem.where == "region"
    assert ("cannot take" in problem.message) is known
    assert ("does not say" in problem.message) is not known
    assert "docs/catalog.md" in problem.message
    assert "eu-" not in problem.message and region not in problem.message
    # The other kinds of the same component are named there.
    assert isinstance(
        resource_name(logical("acme", "shop", "dev", "logs"), "base", place, AWS), ResourceName
    )


def _without_rules(platform: str) -> Any:
    """The data of the packaged catalogue of ``platform`` with ``naming: null``."""
    value = data(platform)
    value["naming"] = None
    value["sources"].pop("scw-bucket-names")
    return value


def test_a_platform_without_rules_gives_a_problem() -> None:
    """A catalogue built here: both packaged ones have rules from Z1.3.4c."""
    scaleway = catalog(_without_rules("scaleway"))
    place = PARIS
    for problem in (
        resource_name(logical("acme", "shop", "dev", "db"), "base", place, scaleway),
        component_names("bucket", logical("acme", "shop", "dev", "db"), place, scaleway),
    ):
        assert isinstance(problem, NameProblem)
        assert problem.where == "cloud"
        assert "fail-closed" in problem.message


def test_a_reserved_prefix_from_the_client() -> None:
    """Review r1, condition 6: checked on the final name; the message blames the start of
    the name (the client), not the component."""
    problem = resource_name(logical("sthree", "shop", "dev", "logs"), "bucket", FRANKFURT, AWS)
    assert isinstance(problem, NameProblem)
    assert problem.where == "name"
    assert "client identifier" in problem.message
    assert "another component identifier does not help" in problem.message
    # Review r1, remark 7: not a gap of the catalogue, but identifiers the platform refuses.
    assert "cannot be named on aws" in problem.message
    assert "report the gap" not in problem.message
    # Not a hit for the other kinds, which have no reserved prefixes.
    assert isinstance(
        resource_name(logical("sthree", "shop", "dev", "logs"), "base", FRANKFURT, AWS),
        ResourceName,
    )


def test_a_reserved_prefix_made_by_shortening() -> None:
    """The whole client 'sthreeabcd…' is no hit; cut to six characters it is 'sthree-'."""
    long = logical("sthree" + "a" * 14, "p" * 20, "e" * 20, "c" * 20)
    assert not long.text().startswith("sthree-")
    problem = resource_name(long, "bucket", FRANKFURT, AWS)
    assert isinstance(problem, NameProblem)
    assert problem.where == "name"
    whole = resource_name(logical("sthreeab", "shop", "dev", "logs"), "bucket", FRANKFURT, AWS)
    assert isinstance(whole, ResourceName)


def test_the_placement_must_be_on_the_catalogues_platform() -> None:
    with pytest.raises(ValueError, match="another platform"):
        resource_name(
            logical("acme", "shop", "dev", "db"), "base", Placement("scaleway", "x", "fr-par"), AWS
        )


def test_component_names_in_a_fixed_order() -> None:
    """Review r1, condition 8: the order of NAME_KINDS, whatever the order in the file."""
    names = component_names("postgres", logical("acme", "shop", "dev", "db"), FRANKFURT, AWS)
    assert isinstance(names, tuple)
    assert [named.kind for named in names] == ["base", "database", "role"]
    assert {named.name for named in names} == {"acme-shop-dev-db"}
    with pytest.raises(ValueError, match="type of component"):
        component_names("queue", logical("acme", "shop", "dev", "db"), FRANKFURT, AWS)
    value = data()
    value["naming"]["components"]["postgres"] = ["role", "database", "base"]
    backwards = component_names(
        "postgres", logical("acme", "shop", "dev", "db"), FRANKFURT, catalog(value)
    )
    assert backwards == names


def test_one_logical_name_shortened_as_a_bucket_and_whole_as_base() -> None:
    name = logical("acme", "shop", "production", "customer-uploads")  # 37 characters
    bucket = resource_name(name, "bucket", FRANKFURT, AWS)
    base = resource_name(name, "base", FRANKFURT, AWS)
    assert isinstance(bucket, ResourceName) and isinstance(base, ResourceName)
    assert (base.name, base.shortened) == (name.text(), False)
    assert bucket.shortened and bucket.name.startswith("acme-shop-")
    assert bucket.name.endswith("-" + name_hash(name) + f"-{ACCOUNT}-eu-central-1-an")


# --- the suffix of the project (plan Z1.3.4c, D1, D2, D5) -----------------------------------


def test_an_eu_bucket_ends_with_the_project() -> None:
    """A short name: whole, '-' and the first 8 characters of the project, no namespace."""
    named = resource_name(_LOGS, "bucket", PARIS, SCALEWAY)
    assert named == ResourceName(
        "bucket", "acme-shop-dev-logs-0b000000", False, None, ("scaleway", "bucket")
    )


def test_an_eu_bucket_ends_with_the_project_and_fits() -> None:
    """The criterion of Z1.3.4c: the longest logical name (83 characters) is shortened to 54
    characters, the hash before the suffix of the project, 63 in all."""
    longest = logical("a" * 20, "b" * 20, "c" * 20, "d" * 20)
    named = resource_name(longest, "bucket", PARIS, SCALEWAY)
    assert isinstance(named, ResourceName)
    assert len(named.name) == 63
    assert named.name.endswith("-0b000000")
    assert named.name == shorten(longest, 54)[0] + "-0b000000"
    assert named.name.endswith(f"-{name_hash(longest)}-0b000000")
    assert (named.shortened, named.namespace, named.scope) == (True, None, ("scaleway", "bucket"))


@pytest.mark.parametrize(
    "project", ["", "project-uuid", EU_PROJECT.upper(), EU_PROJECT[:-1], EU_PROJECT + "0"]
)
def test_the_suffix_of_the_project_needs_a_lowercase_uuid(project: str) -> None:
    """D1, question 5 (c): a bug of the caller, whose project.yaml checks the project."""
    place = Placement("scaleway", project, "fr-par")
    with pytest.raises(ValueError, match="lowercase UUID"):
        resource_name(_LOGS, "bucket", place, SCALEWAY)
    frozen = FrozenName("bucket", "acme-shop-dev-logs-0b000000", None)
    with pytest.raises(ValueError, match="lowercase UUID"):
        resource_name(_LOGS, "bucket", place, SCALEWAY, frozen=frozen)


def test_a_type_with_a_module_without_kinds_is_a_bug() -> None:
    """Review r1, condition 6: called directly, a type without kinds still raises."""
    with pytest.raises(ValueError, match="type of component"):
        component_names("network", _LOGS, PARIS, SCALEWAY)


@pytest.mark.parametrize(
    "name",
    [
        "acme-shop-dev-logs-0b000000",
        "acme-old-logs-0b000000",  # not the computed name, e.g. of an older algorithm
        "acme.old-logs-0b000000",
    ],
)
def test_a_frozen_eu_bucket_of_its_project_wins(name: str) -> None:
    frozen = FrozenName("bucket", name, None)
    named = resource_name(_LOGS, "bucket", PARIS, SCALEWAY, frozen=frozen)
    assert named == ResourceName("bucket", name, False, None, ("scaleway", "bucket"))
    assert component_names("bucket", _LOGS, PARIS, SCALEWAY, frozen={"bucket": frozen}) == (named,)


@pytest.mark.parametrize(
    "name",
    [
        "acme-shop-dev-logs-0c000000",  # the suffix of another project
        "acme-shop-dev-logsx0b000000",  # the 8 characters without their '-'
        "0b000000",  # the suffix alone, without its '-'
        "acme-shop-dev-logs",  # no suffix, e.g. a bucket made outside infra
    ],
)
def test_a_frozen_eu_bucket_of_another_project_is_a_lock_problem(name: str) -> None:
    """D5, review r1, conditions 3 and 5: NAMES-LOCK-001 with the text of the project; no
    project, start of a project or name in the message."""
    frozen = FrozenName("bucket", name, None)
    named = resource_name(_LOGS, "bucket", PARIS, SCALEWAY, frozen=frozen)
    assert isinstance(named, LockProblem) and named.code == LOCK_PLACE
    assert "project it was made in" in named.message and "names-lock.md" in named.message
    for value in (name, EU_PROJECT, OTHER_PROJECT, "0b000000", "0c000000", "acme"):
        assert value not in named.message
    assert component_names("bucket", _LOGS, PARIS, SCALEWAY, frozen={"bucket": frozen}) == named
    # The same name is the one of its own project.
    if name.endswith("-0c000000"):
        other = Placement("scaleway", OTHER_PROJECT, "fr-par")
        assert isinstance(
            resource_name(_LOGS, "bucket", other, SCALEWAY, frozen=frozen), ResourceName
        )


@pytest.mark.parametrize(
    ("frozen", "match"),
    [
        (FrozenName("bucket", "-0b000000", None), "alphabet"),
        (FrozenName("bucket", "acme-shop-dev-logs-0b000000", "global"), "namespace"),
        (
            FrozenName("bucket", f"acme-logs-{ACCOUNT}-eu-central-1-an", "account-regional"),
            "namespace",
        ),
    ],
)
def test_the_checks_before_the_project_on_the_eu_provider(frozen: FrozenName, match: str) -> None:
    """D5: the alphabet, the length and the namespace come first, as on AWS."""
    named = resource_name(_LOGS, "bucket", PARIS, SCALEWAY, frozen=frozen)
    assert isinstance(named, LockProblem) and match in named.message


def test_the_suffix_of_the_project_is_for_buckets_only() -> None:
    """Review r1, condition 4: another kind of a platform with the suffix keeps its frozen
    name and gets a computed one without the suffix (a catalogue built here with base)."""
    value = data("scaleway")
    rules = dict(value["naming"]["kinds"]["bucket"], within="account")
    value["naming"]["kinds"]["base"] = rules
    trial = catalog(value)
    frozen = FrozenName("base", "acme-shop-dev-logs", None)
    named = resource_name(_LOGS, "base", PARIS, trial, frozen=frozen)
    assert isinstance(named, ResourceName) and named.name == "acme-shop-dev-logs"
    computed = resource_name(_LOGS, "base", PARIS, trial)
    assert isinstance(computed, ResourceName) and computed.name == "acme-shop-dev-logs"


# --- frozen names (D9; review r1, condition 5) -------------------------------------------------


def test_a_frozen_global_name_wins() -> None:
    frozen = FrozenName("bucket", "acme-shop-dev-logs", "global")
    named = resource_name(_LOGS, "bucket", FRANKFURT, AWS, frozen=frozen)
    assert named == ResourceName("bucket", "acme-shop-dev-logs", False, "global", ("aws", "bucket"))
    computed = resource_name(_LOGS, "bucket", FRANKFURT, AWS)
    assert isinstance(computed, ResourceName) and computed.name != "acme-shop-dev-logs"


def test_a_frozen_name_wins_in_a_region_without_the_namespace() -> None:
    place = Placement("aws", ACCOUNT, "me-south-1")
    frozen = FrozenName("bucket", "acme.old-logs", "global")
    named = resource_name(_LOGS, "bucket", place, AWS, frozen=frozen)
    assert isinstance(named, ResourceName) and named.name == "acme.old-logs"


@pytest.mark.parametrize(
    "name",
    [
        # Not the provider's form: 11 digits, a region without its number, no '-an'.
        "acme-logs-12345678901-eu-central-1-an",
        "acme-logs-123456789012-eu-central-an",
        "acme-logs-123456789012-eu-central-1",
        "acme.old-logs",
    ],
)
def test_a_frozen_global_name_outside_the_providers_form(name: str) -> None:
    """Review r1, remark 1: only the provider's account-regional form is refused."""
    named = resource_name(
        _LOGS, "bucket", FRANKFURT, AWS, frozen=FrozenName("bucket", name, "global")
    )
    assert isinstance(named, ResourceName) and named.name == name


@pytest.mark.parametrize(
    "account",
    # The last: 12 Arabic-Indic digits, which str.isdigit takes but S3 does not.
    ["", "ACCOUNT", "12345678901", "1234567890123", chr(0x661) * 12],
)
def test_an_account_regional_bucket_needs_an_account_of_12_digits(account: str) -> None:
    """Review r1, remark 4: a caller's bug, not a name with '--' or a capital letter."""
    place = Placement("aws", account, "eu-central-1")
    with pytest.raises(ValueError, match="12 digits"):
        resource_name(_LOGS, "bucket", place, AWS)
    frozen = FrozenName(
        "bucket", f"acme-shop-dev-logs-{ACCOUNT}-eu-central-1-an", "account-regional"
    )
    with pytest.raises(ValueError, match="12 digits"):
        resource_name(_LOGS, "bucket", place, AWS, frozen=frozen)
    # The other kinds do not put the account into the name.
    assert isinstance(resource_name(_LOGS, "base", place, AWS), ResourceName)


def test_a_frozen_account_regional_name_of_its_place() -> None:
    name = f"acme-shop-dev-logs-{ACCOUNT}-eu-central-1-an"
    frozen = FrozenName("bucket", name, "account-regional")
    named = resource_name(_LOGS, "bucket", FRANKFURT, AWS, frozen=frozen)
    assert isinstance(named, ResourceName) and named.name == name


def test_a_frozen_name_of_another_kind_is_a_bug() -> None:
    """Plan Z1.3.6b, D6: the kind is a key of the lock, so another kind is the caller's bug."""
    frozen = FrozenName("bucket", "acme-shop-dev-logs", "global")
    with pytest.raises(ValueError, match="another kind"):
        resource_name(_LOGS, "base", FRANKFURT, AWS, frozen=frozen)


@pytest.mark.parametrize(
    ("kind", "frozen", "match"),
    [
        ("base", FrozenName("base", "acme-shop-dev-logs", "global"), "namespace"),
        ("role", FrozenName("role", "acme-shop-dev-logs", "account-regional"), "namespace"),
        ("bucket", FrozenName("bucket", "acme-shop-dev-logs", None), "namespace"),
        ("base", FrozenName("base", "Acme-logs", None), "alphabet"),
        ("base", FrozenName("base", "acme.logs", None), "alphabet"),
        ("role", FrozenName("role", "r" * 65, None), "longer"),
        (
            "bucket",
            FrozenName("bucket", f"acme-logs-{ACCOUNT}-eu-west-1-an", "account-regional"),
            "account and region it was made in",
        ),
        (
            "bucket",
            FrozenName("bucket", "acme-logs-999999999999-eu-central-1-an", "account-regional"),
            "account and region it was made in",
        ),
        (
            "bucket",
            FrozenName("bucket", f"acme-logs-{ACCOUNT}-eu-central-1-an", "global"),
            "form of the account-regional",
        ),
        # Review r1, remark 1: the provider's expression takes any account and any region.
        (
            "bucket",
            FrozenName("bucket", "acme-logs-999999999999-eu-central-1-an", "global"),
            "form of the account-regional",
        ),
        (
            "bucket",
            FrozenName("bucket", f"acme-logs-{ACCOUNT}-ap-southeast-7-an", "global"),
            "form of the account-regional",
        ),
        (
            "bucket",
            FrozenName("bucket", f"acme-logs-{ACCOUNT}-eusc-de-east-1-an", "global"),
            "form of the account-regional",
        ),
    ],
)
def test_a_frozen_name_that_does_not_fit_is_a_lock_problem(
    kind: NameKind, frozen: FrozenName, match: str
) -> None:
    """Plan Z1.3.6b, D6: data of the lock give NAMES-LOCK-001 through resource_name (review
    r1, condition 2) and component_names, never ValueError; the message holds no name,
    account or region (condition 14)."""
    named = resource_name(_LOGS, kind, FRANKFURT, AWS, frozen=frozen)
    assert isinstance(named, LockProblem) and named.code == LOCK_PLACE == "NAMES-LOCK-001"
    assert match in named.message and "names-lock.md" in named.message
    for value in (frozen.name, ACCOUNT, "999999999999", "eu-central-1", "eu-west-1", "acme"):
        assert value not in named.message
    component = "bucket" if kind in ("base", "bucket") else "network"
    names = component_names(component, _LOGS, FRANKFURT, AWS, frozen={kind: frozen})
    assert names == named


def test_component_names_take_frozen_names_kind_by_kind() -> None:
    """Plan Z1.3.6b, D6: a frozen name wins in its kind, a kind without one is computed, and
    an entry of a kind the type does not have changes nothing."""
    computed = component_names("bucket", _LOGS, FRANKFURT, AWS)
    assert isinstance(computed, tuple)
    base, bucket = computed
    assert bucket.name != "acme.old-logs"
    frozen: dict[NameKind, FrozenName] = {"bucket": FrozenName("bucket", "acme.old-logs", "global")}
    names = component_names("bucket", _LOGS, FRANKFURT, AWS, frozen=frozen)
    assert names == (
        base,
        ResourceName("bucket", "acme.old-logs", False, "global", ("aws", "bucket")),
    )
    unused: dict[NameKind, FrozenName] = {"database": FrozenName("database", "acme-old-db", None)}
    assert component_names("bucket", _LOGS, FRANKFURT, AWS, frozen=unused) == computed
    assert component_names("bucket", _LOGS, FRANKFURT, AWS, frozen={}) == computed
