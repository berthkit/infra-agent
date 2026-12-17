"""The golden file of names: the same data always give the same names (plan Z1.3.6, proof 1).

``tests/golden/names.jsonl`` lies in the repository; this test only compares it, byte for
byte, with the names the function gives today (review r1, condition 2). One case per line
(``dumps_json(compact=True)``): a changed name is a changed line with its case. One file for
every system shows the names do not depend on it: a pull request runs it on Linux and
Windows, and macOS arm64 runs it on a ``workflow_dispatch`` and in the weekly run (in a
pull request only when it changes the tools or their locks; review r1, remark 9).

A change of this file after the first apply of a client (Z1.4.2) is a change of the names
of existing resources: it needs names.lock.yaml (Z1.3.6b), which freezes them (ADR-021).
To change the algorithm before that, regenerate the file with ``golden_text()`` and review
the diff in the pull request.
"""

from pathlib import Path

from pydantic import JsonValue

from infra.domain.catalog.models import NameKind
from infra.domain.naming import (
    PROJECT_LEVEL,
    FrozenName,
    LogicalName,
    Placement,
    ResourceName,
    resource_name,
)
from infra.domain.serialization import dumps_json
from naming.naming_data import ACCOUNT, AWS, PARIS, SCALEWAY

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "names.jsonl"
REGIONS = {"eu-central-1": "Frankfurt", "ap-northeast-1": "Tokyo, 14 characters"}

type Case = tuple[str, tuple[str, str, str, str], NameKind, Placement, FrozenName | None]
CATALOGS = {"aws": AWS, "scaleway": SCALEWAY}


def _aws(region: str) -> Placement:
    return Placement("aws", ACCOUNT, region)


CASES: tuple[Case, ...] = (
    (
        "a short bucket",
        ("acme", "shop", "dev", "assets"),
        "bucket",
        _aws("eu-central-1"),
        None,
    ),
    (
        "a bucket shortened to a logical part of 34",
        ("acme", "shop", "production", "customer-uploads"),
        "bucket",
        _aws("eu-central-1"),
        None,
    ),
    (
        "the same logical name whole as base",
        ("acme", "shop", "production", "customer-uploads"),
        "base",
        _aws("eu-central-1"),
        None,
    ),
    (
        "a bucket of exactly 32 in a region of 14 characters",
        ("acme", "web", "dev", "c" * 19),
        "bucket",
        _aws("ap-northeast-1"),
        None,
    ),
    (
        "a bucket of 33 in a region of 14 characters",
        ("acme", "web", "dev", "c" * 20),
        "bucket",
        _aws("ap-northeast-1"),
        None,
    ),
    (
        "a component equal to the shortened name above: the same bucket, a collision (D5)",
        ("acme", "web", "dev", "cccccccccccc-59dc4e"),
        "bucket",
        _aws("ap-northeast-1"),
        None,
    ),
    (
        "a database of 63",
        ("a" * 20, "b" * 20, "c" * 18, "dd"),
        "database",
        _aws("eu-central-1"),
        None,
    ),
    (
        "a database of 64",
        ("a" * 20, "b" * 20, "c" * 19, "dd"),
        "database",
        _aws("eu-central-1"),
        None,
    ),
    ("a role of 64", ("a" * 20, "b" * 20, "c" * 19, "dd"), "role", _aws("eu-central-1"), None),
    ("a role of 65", ("a" * 20, "b" * 20, "c" * 20, "dd"), "role", _aws("eu-central-1"), None),
    *(
        (
            f"the longest identifiers as {kind} in {region}",
            ("a" * 20, "b" * 20, "c" * 20, "d" * 20),
            kind,
            _aws(region),
            None,
        )
        for kind in ("base", "bucket", "database", "role")
        for region in REGIONS
        if kind == "bucket" or region == "eu-central-1"
    ),
    (
        "the project level: the bucket of the state",
        ("acme", "shop", PROJECT_LEVEL, "state"),
        "bucket",
        _aws("eu-central-1"),
        None,
    ),
    (
        "the project level: the bucket of the log",
        ("acme", "shop", PROJECT_LEVEL, "log"),
        "bucket",
        _aws("eu-central-1"),
        None,
    ),
    (
        "the project level: the base of the key of the state",
        ("acme", "shop", PROJECT_LEVEL, "state"),
        "base",
        _aws("eu-central-1"),
        None,
    ),
    (
        "the project level with the longest client and project",
        ("a" * 20, "b" * 20, PROJECT_LEVEL, "state"),
        "bucket",
        _aws("ap-northeast-1"),
        None,
    ),
    # Review r1, condition 13; ADR-040: the key of the state of an environment lies in the
    # stage bootstrap, in the account of the backend, named {client}-{project}-{env}-state.
    # A component state of that environment has the same base name, and the two collide
    # when the environment's account is the account of the backend: hence the reservation
    # of state (D8; deferral :306). The two cases have the same input on purpose: they
    # document that one name (acme-shop-dev-state) stands for both, and no test compares
    # them, which would only compare an input with itself (review r1, remark 8).
    (
        "the alias of the key of the state of dev (stage bootstrap, account of the backend)",
        ("acme", "shop", "dev", "state"),
        "base",
        _aws("eu-central-1"),
        None,
    ),
    (
        "a component state of dev in the account of the backend: equal, so reserved (D8)",
        ("acme", "shop", "dev", "state"),
        "base",
        _aws("eu-central-1"),
        None,
    ),
    (
        "a frozen global name wins over the account-regional one (D9)",
        ("acme", "shop", "dev", "assets"),
        "bucket",
        _aws("eu-central-1"),
        FrozenName("bucket", "acme-shop-dev-assets", "global"),
    ),
    # Plan Z1.3.4c, D9: the EU provider, with the project of a fixture (never of a sandbox).
    ("scaleway: a short bucket", ("acme", "shop", "dev", "assets"), "bucket", PARIS, None),
    (
        "scaleway: the longest identifiers as bucket, shortened to 63",
        ("a" * 20, "b" * 20, "c" * 20, "d" * 20),
        "bucket",
        PARIS,
        None,
    ),
    (
        "scaleway: a frozen bucket of its project wins over the computed one",
        ("acme", "shop", "dev", "assets"),
        "bucket",
        PARIS,
        FrozenName("bucket", "acme-old-assets-0b000000", None),
    ),
)


def _case(case: Case) -> dict[str, JsonValue]:
    title, members, kind, place, frozen = case
    catalog = CATALOGS[place.platform]
    named = resource_name(LogicalName(*members), kind, place, catalog, frozen=frozen)
    assert isinstance(named, ResourceName), title
    return {
        "case": title,
        "input": {
            "client": members[0],
            "project": members[1],
            "environment": members[2],
            "component": members[3],
            "kind": kind,
            "platform": place.platform,
            "account": place.account,
            "region": place.region,
            "frozen": None if frozen is None else frozen.name,
        },
        "name": named.name,
        "length": len(named.name),
        "shortened": named.shortened,
        "namespace": named.namespace,
        "scope": list(named.scope),
    }


def golden_text(cases: tuple[Case, ...] = CASES) -> str:
    """The text of the golden file: a line for every case in its order, keys sorted, LF
    (ADR-020)."""
    return "".join(dumps_json(_case(case), compact=True) for case in cases)


def test_the_names_match_the_golden_file() -> None:
    expected = GOLDEN.read_bytes()
    assert b"\r" not in expected
    assert golden_text().encode("utf-8") == expected, (
        "The names changed. Before the first apply, regenerate tests/golden/names.jsonl with "
        "golden_text() and review the diff; after it, only with names.lock.yaml (ADR-021)."
    )


def test_the_same_data_give_the_same_bytes() -> None:
    """Two calls, and the cases built in the reverse order, give the same names."""
    assert golden_text() == golden_text()
    backwards = golden_text(tuple(reversed(CASES))).splitlines(keepends=True)
    assert "".join(reversed(backwards)) == golden_text()
