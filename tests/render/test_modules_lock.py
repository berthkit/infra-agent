"""T2 of plan Z1.5.1a (decision P2 of 2026-12-22): every module that a catalogue names, and
every module of a bootstrap stage, has an entry in the lock of modules of infra or waits
for its first release in ``UNPUBLISHED``; never both and never neither."""

from collections.abc import Set

import pytest

from infra.adapters.catalog import load_catalogs
from infra.adapters.modules_lock import load_modules_lock
from infra.domain.catalog.models import Catalogs, ModuleSupport

# Modules without a release yet; each one leaves this set by the pull request that adds its
# entry to the lock (python -m infra.adapters.tools._lockgen.modules --write --set <tag>).
UNPUBLISHED = frozenset(
    {
        "aws/rds-postgres",  # Z1.4.5
        "aws/s3-bucket",  # the first entry: step 4 of Z1.5.1a or Z1.5.1c
        "aws/vpc-baseline",  # Z1.4.4
        "scaleway/bucket",  # Z1.4.8
    }
)
# The modules of bootstrap stages, which no type of a catalogue names: Z1.4.2 or Z1.5.8a
# adds them here.
BOOTSTRAP_MODULES: frozenset[str] = frozenset()


def catalog_modules(catalogs: Catalogs) -> set[str]:
    return {
        entry.supported.module
        for catalog in catalogs.values()
        for entry in catalog.components.values()
        if isinstance(entry.supported, ModuleSupport)
    }


def coverage_problems(modules: Set[str], locked: Set[str], unpublished: Set[str]) -> list[str]:
    """What breaks the rule, by module; empty when every module is in exactly one set."""
    return [
        *(
            f"{m}: no entry in the lock and not in UNPUBLISHED"
            for m in sorted(modules - locked - unpublished)
        ),
        *(f"{m}: in the lock and in UNPUBLISHED" for m in sorted(locked & unpublished)),
        *(f"{m}: no catalogue names it" for m in sorted((locked | unpublished) - modules)),
    ]


def test_every_module_has_an_entry_or_waits_for_its_release() -> None:
    modules = catalog_modules(load_catalogs()) | BOOTSTRAP_MODULES
    assert coverage_problems(modules, set(load_modules_lock()), UNPUBLISHED) == []


@pytest.mark.parametrize(
    ("locked", "unpublished", "problem"),
    [
        ({"aws/a"}, {"aws/b"}, None),
        (set(), {"aws/a", "aws/b"}, None),
        ({"aws/a"}, set(), "aws/b: no entry in the lock and not in UNPUBLISHED"),
        ({"aws/a", "aws/b"}, {"aws/b"}, "aws/b: in the lock and in UNPUBLISHED"),
        ({"aws/a", "aws/c"}, {"aws/b"}, "aws/c: no catalogue names it"),
        ({"aws/a"}, {"aws/b", "aws/c"}, "aws/c: no catalogue names it"),
    ],
    ids=["split", "none-locked", "neither", "both", "unknown-entry", "unknown-waiting"],
)
def test_the_rule_hits_and_misses(
    locked: set[str], unpublished: set[str], problem: str | None
) -> None:
    found = coverage_problems({"aws/a", "aws/b"}, locked, unpublished)
    assert found == ([] if problem is None else [problem])
