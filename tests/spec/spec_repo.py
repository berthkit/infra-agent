"""The valid spec.yaml of the fixture repository, edits of it, its client and project, and the
catalogues of the package (plan Z1.3.4, step 5)."""

import datetime as dt
from functools import cache
from pathlib import Path

import pytest

from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from infra.domain.catalog.models import Catalogs
from infra.domain.human_file import FileCheck, Validated
from infra.domain.results import Failed, Finding
from infra.domain.spec.check import check_stack_text, stack_in
from infra.domain.spec.models import Stack
from infra.domain.tenancy.check import Tenancy
from tenancy.tenancy_repo import VALID

ROOT = VALID / "s3"
SHOWN = "projects/shop/envs/dev/stages/net/spec.yaml"
TEXT = (ROOT / SHOWN).read_text(encoding="utf-8")
# The line of a line added at the end of TEXT.
END = TEXT.count("\n") + 1
# The data stage: a postgres and a bucket (plan Z1.3.2, D11); the postgres reads the network
# of the net stage (stage.net.main.privateNetwork, plan Z1.3.3).
DATA_SHOWN = "projects/shop/envs/dev/stages/data/spec.yaml"
DATA_TEXT = (ROOT / DATA_SHOWN).read_text(encoding="utf-8")
# The day of every check in the tests: a literal, never the clock (plan Z1.3.5, D1; review
# r1, condition 8). test_platform ties it to the catalogue: more than SUPPORT_LEAD_DAYS before
# the earliest end of standard support, so no version gives a warning on this day.
TODAY = dt.date(2026, 11, 25)


@cache
def tenancy() -> Tenancy:
    return load_tenancy(RepoRoot.resolve(ROOT), "shop")


def catalogs() -> Catalogs:
    """The catalogues shipped in the package, loaded once (``load_catalogs`` caches them)."""
    return load_catalogs()


def edit(*changes: tuple[str, str], text: str = TEXT) -> str:
    """``text`` with each ``old`` (which must occur) replaced once by ``new``."""
    for old, new in changes:
        assert old in text, old
        text = text.replace(old, new, 1)
    return text


def check(text: str = TEXT, shown: str = SHOWN) -> FileCheck[Stack]:
    return check_stack_text(text, shown)


def validated(text: str = TEXT, shown: str = SHOWN) -> Validated[Stack]:
    return stack_in(check(text, shown), tenancy(), catalogs(), today=TODAY)


def load(text: str = TEXT, shown: str = SHOWN) -> Stack:
    """The stack of a file without errors and without warnings (review r1 of plan Z1.3.5,
    condition 8): a warning fails the test, so it is never passed over."""
    result = validated(text, shown)
    assert result.warnings == (), [f.code for f in result.warnings]
    return result.value


def warnings_of(text: str = TEXT, shown: str = SHOWN) -> tuple[Finding, ...]:
    """The warnings of a file without errors."""
    return validated(text, shown).warnings


def failures(text: str = TEXT, shown: str = SHOWN) -> tuple[Finding, ...]:
    with pytest.raises(Failed) as caught:
        validated(text, shown)
    return caught.value.findings


def write(root: Path, shown: str, text: str) -> Path:
    path = root / shown
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path
