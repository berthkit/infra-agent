"""The ends of standard support against today's date, with a lead (review r1 of plan Z1.3.4,
condition 1(b); decision 3 of 2026-11-25).

The clock stays out of the pull-request tests: an old commit, an unrelated pull request
and the image of a release would all turn red on the day a version leaves standard
support, and dropping a version rejects existing specs, which is a decision rather than a
refresh of data. So this test runs only in ``weekly.yml`` (``INFRA_CATALOG_DATES=1``) and
fails ``SUPPORT_LEAD_DAYS`` before the end, while there is time to decide. The lead is the
one of the rule SPEC-VERSION-002 (plan Z1.3.5, D2): one number for the product and this test.
"""

import datetime as dt
import os

import pytest

from infra.adapters.catalog import load_catalogs
from infra.domain.catalog.models import FieldVersions, ModuleSupport
from infra.domain.spec.platform import SUPPORT_LEAD_DAYS

pytestmark = pytest.mark.skipif(
    os.environ.get("INFRA_CATALOG_DATES") != "1",
    reason="set INFRA_CATALOG_DATES=1 to compare the catalogue with today (weekly.yml)",
)


def test_no_version_is_near_the_end_of_standard_support() -> None:
    horizon = dt.datetime.now(dt.UTC).date() + dt.timedelta(days=SUPPORT_LEAD_DAYS)
    near = []
    for platform, catalog in load_catalogs().items():
        for kind, entry in catalog.components.items():
            if not isinstance(entry.supported, ModuleSupport):
                continue
            for field in entry.supported.fields.values():
                if isinstance(field, FieldVersions):
                    near += [
                        (platform, kind, major, str(version.standard_support_end))
                        for major, version in field.versions.items()
                        if version.standard_support_end <= horizon
                    ]
    assert near == [], (
        f"Within {SUPPORT_LEAD_DAYS} days of the end of standard support: decide whether to "
        "withdraw the version (an incompatible change for existing stages) or keep it with a note."
    )
