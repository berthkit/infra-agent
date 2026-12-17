"""Skip tests that need a tools.lock.yaml platform on a host without one (plan Z1.1.7, P2).

tools.lock.yaml has darwin_arm64 since Z1.1.10a, but not macOS on Intel (ADR-025): tests
that build a fake installation from the lockfile cannot run there. The decision is made
when the test runs, so it can be tested directly.
"""

import pytest

from infra.adapters.tools.lock import current_platform
from infra.domain.results import Failed

REASON = "no tools.lock.yaml platform for this host"


def skip_without_lock_platform() -> None:
    """Skip the calling test when this host has no platform in tools.lock.yaml."""
    try:
        current_platform()
    except Failed:
        pytest.skip(REASON)
