"""Locked releases whose binaries print another version than their release tag.

Infracost 0.10.49: the official archive (sums in tools.lock.yaml) prints "Infracost
v0.10.48", because that release was built from master by a dispatch with the version of
the unreleased tag v0.10.48 (research Z1.1.14, F7; checked by running it, 2026-11-12).
doctor trusts the sum of an archive tool and never probes it, so only the real-tool probe
test sees this. Each entry is exact: (tool, locked version) -> printed version, and
tests/tools/test_lock.py fails once the lock moves past it (plan Z1.1.14, deviation;
human decision 2026-11-12).
"""

from infra.adapters.tools.lock import ToolName

SELF_REPORTED: dict[tuple[ToolName, str], str] = {("infracost", "0.10.49"): "0.10.48"}
