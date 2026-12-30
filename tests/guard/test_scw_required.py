"""The checks ADR-029 requires before a Scaleway stage runs (plan Z1.2.5a, D2; W6, W-R19).

``REQUIRED`` and ``DONE`` are pinned here as copies of the code (the pattern of
``EXPECTED_IMPORTLINTER``): a check, its owner or its place in ``DONE`` changes only with
this test, so through review. Part f removes N1 when ``DONE`` equals ``REQUIRED``.
"""

import pytest

from infra.domain.guard import scw_required
from infra.domain.guard.scw_required import (
    BOOTSTRAP_RUNS,
    DONE,
    INCOMPLETE,
    REQUIRED,
    incomplete_finding,
    missing_checks,
)

# (check, part of Z1.2.5 that builds it): human decisions 2026-12-03 and 2026-12-07;
# scw-env and scw-profile moved from a to j with the split after the size threshold, and
# scw-profile on to k with the split of j (plan Z1.2.5j); 2026-12-14: b split into b, p, n, o,
# and audit-alerts moved from n to q; 2026-12-23: identity-changes; 2026-12-29:
# c split into c, which reads the events, and v, which checks the logins and puts key-creations
# into DONE; v, d, t, e and f are still to come.
EXPECTED_REQUIRED = (
    ("scw-env", "j"),
    ("scw-profile", "k"),
    ("profile-key-identity", "h"),
    ("key-pair", "e"),
    ("iam-keys-users", "p"),
    ("iam-policies", "n"),
    ("audit-alerts", "q"),
    ("org-projects", "b"),
    ("bootstrap-eu", "o"),
    ("key-creations", "v"),
    ("creation-baseline", "d"),
    ("identity-changes", "t"),
    ("project-buckets", "e"),  # W-R19: e, not "e or b"
    ("canaries", "e"),
    ("approvals", "f"),
    ("tofu-env", "i"),
)
# Plans Z1.2.5j, k, m, i, b, n, q and p: spies in tests/app/test_scw_guard.py.
EXPECTED_DONE: frozenset[str] = frozenset(
    {
        "scw-env",
        "scw-profile",
        "profile-key-identity",
        "org-projects",
        "iam-keys-users",
        "iam-policies",
        "audit-alerts",
        "bootstrap-eu",
        "tofu-env",
    }
)
# ADR-029: on the key of an administrator only the reads of Object Storage may be off.
MAY_BE_OFF = frozenset({"key-pair", "project-buckets", "canaries"})


def test_the_required_checks_and_their_owners_are_pinned() -> None:
    assert REQUIRED == EXPECTED_REQUIRED
    assert len(REQUIRED) == 16
    assert len({check for check, _ in REQUIRED}) == 16


def test_done_is_pinned_and_a_subset_of_required() -> None:
    assert DONE == EXPECTED_DONE
    assert {check for check, _ in REQUIRED} >= DONE


def test_every_done_check_says_in_which_bootstrap_run_it_runs() -> None:
    # A check enters DONE together with its row; no row in advance.
    assert set(BOOTSTRAP_RUNS) == DONE
    assert {one.plan for one in BOOTSTRAP_RUNS.values()} == {"runs"}
    off = {check for check, one in BOOTSTRAP_RUNS.items() if one.admin != "runs"}
    assert off <= MAY_BE_OFF
    assert off == set()  # today


def test_n1_blocks_while_a_check_is_missing() -> None:
    assert missing_checks() == tuple(c for c, _ in EXPECTED_REQUIRED if c not in EXPECTED_DONE)
    finding = incomplete_finding()
    assert finding is not None
    assert (finding.source, finding.severity, finding.code) == ("guard", "blocked", INCOMPLETE)
    assert INCOMPLETE == "GUARD-INCOMPLETE-001"
    assert "identities.scaleway" in finding.message


def test_n1_lifts_only_when_every_check_is_done(monkeypatch: pytest.MonkeyPatch) -> None:
    everything = frozenset(check for check, _ in REQUIRED)
    monkeypatch.setattr(scw_required, "DONE", everything - {"approvals"})
    assert scw_required.missing_checks() == ("approvals",)
    assert scw_required.incomplete_finding() is not None
    monkeypatch.setattr(scw_required, "DONE", everything)
    assert scw_required.incomplete_finding() is None
