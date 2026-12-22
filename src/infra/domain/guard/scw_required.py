"""The checks ADR-029 requires before a command runs on a Scaleway stage (plan Z1.2.5a, D2).

``REQUIRED`` pins every check of the EU account guard with the part of Z1.2.5 that builds
it; ``DONE`` holds those that run today. While ``REQUIRED`` has a check outside ``DONE``,
``ScalewayAccountGuard`` ends every Scaleway stage, and the bootstrap stage of a project
with ``identities.scaleway``, with ``GUARD-INCOMPLETE-001`` (N1, ``blocked``), whatever the
checks found: ``main`` of the public repository never lets a Scaleway stage through a
weaker guard while the other parts are being built (now o, c, d, e and f).

The rule for every part: a check enters ``DONE`` only together with the function that runs
it on the path of a Scaleway stage and with its tests of a hit and of a miss.
``tests/guard/test_scw_required.py`` pins both sets by a copy. ``tests/app/test_scw_guard.py``
maps every check in ``DONE`` to the function of ``infra.app.scw_guard`` that runs it, fails
when the map's keys differ from ``DONE``, and replaces each function with a spy. Three kinds
of check: one that must be called on the environment stage of a Scaleway project, also with
a block of the AWS phase and without a backend account, and on its bootstrap stage
(``scw-env``); one of the environment stage only (``scw-profile``: part o checks the
administrator's profile); and the online ones, the phases of ``ONLINE`` in
``infra.app.scw_guard``: called on the clean environment stage, never with a stopping finding
of an earlier phase (N1 not counted), without a backend account or on the bootstrap stage.
Their order and what else each of them waits for are in that module (W6, W-R13, W-H2, W-X7;
plan Z1.2.5j, J5; plan Z1.2.5k, K3, W-P10; plan Z1.2.5m, DM1; plan Z1.2.5r). Part f removes
the block when ``DONE`` equals ``REQUIRED``.

``org-projects`` and ``iam-keys-users`` are complete only together with ``iam-policies``: a
list cut by the permissions of the key agrees with its own ``total_count``, and only the read
sets of the plan application (``GUARD-POLICY-004``) say that it sees the whole organization.
That a set gives the whole list is an assumption until it is measured (plan Z1.2.5n,
assumption 1; part f needs the result before it removes the block).

``tofu-env`` has a second half that its spy cannot show: the file with the plan key's secret
is written only when nothing stops, N1 counted, so never before part f (plan Z1.2.5i, D2).
Its proof is the tests that replace ``DONE`` with every check of ``REQUIRED``: the file and
the environment are there, and in the same case without the replacement they are not.
"""

from typing import Final

from infra.domain.guard.aws_env import SOURCE
from infra.domain.results import Finding

INCOMPLETE: Final = "GUARD-INCOMPLETE-001"

# (check, part of Z1.2.5 that builds it); human decisions 2026-12-03 and 2026-12-07 (the
# split after the size threshold of part a moved scw-env and scw-profile to part j, the
# split of part j moved scw-profile on to part k) and 2026-12-14 (part b split into b, p, n, o,
# and part q took audit-alerts from n).
REQUIRED: Final[tuple[tuple[str, str], ...]] = (
    ("scw-env", "j"),
    ("scw-profile", "k"),
    ("profile-key-identity", "h"),
    ("key-pair", "e"),
    ("iam-keys-users", "p"),
    ("iam-policies", "n"),
    ("audit-alerts", "q"),
    ("org-projects", "b"),
    ("bootstrap-eu", "o"),
    ("key-creations", "c"),
    ("creation-baseline", "d"),
    ("project-buckets", "e"),
    ("canaries", "e"),
    ("approvals", "f"),
    ("tofu-env", "i"),
)
DONE: Final[frozenset[str]] = frozenset(
    {
        "scw-env",
        "scw-profile",
        "profile-key-identity",
        "org-projects",
        "iam-keys-users",
        "iam-policies",
        "audit-alerts",
        "tofu-env",
    }
)


def missing_checks() -> tuple[str, ...]:
    """The required checks that do not run yet, in the order of ``REQUIRED``."""
    return tuple(check for check, _ in REQUIRED if check not in DONE)


def incomplete_finding() -> Finding | None:
    """``GUARD-INCOMPLETE-001`` while a required check is missing (N1), else ``None``."""
    if not missing_checks():
        return None
    message = (
        "This version of infra does not run commands on Scaleway stages yet: the account"
        " guard of the EU provider is incomplete (ADR-029). Use a version with the full"
        " guard. For the bootstrap stage, a project without identities.scaleway takes the"
        " AWS path."
    )
    return Finding(source=SOURCE, severity="blocked", code=INCOMPLETE, message=message)
