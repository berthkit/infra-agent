"""The statuses of a stage (ADR-013), as data (plan Z1.11.7a, D8).

Only the names, in the order of ADR-013; the table of transitions belongs to Z1.11.1. The
names are part of the decision log's format (``docs/formats/log.md``): until M2.8 they may
change (ADR-022), afterwards only with ``infra.log/v1``.
"""

from typing import Final, Literal, get_args

Status = Literal[
    "planned",
    "expanded",
    "spec-approved",
    "package-ready",
    "applied",
    "verified",
    "held",
    "retired",
]
STATUSES: Final[tuple[Status, ...]] = get_args(Status)
