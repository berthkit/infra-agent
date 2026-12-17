"""The account guard of a cloud command, one per platform (plan Z1.2.5a, D1; ADR-028).

``run_guarded`` chooses the guard by the platform of the stage and runs it in the plan mode
(the human mode comes with Z1.10.5). Every guard yields a ``GuardOutcome`` inside a ``with``
block, so files it generated live while the body runs. A Scaleway stage has two identities:
the plan role of the backend account in AWS (``aws``; state and decision log, ADR-023) and
the profile of the EU provider (``scaleway``).

Invariant: ``tool_env`` and ``worker`` come both or neither; a guard hands them out only
when its result lets tofu run. ``cleanup_findings`` is filled when the block ends.
"""

from collections.abc import Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Protocol

from infra.domain.context import Context
from infra.domain.guard.aws_rules import GuardData
from infra.domain.guard.scw_profile import ScwGuardData
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from infra.ports.aws_identity import ToolEnv, WorkerAccess


@dataclass(frozen=True)
class GuardOutcome:
    """The guard's findings in canonical order and what it hands out."""

    findings: tuple[Finding, ...]
    aws: GuardData
    scaleway: ScwGuardData | None
    tool_env: ToolEnv | None
    worker: WorkerAccess | None
    cleanup_findings: Sequence[Finding]


class AccountGuard(Protocol):
    """The guard of one platform in the plan mode."""

    def run(
        self,
        context: Context,
        tenancy: Tenancy | None,
        environ: Mapping[str, str],
        *,
        windows: bool,
    ) -> AbstractContextManager[GuardOutcome]: ...
