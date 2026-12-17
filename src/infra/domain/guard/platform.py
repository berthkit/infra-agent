"""The platform of the stage of one call: which account guard checks it (plan Z1.2.5a, D6).

The platform comes from the context and ``project.yaml``, never from a flag. An environment
with one platform block is a stage of that platform. An environment with both blocks needs
the platform of the stage's ``spec.yaml`` (``spec_platform``; Z1.8.8 passes it): without it
the call stops with ``GUARD-CONTEXT-002`` instead of choosing one. The bootstrap stage of a
project with ``identities.scaleway`` touches the identities of the EU provider, so it is a
Scaleway stage (human decision 2026-12-07, point 4); without them it stays an AWS stage as
before. No stage at all is ``GUARD-CONTEXT-001`` with the message of the AWS guard (W-R1).
"""

from typing import Final

from infra.domain.catalog.models import Platform
from infra.domain.context import BOOTSTRAP, Context
from infra.domain.guard.aws_env import SOURCE, context_finding
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy

PLATFORM_UNKNOWN: Final = "GUARD-CONTEXT-002"


def platform_unknown_finding() -> Finding:
    message = (
        "The environment has both an aws and a scaleway block, and this command does not know"
        " the platform of the stage. Run a command that reads the stage's spec.yaml, or keep"
        " one platform per environment."
    )
    return Finding(source=SOURCE, severity="error", code=PLATFORM_UNKNOWN, message=message)


def stage_platform(
    context: Context, tenancy: Tenancy | None, spec_platform: Platform | None = None
) -> Platform | Finding:
    """The platform whose guard checks this call, or the finding that stops it."""
    if tenancy is None or context.project is None:
        return context_finding()
    project = tenancy.project
    if context.environment is None:
        if context.stage != BOOTSTRAP:
            return context_finding()
        return "scaleway" if project.identities.scaleway is not None else "aws"
    environment = project.environments.get(context.environment)
    if environment is None:
        return context_finding()
    blocks: list[Platform] = []
    if environment.aws is not None:
        blocks.append("aws")
    if environment.scaleway is not None:
        blocks.append("scaleway")
    if not blocks:
        return context_finding()
    if len(blocks) == 1:
        return blocks[0]
    if spec_platform is not None and spec_platform in blocks:
        return spec_platform
    return platform_unknown_finding()
