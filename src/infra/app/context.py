"""Resolve the context of one call (plan Z1.2.3, D3-D8, U13).

Order: flags that cannot be used at all; client.yaml and the --client assertion first, so
a foreign repository gives one block and no findings about its files (U13); the levels
from the directory and the flags; the project's files; the environment; the profiles.
"""

from infra.domain.context import (
    Context,
    ContextRequest,
    argument_findings,
    choose_profile,
    choose_scw_profile,
    client_finding,
    environment_finding,
    levels_from_parts,
    merge_levels,
)
from infra.domain.results import Blocked, Failed, Finding
from infra.ports.repo_context import RepoContext


def resolve_context(request: ContextRequest, repo: RepoContext) -> tuple[Context, list[Finding]]:
    """The context and its warnings; raises ``Failed`` (exit code 1) or ``Blocked`` (2)."""
    errors = argument_findings(request)
    if errors:
        raise Failed(*errors)
    client = repo.client()
    block = client_finding(request, client.metadata.id)
    if block is not None:
        raise Blocked(block)
    levels = merge_levels(levels_from_parts(repo.rel_parts()), request)
    if levels.project is not None:
        tenancy = repo.tenancy(levels.project)
        client = tenancy.client
        if levels.environment is not None:
            missing = environment_finding(
                levels.environment, frozenset(tenancy.project.environments)
            )
            if missing is not None:
                raise Failed(missing)
    profile, warnings = choose_profile(request)
    context = Context(
        client=client.metadata.id,
        project=levels.project,
        environment=levels.environment,
        stage=levels.stage,
        aws_profile=profile,
        scw_profile=choose_scw_profile(request),
    )
    return context, warnings
