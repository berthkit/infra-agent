"""``stage_platform``: every row of D6 (plan Z1.2.5a; W-R1, W-R16).

No stage is ``GUARD-CONTEXT-001`` with the message of the AWS guard since Z1.2.4; an
environment with two platform blocks is ``GUARD-CONTEXT-002`` unless the stage's spec gives
the platform; the bootstrap stage follows ``identities.scaleway``.
"""

import pytest

from aws_guard_fixtures import context, valid_tenancy
from infra.domain.context import Context
from infra.domain.guard.aws_env import context_finding, stage_of
from infra.domain.guard.platform import stage_platform
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from scw_guard_fixtures import (
    bootstrap_context,
    both_blocks,
    eu_context,
    scw_tenancy,
    without_scaleway_identities,
)


def code(result: object) -> str:
    assert isinstance(result, Finding)
    return result.code


@pytest.mark.parametrize(
    ("ctx", "tenancy"),
    [
        pytest.param(context(), None, id="no-tenancy"),
        pytest.param(context(project=None, environment=None), valid_tenancy(), id="no-project"),
        pytest.param(context(environment=None), valid_tenancy(), id="project-level"),
        pytest.param(context(environment=None, stage="net"), valid_tenancy(), id="no-env"),
        pytest.param(context(environment="qa"), valid_tenancy(), id="unknown-env"),
        pytest.param(context(), valid_tenancy(dev_without_aws=True), id="no-block"),
    ],
)
def test_no_stage_is_context_001_with_the_message_of_the_aws_guard(
    ctx: Context, tenancy: Tenancy | None
) -> None:
    result = stage_platform(ctx, tenancy)
    assert result == context_finding()
    # W-R1: the same finding stage_of gave and gives, with the message of Z1.2.4.
    assert result == stage_of(ctx, tenancy)
    assert (result.severity, result.message) == (
        "error",
        "This command works on an AWS stage: run it in the directory of an environment with"
        " an aws block or of the project's bootstrap stage, or give --project and --env.",
    )


def test_an_environment_with_one_block_is_a_stage_of_that_platform() -> None:
    assert stage_platform(context(), valid_tenancy()) == "aws"
    assert stage_platform(eu_context(environment="dev"), scw_tenancy()) == "aws"
    assert stage_platform(eu_context(), scw_tenancy()) == "scaleway"
    # A spec platform never overrides the only block.
    assert stage_platform(eu_context(), scw_tenancy(), "aws") == "scaleway"


def test_two_blocks_need_the_platform_of_the_spec() -> None:
    tenancy = both_blocks()
    result = stage_platform(eu_context(), tenancy)
    assert code(result) == "GUARD-CONTEXT-002"
    assert isinstance(result, Finding)
    assert result.severity == "error"
    assert stage_platform(eu_context(), tenancy, "aws") == "aws"
    assert stage_platform(eu_context(), tenancy, "scaleway") == "scaleway"


def test_the_bootstrap_stage_follows_identities_scaleway() -> None:
    # W-R16: a project with identities.scaleway is a Scaleway stage (human decision 4).
    assert stage_platform(bootstrap_context(), scw_tenancy()) == "scaleway"
    assert stage_platform(bootstrap_context(), without_scaleway_identities(scw_tenancy())) == "aws"
    assert stage_platform(context(environment=None, stage="bootstrap"), valid_tenancy()) == "aws"
