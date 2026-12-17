"""``run_guarded`` chooses the account guard by the platform of the stage (plan Z1.2.5a, D1,
D6; W-R1, W-R16, W-R18).

Stand-in guards count their runs: an AWS stage runs only ``AwsAccountGuard``, a Scaleway
stage only ``ScalewayAccountGuard``; no stage or a platform without a guard runs none. The
real ``AwsAccountGuard`` refuses a Scaleway stage, and the AWS guard's functions without
``backend`` keep ``GUARD-CONTEXT-001`` for an environment without an aws block.
"""

from collections.abc import Iterator, Mapping
from contextlib import contextmanager

import pytest

from aws_guard_fixtures import (
    TOOL_ENV,
    Files,
    Source,
    Store,
    aws_guards,
    context,
    facts,
    valid_tenancy,
)
from infra.app.guard import (
    AwsAccountGuard,
    AwsGuardPorts,
    GuardedSession,
    check_aws_account,
    guard_aws,
    offline_aws_check,
    run_guarded,
)
from infra.app.scw_guard import ScalewayAccountGuard
from infra.domain.catalog.models import Platform
from infra.domain.context import Context
from infra.domain.guard.aws_rules import GuardData
from infra.domain.guard.scw_profile import ScwGuardData
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from infra.ports.account_guard import AccountGuard, GuardOutcome
from scw_guard_fixtures import (
    APPLICATION,
    ORGANIZATION,
    PROJECT,
    ScwApiStub,
    ScwFiles,
    ScwStore,
    backend_facts,
    backend_files,
    bootstrap_context,
    both_blocks,
    eu_context,
    scw_tenancy,
)

HOME = {"HOME": "/home/user"}


class CountingGuard:
    """An ``AccountGuard`` that counts its runs and yields a fixed outcome."""

    def __init__(self, outcome: GuardOutcome) -> None:
        self.outcome = outcome
        self.runs: list[Context] = []

    @contextmanager
    def run(
        self,
        context: Context,
        tenancy: Tenancy | None,
        environ: Mapping[str, str],
        *,
        windows: bool,
    ) -> Iterator[GuardOutcome]:
        self.runs.append(context)
        yield self.outcome


BLOCK = Finding(source="guard", severity="blocked", code="TEST-GUARD-001", message="m")


def counting() -> tuple[CountingGuard, CountingGuard]:
    blocked = GuardOutcome((BLOCK,), GuardData(), None, None, None, ())
    return CountingGuard(blocked), CountingGuard(blocked)


def sessions_of(
    ctx: Context, tenancy: Tenancy | None, guards: Mapping[Platform, AccountGuard]
) -> tuple[list[str], list[GuardedSession], bool]:
    sessions: list[GuardedSession] = []
    run = run_guarded(ctx, tenancy, HOME, guards, sessions.append, windows=False)
    return [finding.code for finding in run.findings], sessions, run.ran


@pytest.mark.parametrize(
    ("ctx", "tenancy", "platform"),
    [
        pytest.param(context(), valid_tenancy(), "aws", id="aws-env"),
        pytest.param(
            context(environment=None, stage="bootstrap"), valid_tenancy(), "aws", id="aws-bootstrap"
        ),
        pytest.param(
            eu_context(environment="dev"), scw_tenancy(), "aws", id="mixed-project-aws-env"
        ),
        pytest.param(eu_context(), scw_tenancy(), "scaleway", id="scaleway-env"),
        pytest.param(bootstrap_context(), scw_tenancy(), "scaleway", id="scaleway-bootstrap"),
    ],
)
def test_only_the_guard_of_the_stages_platform_runs(
    ctx: Context, tenancy: Tenancy, platform: Platform
) -> None:
    aws, scaleway = counting()
    codes, sessions, ran = sessions_of(ctx, tenancy, {"aws": aws, "scaleway": scaleway})
    assert (codes, sessions, ran) == (["TEST-GUARD-001"], [], False)
    ran_aws, ran_scaleway = len(aws.runs), len(scaleway.runs)
    assert (ran_aws, ran_scaleway) == ((1, 0) if platform == "aws" else (0, 1))


def test_no_stage_runs_no_guard() -> None:
    aws, scaleway = counting()
    guards: dict[Platform, AccountGuard] = {"aws": aws, "scaleway": scaleway}
    for ctx, tenancy in ((context(), None), (context(environment=None), valid_tenancy())):
        assert sessions_of(ctx, tenancy, guards) == (["GUARD-CONTEXT-001"], [], False)
    assert (aws.runs, scaleway.runs) == ([], [])


def test_an_environment_with_both_blocks_runs_no_guard() -> None:
    # Z1.12.3 (plan Z1.2.5a, D6): no platform is chosen for the stage, so no guard and no
    # body run; the AWS guard never checks such a stage by default.
    aws, scaleway = counting()
    guards: dict[Platform, AccountGuard] = {"aws": aws, "scaleway": scaleway}
    assert sessions_of(eu_context(), both_blocks(), guards) == (["GUARD-CONTEXT-002"], [], False)
    assert (aws.runs, scaleway.runs) == ([], [])


def test_a_platform_without_a_guard_is_enforce() -> None:
    # Fail-closed: no default guard for a platform the composition forgot.
    aws, _ = counting()
    assert sessions_of(eu_context(), scw_tenancy(), {"aws": aws}) == (
        ["GUARD-ENFORCE-001"],
        [],
        False,
    )
    assert aws.runs == []


def test_a_scaleway_stage_never_runs_the_body_through_the_real_guards() -> None:
    # Both real guards, as account_guards composes them, on stand-in ports.
    def guards() -> dict[Platform, AccountGuard]:
        ports = AwsGuardPorts(backend_files(), Store(), Source(backend_facts()))
        scaleway = ScalewayAccountGuard(ports, ScwFiles(), ScwApiStub(), ScwStore())
        return {"aws": AwsAccountGuard(ports), "scaleway": scaleway}

    for ctx in (eu_context(), bootstrap_context()):
        assert sessions_of(ctx, scw_tenancy(), guards()) == (["GUARD-INCOMPLETE-001"], [], False)


def test_an_aws_stage_runs_the_body_with_both_guards_composed() -> None:
    store, source = Store(), Source(facts())
    ports = AwsGuardPorts(Files(), store, source)
    guards: dict[Platform, AccountGuard] = {
        "aws": AwsAccountGuard(ports),
        "scaleway": ScalewayAccountGuard(ports, ScwFiles(), ScwApiStub(), ScwStore()),
    }
    codes, sessions, ran = sessions_of(context(), valid_tenancy(), guards)
    assert (codes, ran) == ([], True)
    assert sessions[0].tool_env == TOOL_ENV
    assert sessions[0].scaleway is None  # plan Z1.2.5h, D15: an AWS stage


def test_the_session_gets_the_scaleway_identity_of_the_outcome() -> None:
    # Plan Z1.2.5m: GuardedSession.scaleway is GuardOutcome.scaleway (the real guard hands out
    # tool_env only without N1: tests/app/test_scw_guard.py, plan Z1.2.5i).
    ports = AwsGuardPorts(Files(), Store(), Source(facts()))
    _, (aws_session,), _ = sessions_of(context(), valid_tenancy(), aws_guards(ports))
    data = ScwGuardData("plan", ORGANIZATION, PROJECT, APPLICATION, 3300, 3000)
    outcome = GuardOutcome((), GuardData(), data, TOOL_ENV, aws_session.worker, ())
    guards: dict[Platform, AccountGuard] = {"scaleway": CountingGuard(outcome)}
    codes, sessions, ran = sessions_of(eu_context(), scw_tenancy(), guards)
    assert (codes, ran, sessions[0].scaleway) == ([], True, data)


# --- W-R18: the backend account only through ScalewayAccountGuard ---------------------------


@pytest.mark.parametrize("ctx", [eu_context(), bootstrap_context()], ids=["env", "bootstrap"])
def test_the_aws_account_guard_refuses_a_scaleway_stage(ctx: Context) -> None:
    store, source = Store(), Source(backend_facts())
    guard = AwsAccountGuard(AwsGuardPorts(backend_files(), store, source))
    with guard.run(ctx, scw_tenancy(), HOME, windows=False) as outcome:
        pass
    assert [f.code for f in outcome.findings] == ["GUARD-ENFORCE-001"]
    assert (outcome.tool_env, outcome.worker) == (None, None)
    assert (store.materialized, source.requests) == ([], [])


def test_without_backend_an_environment_without_an_aws_block_is_context_001() -> None:
    store, source = Store(), Source(backend_facts())
    files, tenancy = backend_files(), scw_tenancy()
    offline = offline_aws_check(eu_context(), tenancy, HOME, files, False)
    assert [f.code for f in offline.findings] == ["GUARD-CONTEXT-001"]
    with guard_aws(eu_context(), tenancy, HOME, files, store, source, windows=False) as guarded:
        assert [f.code for f in guarded.result.findings] == ["GUARD-CONTEXT-001"]
        assert (guarded.tool_env, guarded.worker) == (None, None)
    result = check_aws_account(eu_context(), tenancy, HOME, files, store, source, windows=False)
    assert [f.code for f in result.findings] == ["GUARD-CONTEXT-001"]
    assert (store.materialized, source.requests) == ([], [])


def test_aws_guards_of_the_fixtures_is_the_aws_guard_alone() -> None:
    ports = AwsGuardPorts(Files(), Store(), Source(facts()))
    (platform,) = aws_guards(ports)
    assert platform == "aws"
