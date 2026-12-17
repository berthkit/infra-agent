"""``WorkerAccess`` from ``guard_aws`` (plan Z1.11.7g, D3; conditions 8 and 20).

The guard hands out the decision log's access in the same expression as tofu's environment:
with no stopping finding (the bootstrap approval aside) and with the ``RoleId`` of its facts.
The access carries the guard's own request object and generated directory, so a run of the
log mode repeats exactly the check behind the guard's decision.
"""

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any

import pytest

from aws_guard_fixtures import (
    ROLE_ID,
    TOOL_ENV,
    Files,
    Source,
    Store,
    aws_guards,
    context,
    facts,
)
from aws_guard_fixtures import valid_tenancy as tenancy
from infra.app import guard as guard_module
from infra.app.guard import AwsGuardPorts, GuardedAws, GuardedSession, guard_aws, run_guarded
from infra.domain.guard.aws_errors import worker_failure_finding
from infra.domain.guard.aws_rules import GuardData, GuardResult, bootstrap_finding
from infra.domain.results import Finding, Severity

HOME = {"HOME": "/home/user"}


@contextmanager
def guarded(source: Source, store: Store, environ: dict[str, str] = HOME) -> Iterator[GuardedAws]:
    with guard_aws(context(), tenancy(), environ, Files(), store, source, windows=False) as result:
        yield result


def finding(severity: Severity, code: str = "TEST-GUARD-001") -> Finding:
    return Finding(source="guard", severity=severity, code=code, message="m")


def rules(monkeypatch: pytest.MonkeyPatch, found: Sequence[Finding]) -> None:
    """The rules on the facts give ``found`` (every stopping kind without its own facts)."""

    def identity_result(*args: Any) -> GuardResult:
        return GuardResult(tuple(found), GuardData(profile="dev"))

    monkeypatch.setattr(guard_module, "identity_result", identity_result)


def test_the_access_carries_the_guards_request_directory_and_role_id() -> None:
    store, source = Store(), Source(facts())
    with guarded(source, store) as result:
        assert result.tool_env == TOOL_ENV
        assert result.worker is not None
        (request,) = source.requests
        assert result.worker.request is request
        assert result.worker.role_id == ROLE_ID
        assert result.worker.paths.directory.name == "generated"
    assert store.handed_out == 1


@pytest.mark.parametrize(
    ("found", "given"),
    [
        pytest.param([], True, id="clean"),
        pytest.param([finding("warning")], True, id="warning"),
        pytest.param([bootstrap_finding()], True, id="bootstrap-approval"),
        pytest.param([finding("error")], False, id="error"),
        pytest.param([finding("blocked")], False, id="blocked"),
        pytest.param([finding("approval_required")], False, id="other-approval"),
        pytest.param([bootstrap_finding(), finding("blocked")], False, id="approval-and-block"),
    ],
)
def test_the_access_comes_exactly_with_tofus_environment(
    monkeypatch: pytest.MonkeyPatch, found: list[Finding], given: bool
) -> None:
    rules(monkeypatch, found)
    store = Store()
    with guarded(Source(facts()), store) as result:
        assert (result.worker is not None) is given
        assert (result.tool_env is not None) is given
    assert store.handed_out == int(given)


@pytest.mark.parametrize(
    ("environ", "answer"),
    [
        pytest.param({**HOME, "AWS_ACCESS_KEY_ID": "x"}, facts(), id="offline-block"),
        pytest.param(HOME, worker_failure_finding("timeout"), id="subprocess-failure"),
        pytest.param(HOME, facts("Admin"), id="identity-block"),
    ],
)
def test_no_access_after_a_stopping_finding(environ: dict[str, str], answer: Finding | Any) -> None:
    store = Store()
    with guarded(Source(answer), store, environ) as result:
        assert (result.worker, result.tool_env) == (None, None)
    assert store.handed_out == 0


def test_facts_without_a_role_id_give_neither_and_the_body_does_not_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Condition 20: impossible when the gate passes (F8), so the rules are replaced here.
    rules(monkeypatch, [])
    plain = facts()
    assert plain.caller is not None
    answer = plain.model_copy(
        update={"caller": plain.caller.model_copy(update={"role_id_prefix": None})}
    )
    store = Store()
    with guarded(Source(answer), store) as result:
        assert (result.worker, result.tool_env) == (None, None)
    assert store.handed_out == 0
    sessions: list[GuardedSession] = []
    ports = AwsGuardPorts(files=Files(), store=Store(), source=Source(answer))
    run = run_guarded(context(), tenancy(), HOME, aws_guards(ports), sessions.append, windows=False)
    assert (run.ran, sessions) == (False, [])
    assert [f.code for f in run.findings] == ["GUARD-ENFORCE-001"]


def test_run_guarded_gives_the_body_the_access() -> None:
    sessions: list[GuardedSession] = []
    source = Source(facts())
    ports = AwsGuardPorts(files=Files(), store=Store(), source=source)
    run = run_guarded(context(), tenancy(), HOME, aws_guards(ports), sessions.append, windows=False)
    assert run.ran
    (session,) = sessions
    (request,) = source.requests
    assert session.worker.request is request
    assert session.worker.role_id == ROLE_ID
