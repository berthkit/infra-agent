"""The whole AWS guard, ``guard_aws`` and ``check_aws_account`` (plan Z1.2.4, D14, D17, S8,
V4; B16, B17, B18c, B40; Z1.2.4c).

With stand-ins for ``AwsConfigStore`` and ``AwsIdentitySource``: the order of the phases,
nothing started after an offline finding (B18c), ``tool_env`` only by ``tool_env_allowed``
(B40), a ``probe`` that answers with a finding (V4 (1)) and the clean-up warnings after the
``with`` block (V4 (2)). End to end with moto: the real ``TempConfigStore`` and the logic of
the subprocess run in this process (the network guard of pytest covers it), for the plan
mode (B16) and the bootstrap exception (B17).
"""

import datetime
import inspect
import io
import json
import os
import subprocess
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import botocore.session
import pytest
from moto import mock_aws

import network_guard
from aws_guard_fixtures import (
    ACCOUNT,
    HELPER,
    MFA_TRUST,
    TOOL_ENV,
    WORKER,
    Answer,
    Files,
    Source,
    Store,
    aws_guards,
    context,
    facts,
    profile,
    valid_tenancy,
)
from infra.adapters.aws.env import aws_set_env
from infra.adapters.aws.files import TempConfigStore
from infra.adapters.aws.protocol import decode_facts, encode_facts
from infra.adapters.aws.worker import logic
from infra.app import guard as guard_module
from infra.app.guard import (
    AwsGuardPorts,
    GuardedAws,
    GuardedRun,
    GuardedSession,
    check_aws_account,
    guard_aws,
    run_guarded,
)
from infra.domain.guard.aws_errors import worker_failure_finding
from infra.domain.guard.aws_protocol import (
    IdentityFacts,
    IdentityRequest,
)
from infra.domain.guard.aws_rules import BootstrapException, GuardResult, bootstrap_finding
from infra.domain.results import Blocked, Failed, Finding, LeftBehind
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.models import AwsRole, LocalLogin
from infra.ports.aws_identity import (
    IsolatedPaths,
    ToolEnv,
)

HOME = {"HOME": "/home/user"}
BOOTSTRAP = BootstrapException((AwsRole(account=ACCOUNT, role="admins/infra-bootstrap"),))


def local_tenancy() -> Tenancy:
    base = valid_tenancy()
    aws = base.client.clouds.aws
    assert aws is not None
    clouds = base.client.clouds.model_copy(
        update={"aws": aws.model_copy(update={"login": LocalLogin(method="local")})}
    )
    return Tenancy(base.client.model_copy(update={"clouds": clouds}), base.project, "x")


@contextmanager
def guarded(
    store: Store,
    source: Source,
    *,
    files: Files | None = None,
    environ: Mapping[str, str] = HOME,
    bootstrap: BootstrapException | None = None,
    tenancy: Tenancy | None = None,
) -> Iterator[GuardedAws]:
    with guard_aws(
        context(),
        tenancy or valid_tenancy(),
        environ,
        files or Files(),
        store,
        source,
        bootstrap,
        windows=False,
    ) as result:
        yield result


def codes(result: GuardedAws) -> list[str]:
    return [finding.code for finding in result.result.findings]


# --- the order of the phases and tool_env (D14, S8; B16, B17, B40) ----------------------------


def test_b16_infra_plan_gets_the_environment_of_tofu() -> None:
    store, source = Store(), Source(facts())
    with guarded(store, source) as result:
        assert result.result.findings == ()
        assert result.tool_env == TOOL_ENV
        assert result.result.data.profile == "dev"
        assert result.result.data.role == f"arn:aws:iam::{ACCOUNT}:role/infra-plan"
    assert store.handed_out == 1
    (request,) = source.requests
    assert (request.mode, request.stage_account, request.region) == (
        "plan",
        ACCOUNT,
        "eu-west-1",
    )
    assert request.expected_sections == {
        k: dict(v) for k, v in store.materialized[0].expected_sections.items()
    }


def test_b17_the_bootstrap_exception_gets_it_with_only_the_approval() -> None:
    store = Store()
    source = Source(facts("infra-bootstrap", "/admins/"))
    with guarded(
        store,
        source,
        files=Files(profile("admins/infra-bootstrap")),
        bootstrap=BOOTSTRAP,
        tenancy=local_tenancy(),
    ) as result:
        assert codes(result) == ["GUARD-SESSION-001", "GUARD-BOOTSTRAP-001"]
        assert result.tool_env is None
    # With a session of at most one hour (B17 proper):
    timed = facts("infra-bootstrap", "/admins/")
    assert timed.credentials is not None
    assert timed.caller is not None
    now = datetime.datetime(2026, 11, 17, 12, tzinfo=datetime.UTC)
    timed = timed.model_copy(
        update={
            "credentials": timed.credentials.model_copy(
                update={"expiry": now + datetime.timedelta(seconds=3600)}
            ),
            "caller": timed.caller.model_copy(update={"response_time": now}),
        }
    )
    store = Store()
    source = Source(timed)
    with guarded(
        store,
        source,
        files=Files(profile("admins/infra-bootstrap")),
        bootstrap=BOOTSTRAP,
        tenancy=local_tenancy(),
    ) as result:
        assert codes(result) == ["GUARD-BOOTSTRAP-001"]
        assert result.result.data.mfa == "checked-trust-policy"
        assert result.tool_env == TOOL_ENV
    (request,) = source.requests
    assert (request.mode, request.bootstrap_role_names) == ("human-bootstrap", ("infra-bootstrap",))


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        pytest.param(facts("Admin"), "GUARD-IDENTITY-001", id="b3-other-role"),
        pytest.param(facts(account="111122223333"), "GUARD-ACCOUNT-001", id="b1-account"),
        pytest.param(facts(path="/other/"), "GUARD-IDENTITY-001", id="b4-path"),
        pytest.param(
            IdentityFacts(error_step="credentials", error="assume-role-denied"),
            "GUARD-STS-003",
            id="refused",
        ),
        pytest.param(worker_failure_finding("timeout"), "GUARD-WORKER-001", id="v4-finding"),
    ],
)
def test_b40_a_blocking_identity_gives_no_environment(answer: Answer, code: str) -> None:
    store = Store()
    with guarded(store, Source(answer)) as result:
        assert codes(result) == [code]
        assert result.tool_env is None
    assert store.handed_out == 0


def test_a_warning_of_the_offline_phase_stays_in_the_result() -> None:
    environ = {**HOME, "AWS_REGION": "us-east-1"}
    with guarded(Store(), Source(facts()), environ=environ) as result:
        assert codes(result) == ["GUARD-REGION-002"]
        assert result.tool_env == TOOL_ENV


# --- B18c: an offline finding starts nothing -------------------------------------------------

OFFLINE = [
    pytest.param({**HOME, "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"}, None, id="env-001"),
    pytest.param({**HOME, "HTTPS_PROXY": "http://proxy.invalid:3128"}, None, id="tls-002"),
    pytest.param({}, None, id="env-003"),
    pytest.param(HOME, Files(profile() + "mfa_serial = arn:aws:iam::1:mfa/x\n"), id="profile"),
    pytest.param(
        HOME, Files(profile().replace(ACCOUNT, "444455556666", 1)), id="account-of-profile"
    ),
]


@pytest.mark.parametrize(("environ", "files"), OFFLINE)
@pytest.mark.parametrize("bootstrap", [None, BOOTSTRAP])
def test_b18c_an_offline_finding_starts_nothing(
    environ: Mapping[str, str], files: Files | None, bootstrap: BootstrapException | None
) -> None:
    store, source = Store(), Source(facts())
    with guarded(store, source, files=files, environ=environ, bootstrap=bootstrap) as result:
        assert result.tool_env is None
        assert result.result.findings
        assert ("GUARD-BOOTSTRAP-001" in codes(result)) is (bootstrap is not None)
    assert (store.materialized, source.requests, store.handed_out) == ([], [], 0)
    assert network_guard.ATTEMPTS == []


# --- the directory's life and the clean-up (D17, V4 (2)) ------------------------------------------

CLEANUP = Finding(source="guard", severity="warning", code="GUARD-CLEANUP-001", message="m")


def test_the_cleanup_warning_is_read_after_the_block() -> None:
    store = Store(cleanup=(CLEANUP,))
    with guarded(store, Source(facts())) as result:
        open_inside = not store.closed
        empty_inside = list(result.cleanup_findings) == []
    assert (open_inside, empty_inside, store.closed) == (True, True, True)
    assert list(result.cleanup_findings) == [CLEANUP]


def test_an_exception_in_the_block_still_removes_the_directory() -> None:
    store = Store()
    with pytest.raises(RuntimeError), guarded(store, Source(facts())):
        raise RuntimeError
    assert store.closed


def test_check_aws_account_has_no_environment_and_adds_the_cleanup() -> None:
    store = Store(cleanup=(CLEANUP,))
    result = check_aws_account(
        context(), valid_tenancy(), HOME, Files(), store, Source(facts()), windows=False
    )
    assert [f.code for f in result.findings] == ["GUARD-CLEANUP-001"]
    assert store.closed


def test_the_signature_of_guard_aws() -> None:
    parameters = inspect.signature(guard_aws).parameters
    assert list(parameters) == [
        "context",
        "tenancy",
        "environ",
        "files",
        "store",
        "source",
        "bootstrap",
        "windows",
        "backend",  # the backend account of a Scaleway stage (plan Z1.2.5a, W-R18)
        "offline",  # its offline phase, read once (plan Z1.2.5j, J1, J12)
    ]


# --- end to end with moto: TempConfigStore and the subprocess's logic in this process ------------

BOTOCORE_READS_IN_LOCALE = pytest.mark.filterwarnings(
    r"ignore:'encoding' argument not specified:EncodingWarning:botocore\.configloader"
)


class _Helper:
    """A finished credential_process helper with fake keys (no process is started)."""

    returncode = 0

    def __init__(self) -> None:
        self.stdout = io.BytesIO(
            json.dumps(
                {
                    "Version": 1,
                    "AccessKeyId": "ASIAEXAMPLEEXAMPLE00",
                    "SecretAccessKey": "fake-secret-for-tests",
                    "SessionToken": "fake-token-for-tests",
                }
            ).encode()
        )

    def wait(self, timeout: float | None = None) -> int:
        return 0

    def kill(self) -> None:
        pass


class InProcessSource:
    """``AwsIdentitySource`` that runs the subprocess's logic here, with its environment."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._monkeypatch = monkeypatch
        self.helper_args: list[list[str]] = []

    def _popen(self, args: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
        self.helper_args.append(list(args))
        return _Helper()  # type: ignore[return-value]

    def probe(self, paths: IsolatedPaths, request: IdentityRequest) -> IdentityFacts | Finding:
        for name, value in aws_set_env(paths).items():
            self._monkeypatch.setenv(name, value)
        answer = decode_facts(encode_facts(logic.run(request, popen=self._popen)))
        assert isinstance(answer, IdentityFacts)
        return answer


@pytest.fixture
def moto_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    for name in list(os.environ):
        if name.upper().startswith(("AWS_", "BOTO")):
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    with mock_aws():
        yield tmp_path
    assert network_guard.ATTEMPTS == []


def _create_role(name: str, path: str) -> None:
    iam: Any = botocore.session.Session().create_client(
        "iam",
        region_name="eu-west-1",
        aws_access_key_id="AKIAIOSFODNN7EXAMPLE",
        aws_secret_access_key="fake-secret-for-tests",  # noqa: S106 (a fake value)
    )
    iam.create_role(RoleName=name, Path=path, AssumeRolePolicyDocument=json.dumps(MFA_TRUST))


@BOTOCORE_READS_IN_LOCALE
def test_b16_end_to_end_with_moto(moto_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _create_role("infra-plan", "/")
    source = InProcessSource(monkeypatch)
    store = TempConfigStore(moto_env)
    with guard_aws(
        context(), valid_tenancy(), HOME, Files(), store, source, windows=False
    ) as result:
        assert result.result.findings == ()
        assert result.tool_env is not None
        assert result.tool_env.set_env["AWS_PROFILE"] == "infra"
        config_file = Path(result.tool_env.set_env["AWS_CONFIG_FILE"])
        assert config_file.read_text(encoding="ascii").startswith("[profile infra]\n")
        assert result.result.data.role == f"arn:aws:iam::{ACCOUNT}:role/infra-plan"
        assert result.result.data.expires_in_s is not None
    assert list(result.cleanup_findings) == []
    assert not config_file.exists()
    assert source.helper_args == [[HELPER]] * len(source.helper_args)


@BOTOCORE_READS_IN_LOCALE
def test_b17_end_to_end_with_moto(moto_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _create_role("infra-bootstrap", "/admins/")
    result = check_aws_account(
        context(),
        local_tenancy(),
        HOME,
        Files(profile("admins/infra-bootstrap")),
        TempConfigStore(moto_env),
        InProcessSource(monkeypatch),
        BOOTSTRAP,
        windows=False,
    )
    assert [f.code for f in result.findings] == ["GUARD-BOOTSTRAP-001"]
    assert result.data.mfa == "checked-trust-policy"
    assert result.data.expires_in_s is not None
    assert result.data.expires_in_s <= 3605


@BOTOCORE_READS_IN_LOCALE
def test_b1_end_to_end_with_moto_never_reaches_iam(
    moto_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The account of role_arn is checked offline (Q1); a session that still lands in another
    # account (here: role_arn of the stage, moto answering for another one) is B1 on the
    # worker (test_worker_moto.py). Here: the offline block starts nothing end to end.
    files = Files(profile().replace(ACCOUNT, "444455556666", 1))
    source = InProcessSource(monkeypatch)
    result = check_aws_account(
        context(), valid_tenancy(), HOME, files, TempConfigStore(moto_env), source, windows=False
    )
    assert [f.code for f in result.findings] == ["GUARD-ACCOUNT-001"]
    assert source.helper_args == []


# --- run_guarded: the use case of a cloud command (plan Z1.2.6, D2-D6) -------------------------


class Body:
    """The body of a cloud command: counts its runs and keeps what it saw."""

    def __init__(self, store: Store | None = None, outcome: BaseException | None = None) -> None:
        self.sessions: list[GuardedSession] = []
        self.open_inside: list[bool] = []
        self._store = store
        self._outcome = outcome

    def __call__(self, session: GuardedSession) -> str:
        self.sessions.append(session)
        if self._store is not None:
            self.open_inside.append(not self._store.closed)
        if self._outcome is not None:
            raise self._outcome
        return "done"


def run(
    store: Store,
    source: Source,
    body: Body,
    *,
    environ: Mapping[str, str] = HOME,
    tenancy: Tenancy | None = None,
) -> GuardedRun[str]:
    ports = AwsGuardPorts(files=Files(), store=store, source=source)
    guards = aws_guards(ports)
    return run_guarded(context(), tenancy or valid_tenancy(), environ, guards, body, windows=False)


def test_run_guarded_runs_the_body_inside_the_block_with_the_same_tenancy() -> None:
    store, tenancy = Store(cleanup=(CLEANUP,)), valid_tenancy()
    body = Body(store)
    result = run(store, Source(facts()), body, tenancy=tenancy)
    assert (result.ran, result.value) == (True, "done")
    (session,) = body.sessions
    assert body.open_inside == [True]
    assert session.tenancy is tenancy
    assert session.tool_env == TOOL_ENV
    assert session.context == context()
    assert session.guard.role == f"arn:aws:iam::{ACCOUNT}:role/infra-plan"
    # The clean-up warning arrives after the block, with the body's value.
    assert [f.code for f in result.findings] == ["GUARD-CLEANUP-001"]


def test_run_guarded_after_an_offline_block_starts_nothing() -> None:
    store, source, body = Store(), Source(facts()), Body()
    result = run(store, source, body, environ={**HOME, "AWS_ACCESS_KEY_ID": "x"})
    assert (result.ran, result.value, body.sessions) == (False, None, [])
    assert (store.materialized, source.requests, store.handed_out) == ([], [], 0)
    assert [f.code for f in result.findings] == ["GUARD-ENV-001"]


def test_run_guarded_after_a_blocking_identity_does_not_run_the_body() -> None:
    store, body = Store(), Body()
    result = run(store, Source(facts("admin")), body)
    assert (result.ran, body.sessions, store.handed_out) == (False, [], 0)
    assert [f.code for f in result.findings] == ["GUARD-IDENTITY-001"]


def _stand_in_guard(found: tuple[Finding, ...], tool_env: ToolEnv | None) -> Callable[..., Any]:
    @contextmanager
    def fake(*args: Any, **kwargs: Any) -> Iterator[GuardedAws]:
        worker = None if tool_env is None else WORKER
        yield GuardedAws(GuardResult(found), tool_env, [CLEANUP], worker)

    return fake


def test_the_environment_and_the_logs_access_go_together() -> None:
    # impl-rv Z1.11.7g r1, note 5: both or neither, checked by the type itself.
    result = GuardResult(())
    assert GuardedAws(result, TOOL_ENV, (), WORKER).worker is WORKER
    assert GuardedAws(result, None, ()).worker is None
    for tool_env, worker in ((TOOL_ENV, None), (None, WORKER)):
        with pytest.raises(ValueError, match="both or neither"):
            GuardedAws(result, tool_env, (), worker)


def test_run_guarded_does_not_run_the_body_with_the_bootstrap_approval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # guard_aws hands out the environment here (S8); the second gate does not (D2).
    monkeypatch.setattr(
        guard_module, "guard_aws", _stand_in_guard((bootstrap_finding(),), TOOL_ENV)
    )
    body = Body()
    result = run(Store(), Source(facts()), body)
    assert (result.ran, body.sessions) == (False, [])
    assert [f.code for f in result.findings] == ["GUARD-BOOTSTRAP-001", "GUARD-CLEANUP-001"]


def test_run_guarded_without_an_environment_or_a_reason_is_enforce(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    warning = Finding(source="guard", severity="warning", code="GUARD-REGION-002", message="m")
    monkeypatch.setattr(guard_module, "guard_aws", _stand_in_guard((warning,), None))
    body = Body()
    result = run(Store(), Source(facts()), body)
    assert (result.ran, body.sessions) == (False, [])
    assert [f.code for f in result.findings] == [
        "GUARD-ENFORCE-001",
        "GUARD-CLEANUP-001",
        "GUARD-REGION-002",
    ]


BODY_BLOCK = Finding(source="test", severity="blocked", code="TEST-BODY-001", message="m")
BODY_ERROR = Finding(source="test", severity="error", code="TEST-BODY-002", message="m")


def test_a_block_of_the_body_keeps_its_data_and_gets_the_cleanup_warning() -> None:
    store = Store(cleanup=(CLEANUP,))
    body = Body(store, Blocked(BODY_BLOCK, data={"stage": "dev"}))
    with pytest.raises(Blocked) as raised:
        run(store, Source(facts()), body)
    assert raised.value.findings == (CLEANUP, BODY_BLOCK)
    assert raised.value.data == {"stage": "dev"}
    assert store.closed


def test_a_failure_of_the_body_gets_the_cleanup_warning() -> None:
    store = Store(cleanup=(CLEANUP,))
    with pytest.raises(Failed) as raised:
        run(store, Source(facts()), Body(store, Failed(BODY_ERROR)))
    assert raised.value.findings == (CLEANUP, BODY_ERROR)


@pytest.mark.parametrize("error", [RuntimeError("bug"), KeyboardInterrupt()], ids=["bug", "ctrl-c"])
def test_another_exception_of_the_body_leaves_unchanged(error: BaseException) -> None:
    store = Store()
    with pytest.raises(type(error)) as raised:
        run(store, Source(facts()), Body(store, error))
    assert raised.value is error
    assert store.closed


@pytest.mark.parametrize("error", [RuntimeError("bug"), KeyboardInterrupt()], ids=["bug", "ctrl-c"])
def test_another_exception_of_the_body_keeps_the_cleanup_warning(error: BaseException) -> None:
    # impl-rv Z1.2.5i r1, remark 1: what stayed on the disk is never lost with the exception.
    store = Store(cleanup=(CLEANUP,))
    with pytest.raises(LeftBehind) as raised:
        run(store, Source(facts()), Body(store, error))
    assert (raised.value.cause, raised.value.findings) == (error, (CLEANUP,))
    assert store.closed


def test_the_signature_of_run_guarded() -> None:
    parameters = inspect.signature(run_guarded).parameters
    assert list(parameters) == ["context", "tenancy", "environ", "guards", "body", "windows"]
    # Always the plan mode (plan Z1.2.6, Z2): no bootstrap and no way to swap the guard.
    assert parameters["windows"].kind is inspect.Parameter.KEYWORD_ONLY
