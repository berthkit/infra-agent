"""A cloud command runs its body only behind the account guard (plan Z1.2.6, D2-D6; H2).

End to end through ``main([...], app=...)`` on a copy of tests/fixtures/tenancy/valid/s3,
with stand-ins for the guard's ports (no files written, no subprocess). Cases (a) and (b)
are the unit tests of the two eval scenarios in Z1.12.3; (b) and (c) are the two tests of
audit 2026-11-24, D6. In (b) and (c) a stand-in replaces ``guard_aws`` through monkeypatch.
The ports of the real commands come from ``build_app(cloud=...)`` since plan Z1.11.7i (D2,
P8 A, replacing Z5 of plan Z1.2.6), and tests/cloud_fuse.py stops a test that forgets them.
"""

import json
import os
import shutil
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
import typer

from aws_guard_fixtures import (
    HELPER,
    TOOL_ENV,
    VALID,
    WORKER,
    Source,
    Store,
    aws_guards,
    facts,
    profile,
)
from aws_guard_fixtures import Files as PosixFiles
from infra.adapters.fs import discovery
from infra.adapters.scaleway.store import TempScwConfigStore
from infra.app import guard as guard_module
from infra.app.guard import AwsAccountGuard, AwsGuardPorts, GuardedAws, GuardedSession
from infra.app.scw_guard import ScalewayAccountGuard
from infra.cli import cloud as cloud_module
from infra.cli import context_options
from infra.cli.cloud import cloud_command
from infra.cli.context_options import (
    AwsProfileOption,
    ClientOption,
    EnvOption,
    ProjectOption,
    RepoOption,
    ScwProfileOption,
)
from infra.cli.main import _new_typer, main
from infra.cli.output import CommandResult
from infra.domain.catalog.models import Platform
from infra.domain.guard.aws_env import CREDENTIAL_VARIABLES, PROXY_VARIABLES, TRUST_VARIABLES
from infra.domain.guard.aws_rules import GuardResult, bootstrap_finding
from infra.domain.guard.scw_identity import transport_finding
from infra.domain.guard.scw_tool_profile import tool_config
from infra.domain.results import Blocked, Failed, Finding
from infra.ports.account_guard import AccountGuard
from infra.ports.aws_identity import IsolatedPaths, ToolEnv
from scw_guard_fixtures import (
    ACCESS_KEY,
    ADMIN,
    ALERT_MARK,
    ANSWER_SECRET,
    APPLICATION,
    EVENT_MARK,
    IAM_MARK,
    KEY_QUERY,
    OPERATORS,
    OTHER_APPLICATION,
    PERSON_MARK,
    PLAN_FIELDS,
    PROJECT_NAME,
    PROJECTS,
    SCALEWAY,
    TOKEN_MARK,
    TOOL_PROFILE_OF_PLAN,
    ScwApiStub,
    ScwFiles,
    ScwStore,
    access_key,
    alert,
    answer,
    application,
    backend_facts,
    backend_profile,
    creation_events,
    event,
    events_page,
    first_bootstrap,
    iam_id,
    iam_policies,
    key_body,
    lift_n1,
    listed_key,
    projects_body,
    rule,
    scw_config,
    user_body,
)

ARGS = ["--json", "plan", "--project", "shop", "--env", "dev", "--aws-profile", "dev"]
# A value that must never reach the output (the generated files' path in tofu's environment).
MARKER = "/generated-by-the-guard/config"
SCW_VALUE = "recognizable-scw-value-for-tests"  # plan Z1.2.5j, W1
SECRET_ENV = ToolEnv(base_env=("PATH",), set_env={"AWS_CONFIG_FILE": MARKER})
REGION = Finding(source="guard", severity="warning", code="GUARD-REGION-002", message="m")


class Files(PosixFiles):
    """The fixtures' profile in this system's form: the guard runs with
    ``windows=sys.platform == "win32"``, where credential_process needs a drive letter."""

    def __init__(self) -> None:
        helper = r"C:\helpers\aws-creds.exe" if sys.platform == "win32" else HELPER
        super().__init__(profile().replace(HELPER, helper))


class Body:
    """The body of the cloud command under test: counts its runs, keeps its sessions."""

    def __init__(self) -> None:
        self.sessions: list[GuardedSession] = []

    def __call__(self, session: GuardedSession) -> CommandResult:
        self.sessions.append(session)
        return CommandResult(data={"stage": "dev"}, text="planned\n")


class SecretStore(Store):
    def tool_env(self, paths: IsolatedPaths) -> ToolEnv:
        self.handed_out += 1
        return SECRET_ENV


def both_guards(ports: AwsGuardPorts) -> dict[Platform, AccountGuard]:
    """Both guards on the same stand-in ports, as ``account_guards`` composes them."""
    scaleway = ScalewayAccountGuard(ports, ScwFiles(), ScwApiStub(), TempScwConfigStore())
    return {"aws": AwsAccountGuard(ports), "scaleway": scaleway}


def cloud_app(
    body: Body,
    ports: Callable[[], AwsGuardPorts],
    guards: Callable[[AwsGuardPorts], Mapping[Platform, AccountGuard]] = aws_guards,
) -> typer.Typer:
    # infra's own settings, so help and usage errors do not depend on Rich (impl-rv r1, 1).
    app = _new_typer("Test commands.")

    @app.callback()
    def root() -> None:
        """A callback keeps a one-command app a group."""

    @app.command("plan")
    @cloud_command(lambda: guards(ports()))
    def plan(
        session: GuardedSession,
        repo: RepoOption = None,
        client: ClientOption = None,
        project: ProjectOption = None,
        env: EnvOption = None,
        aws_profile: AwsProfileOption = None,
        scw_profile: ScwProfileOption = None,
    ) -> CommandResult:
        del repo, client, project, env, aws_profile, scw_profile
        return body(session)

    return app


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A client repository as the working directory and a clean environment for the guard."""
    root = tmp_path / "repo"
    shutil.copytree(VALID, root)
    home = tmp_path / "home"
    home.mkdir()
    upper = {name.upper() for name in (*CREDENTIAL_VARIABLES, *TRUST_VARIABLES, *PROXY_VARIABLES)}
    # Plan Z1.2.5j, W-Q5: the rules of a Scaleway stage read these as well.
    upper |= {"XDG_CONFIG_HOME", "ALL_PROXY"}
    for name in list(os.environ):
        if name.upper().startswith(("AWS_", "SCW_", "SCALEWAY_")) or name.upper() in upper:
            monkeypatch.delenv(name)
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.chdir(root)
    monkeypatch.setenv("PWD", str(root))
    return root


def run_json(app: typer.Typer, capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any]]:
    code = main(ARGS, app=app)
    out = capsys.readouterr().out
    assert MARKER not in out
    envelope: dict[str, Any] = json.loads(out)
    return code, envelope


def codes(envelope: dict[str, Any]) -> list[str]:
    return [finding["code"] for finding in envelope["findings"]]


def stand_in_guard(found: tuple[Finding, ...], tool_env: ToolEnv | None) -> Callable[..., Any]:
    @contextmanager
    def fake(*args: Any, **kwargs: Any) -> Iterator[GuardedAws]:
        worker = None if tool_env is None else WORKER
        yield GuardedAws(GuardResult(found), tool_env, (), worker)

    return fake


def test_a_a_guard_block_stops_the_body_before_any_process(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Z1.12.3, scenario 1: a block of the guard is exit code 2, no body and no subprocess.
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    store, source, body = Store(), Source(facts()), Body()
    app = cloud_app(body, lambda: AwsGuardPorts(Files(), store, source))
    code, envelope = run_json(app, capsys)
    assert (code, envelope["status"], codes(envelope)) == (2, "blocked", ["GUARD-ENV-001"])
    assert envelope["data"] is None
    assert (body.sessions, source.requests, store.materialized, store.handed_out) == (
        [],
        [],
        [],
        0,
    )


def test_b_the_bootstrap_approval_alone_does_not_run_the_body(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Z1.12.3, scenario 2; audit D6, test 1: guard_aws gives tofu's environment with the
    # bootstrap exception (S8), the second gate gives it to no body (D2).
    fake = stand_in_guard((bootstrap_finding(),), SECRET_ENV)
    monkeypatch.setattr(guard_module, "guard_aws", fake)
    body = Body()
    app = cloud_app(body, lambda: AwsGuardPorts(Files(), Store(), Source(facts())))
    code, envelope = run_json(app, capsys)
    assert (code, envelope["status"]) == (3, "approval_required")
    assert codes(envelope) == ["GUARD-BOOTSTRAP-001"]
    assert (body.sessions, envelope["data"]) == ([], None)


def test_c_no_environment_without_a_reason_is_an_error(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Audit D6, test 2: a guard result without a stopping finding and without tofu's
    # environment is a bug in infra, not a pass.
    monkeypatch.setattr(guard_module, "guard_aws", stand_in_guard((REGION,), None))
    body = Body()
    app = cloud_app(body, lambda: AwsGuardPorts(Files(), Store(), Source(facts())))
    code, envelope = run_json(app, capsys)
    assert (code, envelope["status"]) == (1, "error")
    assert codes(envelope) == ["GUARD-ENFORCE-001", "GUARD-REGION-002"]
    assert body.sessions == []


def test_d_an_error_and_a_block_together_in_a_fixed_order(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, "relative-home")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    monkeypatch.setenv("AWS_DEFAULT_PROFILE", "other")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    store, source, body = Store(), Source(facts()), Body()
    app = cloud_app(body, lambda: AwsGuardPorts(Files(), store, source))
    code, envelope = run_json(app, capsys)
    assert code == 1
    # The context's warning first, then the guard's findings in canonical order, each once.
    expected = [
        ("context", "warning", "CONTEXT-PROFILE-001"),
        ("guard", "error", "GUARD-ENV-003"),
        ("guard", "blocked", "CONTEXT-PROFILE-001"),
        ("guard", "blocked", "GUARD-ENV-001"),
        ("guard", "warning", "GUARD-REGION-002"),
    ]
    found = [(f["source"], f["severity"], f["code"]) for f in envelope["findings"]]
    assert found == expected
    assert (body.sessions, source.requests, store.materialized) == ([], [], [])
    assert run_json(app, capsys)[1] == envelope


def test_e_a_passing_guard_runs_the_body_once_with_the_checked_tenancy(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: dict[str, list[Any]] = {"guard": [], "request": [], "cwd": []}
    real_guard = guard_module.guard_aws
    real_request = context_options.context_request
    real_cwd = discovery.logical_cwd

    @contextmanager
    def spy_guard(*args: Any, **kwargs: Any) -> Iterator[GuardedAws]:
        seen["guard"].append(args)
        with real_guard(*args, **kwargs) as guarded:
            yield guarded

    def spy_request(**kwargs: Any) -> Any:
        seen["request"].append(kwargs["environ"])
        return real_request(**kwargs)

    def spy_cwd(environ: Mapping[str, str]) -> Path:
        seen["cwd"].append(environ)
        return real_cwd(environ)

    monkeypatch.setattr(guard_module, "guard_aws", spy_guard)
    monkeypatch.setattr(cloud_module, "context_request", spy_request)
    monkeypatch.setattr(cloud_module, "logical_cwd", spy_cwd)
    store, source, body = Store(), Source(facts()), Body()
    app = cloud_app(body, lambda: AwsGuardPorts(Files(), store, source))
    code, envelope = run_json(app, capsys)
    assert (code, envelope["status"], envelope["findings"]) == (0, "ok", [])
    assert envelope["data"] == {"stage": "dev"}
    (session,) = body.sessions
    ((context, tenancy, environ, *_),) = seen["guard"]
    # One Tenancy and one snapshot of the environment for the guard and the body (D5).
    assert session.tenancy is tenancy
    assert session.context == context
    assert session.tool_env == TOOL_ENV
    assert seen["request"] == [environ]
    assert seen["request"][0] is environ
    assert seen["cwd"][0] is environ
    assert environ is not os.environ
    assert (len(source.requests), store.handed_out) == (1, 1)


def test_e_text_mode_prints_the_bodys_text(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    body = Body()
    app = cloud_app(body, lambda: AwsGuardPorts(Files(), Store(), Source(facts())))
    assert main(ARGS[1:], app=app) == 0
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("planned\n", "")


def test_f_tofus_environment_never_reaches_the_output(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    body = Body()
    store = SecretStore()
    app = cloud_app(body, lambda: AwsGuardPorts(Files(), store, Source(facts())))
    code, envelope = run_json(app, capsys)  # asserts MARKER is not on stdout
    assert code == 0
    assert body.sessions[0].tool_env == SECRET_ENV
    assert MARKER not in json.dumps(envelope)


CLEANUP = Finding(source="guard", severity="warning", code="GUARD-CLEANUP-001", message="m")
BODY_BLOCK = Finding(source="tofu", severity="blocked", code="TEST-BODY-001", message="m")
BODY_ERROR = Finding(source="tofu", severity="error", code="TEST-BODY-002", message="m")


class StoppingBody(Body):
    def __init__(self, stop: BaseException) -> None:
        super().__init__()
        self.stop = stop

    def __call__(self, session: GuardedSession) -> CommandResult:
        super().__call__(session)
        raise self.stop


@pytest.mark.parametrize(
    ("stop", "expected"),
    [
        pytest.param(
            Blocked(BODY_BLOCK, data={"stage": "dev"}),
            (2, "blocked", {"stage": "dev"}, ["GUARD-CLEANUP-001", "TEST-BODY-001"]),
            id="blocked",
        ),
        pytest.param(
            Failed(BODY_ERROR),
            (1, "error", None, ["GUARD-CLEANUP-001", "TEST-BODY-002"]),
            id="failed",
        ),
        pytest.param(
            KeyboardInterrupt(),
            (1, "error", None, ["CLI-INTERRUPTED-001", "GUARD-CLEANUP-001"]),
            id="ctrl-c",
        ),
    ],
)
def test_the_bodys_block_or_failure_leaves_through_the_wrapper(
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    stop: BaseException,
    expected: tuple[int, str, dict[str, Any] | None, list[str]],
) -> None:
    # D6 through main(): the body's own findings and data, the clean-up warning of the
    # generated directory, the body once and the directory closed (impl-rv Z1.2.6 r1, note 2).
    store, body = Store(cleanup=(CLEANUP,)), StoppingBody(stop)
    app = cloud_app(body, lambda: AwsGuardPorts(Files(), store, Source(facts())))
    code, envelope = run_json(app, capsys)
    assert (code, envelope["status"], envelope["data"], codes(envelope)) == expected
    assert (len(body.sessions), store.closed) == (1, True)


def test_a_call_outside_typer_gets_the_defaults(repo: Path) -> None:
    # Typer passes every option; a direct call (a test, MCP in M3.8) leaves them out and the
    # wrapper fills in the defaults (impl-rv Z1.2.6 r1, note 6).
    body = Body()

    def plan(
        session: GuardedSession,
        repo: RepoOption = None,
        client: ClientOption = None,
        project: ProjectOption = "shop",
        env: EnvOption = "dev",
        aws_profile: AwsProfileOption = "dev",
        scw_profile: ScwProfileOption = None,
    ) -> CommandResult:
        del repo, client, project, env, aws_profile, scw_profile
        return body(session)

    guarded = cloud_command(lambda: aws_guards(AwsGuardPorts(Files(), Store(), Source(facts()))))(
        plan
    )
    result = guarded()
    assert (result.findings, result.data, len(body.sessions)) == ([], {"stage": "dev"}, 1)


def test_the_repository_read_reaches_a_body_that_asks_hidden_from_typer(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Plan Z1.11.7i, D3, A7, S8: the guard's read of the repository, never an option.
    seen: list[object] = []

    def plan(
        session: GuardedSession,
        repo_context: discovery.LocalRepoContext,
        repo: RepoOption = None,
        client: ClientOption = None,
        project: ProjectOption = None,
        env: EnvOption = None,
        aws_profile: AwsProfileOption = None,
        scw_profile: ScwProfileOption = None,
    ) -> CommandResult:
        seen.append(repo_context)
        return CommandResult()

    app = _new_typer("Test commands.")
    app.callback()(lambda: None)
    ports = AwsGuardPorts(Files(), Store(), Source(facts()))
    app.command("plan")(cloud_command(lambda: aws_guards(ports))(plan))
    assert main(ARGS[1:], app=app) == 0
    assert [type(found) for found in seen] == [discovery.LocalRepoContext]
    assert main(["plan", "--help"], app=app) == 0
    assert "repo-context" not in capsys.readouterr().out.replace("_", "-")
    assert main([*ARGS[1:], "--repo-context", "x"], app=app) == 1
    assert "No such option: --repo-context" in capsys.readouterr().err


def test_the_ports_are_built_per_call_and_only_after_the_options_parse(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    built: list[AwsGuardPorts] = []

    def ports() -> AwsGuardPorts:
        built.append(AwsGuardPorts(Files(), Store(), Source(facts())))
        return built[-1]

    app = cloud_app(Body(), ports)
    assert main(["plan", "--bogus"], app=app) == 1
    assert built == []
    capsys.readouterr()
    assert main(ARGS, app=app) == 0
    assert len(built) == 1


# --- a Scaleway stage through cloud_command (plan Z1.2.5a, D2, D6; W-R16) ------------------


class BackendFiles(PosixFiles):
    """The backend account's profile in this system's form (see ``Files``)."""

    def __init__(self) -> None:
        helper = r"C:\helpers\aws-creds.exe" if sys.platform == "win32" else HELPER
        super().__init__(backend_profile(helper))


@pytest.fixture
def scw_repo(repo: Path, tmp_path: Path) -> Path:
    """tests/fixtures/tenancy/valid/scaleway as the working directory, clean environment."""
    root = tmp_path / "scw-repo"
    shutil.copytree(SCALEWAY, root)
    (root / "projects" / "shop" / "bootstrap").mkdir()
    return root


@pytest.fixture
def scw_directories(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The ``infra-scw-*`` directories made while the test runs, all in a directory of its own."""
    parent = tmp_path / "tmp"
    parent.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(parent))
    made: list[str] = []
    real = tempfile.mkdtemp

    def mkdtemp(*args: Any, **kwargs: Any) -> str:
        directory: str = real(*args, **kwargs)
        if Path(directory).name.startswith("infra-scw-"):
            made.append(directory)
        return directory

    monkeypatch.setattr(tempfile, "mkdtemp", mkdtemp)
    return made


def test_the_directories_of_the_store_are_seen(scw_directories: list[str]) -> None:
    with TempScwConfigStore().materialize(tool_config(TOOL_PROFILE_OF_PLAN)):
        pass
    assert len(scw_directories) == 1


@pytest.mark.parametrize(
    ("variable", "expected", "probes"),
    [
        pytest.param(None, ["GUARD-INCOMPLETE-001"], 1, id="clean"),
        # Plan Z1.2.5j: GUARD-ENV-004 with N1, nothing started, no value in the output (W1).
        pytest.param("SCW_API_URL", ["GUARD-ENV-004", "GUARD-INCOMPLETE-001"], 0, id="env-004"),
    ],
)
@pytest.mark.parametrize(
    ("where", "args"),
    [
        pytest.param("", ["--project", "shop", "--env", "eu"], id="scaleway-env"),
        pytest.param("projects/shop/bootstrap", [], id="bootstrap-with-scaleway-identities"),
    ],
)
def test_a_scaleway_stage_ends_with_n1_and_never_runs_the_body(
    scw_repo: Path,
    scw_directories: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    where: str,
    args: list[str],
    variable: str | None,
    expected: list[str],
    probes: int,
) -> None:
    # Z1.12.3: a Scaleway stage and the bootstrap of a project with identities.scaleway.
    cwd = scw_repo / where
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("PWD", str(cwd))
    if variable is not None:
        monkeypatch.setenv(variable, SCW_VALUE)
    store, source, body = Store(), Source(backend_facts()), Body()
    app = cloud_app(body, lambda: AwsGuardPorts(BackendFiles(), store, source), both_guards)
    code = main(["--json", "plan", *args, "--aws-profile", "dev", "--scw-profile", "plan"], app=app)
    out = capsys.readouterr().out
    assert SCW_VALUE not in out
    envelope = json.loads(out)
    assert (code, envelope["status"], codes(envelope)) == (2, "blocked", expected)
    assert (body.sessions, envelope["data"]) == ([], None)
    # Plan Z1.2.5i, W-I6: the real store of tofu's profile made no directory, not even for a
    # moment (both_guards); test_the_directories_of_the_store_are_seen is the positive control.
    assert scw_directories == []
    # The backend's guard ran at most once; its tofu environment never reached a body (FA19).
    assert (len(source.requests), store.closed) == (probes, probes == 1)


def test_an_aws_stage_of_a_mixed_project_runs_as_before(
    scw_repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(scw_repo)
    monkeypatch.setenv("PWD", str(scw_repo))
    body = Body()
    app = cloud_app(body, lambda: AwsGuardPorts(Files(), Store(), Source(facts())), both_guards)
    code, envelope = run_json(app, capsys)
    assert (code, envelope["status"], envelope["findings"]) == (0, "ok", [])
    assert len(body.sessions) == 1


@pytest.mark.parametrize("json_mode", [True, False], ids=["json", "text"])
def test_a_profile_finding_of_a_scaleway_stage_without_a_value(
    scw_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    json_mode: bool,
) -> None:
    # Plan Z1.2.5k: GUARD-PROFILE-007 with N1, the body never runs; W1 on every output (impl-rv
    # Z1.2.5j r1, note 1: also without --json, on out and err).
    monkeypatch.chdir(scw_repo)
    monkeypatch.setenv("PWD", str(scw_repo))
    secret = "-".join(["5ec2e7ee", "5ec2", "4000", "8000", "5ec2e7ee5ec2"])
    files = ScwFiles(
        **{"config.yaml": scw_config(top=f"api_url: {SCW_VALUE}\nsecret_key: {secret}\n")}
    )
    store, source, body = Store(), Source(backend_facts()), Body()

    def guards(ports: AwsGuardPorts) -> dict[Platform, AccountGuard]:
        scaleway = ScalewayAccountGuard(ports, files, ScwApiStub(), ScwStore())
        return {"aws": AwsAccountGuard(ports), "scaleway": scaleway}

    app = cloud_app(body, lambda: AwsGuardPorts(BackendFiles(), store, source), guards)
    mode = ["--json"] if json_mode else []
    args = [*mode, "plan", "--project", "shop", "--env", "eu", "--aws-profile", "dev"]
    code = main([*args, "--scw-profile", "plan"], app=app)
    out, err = capsys.readouterr()
    assert SCW_VALUE not in out + err
    assert secret not in out + err
    assert (code, body.sessions, source.requests) == (2, [], [])
    if json_mode:
        envelope = json.loads(out)
        assert codes(envelope) == ["GUARD-INCOMPLETE-001", "GUARD-PROFILE-007"]
    else:
        assert "GUARD-PROFILE-007" in out + err


# --- the online phase of a Scaleway stage (plan Z1.2.5m, W1, W-X2, W-N6) ----------------------

N1 = "GUARD-INCOMPLETE-001"
PROFILE_SECRET = "-".join(["5ec2e7ee", "5ec2", "4000", "8000", "00000000beef"])
ONLINE = [
    pytest.param(
        answer(key_body(application_id=OTHER_APPLICATION)),
        ["GUARD-IDENTITY-001", "GUARD-INCOMPLETE-001"],
        2,
        id="identity-001",
    ),
    pytest.param(
        transport_finding("GetAPIKey"), ["GUARD-API-001", "GUARD-INCOMPLETE-001"], 1, id="api-001"
    ),
    pytest.param(answer(b"{"), ["GUARD-API-003", "GUARD-INCOMPLETE-001"], 1, id="api-003"),
]


def scw_online_run(
    scw_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    api: ScwApiStub,
    store: Store,
    json_mode: bool,
    stage: tuple[str, ...] = ("--env", "eu"),
) -> tuple[int, str]:
    """``stage`` empty: the bootstrap stage, from its directory."""
    cwd = scw_repo if stage else scw_repo / "projects" / "shop" / "bootstrap"
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("PWD", str(cwd))
    files = ScwFiles(**{"config.yaml": scw_config({**PLAN_FIELDS, "secret_key": PROFILE_SECRET})})
    body = Body()

    def guards(ports: AwsGuardPorts) -> dict[Platform, AccountGuard]:
        scaleway = ScalewayAccountGuard(ports, files, api, ScwStore())
        return {"aws": AwsAccountGuard(ports), "scaleway": scaleway}

    source = Source(backend_facts())
    app = cloud_app(body, lambda: AwsGuardPorts(BackendFiles(), store, source), guards)
    mode = ["--json"] if json_mode else []
    args = [*mode, "plan", "--project", "shop", *stage, "--aws-profile", "dev"]
    code = main([*args, "--scw-profile", "plan"], app=app)
    out, err = capsys.readouterr()
    assert body.sessions == []
    return code, out + err


@pytest.mark.parametrize("json_mode", [True, False], ids=["json", "text"])
@pytest.mark.parametrize(("key", "expected", "exit_code"), ONLINE)
def test_a_finding_of_the_online_phase_comes_with_n1_without_a_value(
    scw_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    key: Any,
    expected: list[str],
    exit_code: int,
    json_mode: bool,
) -> None:
    # W-X2: the online phase's finding in --json and in text, the exit code pinned with N1;
    # W1: no secret of the profile or of the answer, no key and no foreign UUID.
    api, store = ScwApiStub(key=key), Store()
    code, output = scw_online_run(scw_repo, monkeypatch, capsys, api, store, json_mode)
    assert code == exit_code
    assert api.secrets and set(api.secrets) == {PROFILE_SECRET}  # only in the header
    for value in (PROFILE_SECRET, ANSWER_SECRET, ACCESS_KEY, OTHER_APPLICATION):
        assert value not in output
    if json_mode:
        assert codes(json.loads(output)) == expected
    else:
        assert all(code in output for code in expected)
    assert store.closed


@pytest.mark.parametrize("json_mode", [True, False], ids=["json", "text"])
def test_a_foreign_project_of_the_organization_is_reported_without_a_value(
    scw_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    json_mode: bool,
) -> None:
    # Plan Z1.2.5b, D8, W-B9: the number of foreign projects, never a name or an identifier.
    foreign = "0b000000-0000-4000-8000-00000000000f"
    api = ScwApiStub(projects=[answer(projects_body([*PROJECTS, foreign]))])
    code, output = scw_online_run(scw_repo, monkeypatch, capsys, api, Store(), json_mode)
    assert (code, set(api.secrets)) == (2, {PROFILE_SECRET})
    for value in (PROFILE_SECRET, ACCESS_KEY, PROJECT_NAME, foreign):
        assert value not in output
    assert "has 1 project(s)" in " ".join(output.split())
    if json_mode:
        assert sorted(codes(json.loads(output))) == ["GUARD-INCOMPLETE-001", "GUARD-ORG-001"]
    else:
        assert "GUARD-ORG-001" in output


@pytest.mark.parametrize("json_mode", [True, False], ids=["json", "text"])
def test_the_keys_of_the_organization_are_reported_without_a_value(
    scw_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    json_mode: bool,
) -> None:
    # Plan Z1.2.5p: a number for a stranger's key, a place in project.yaml for our own.
    long = {"expires_at": "2026-12-11T12:00:00Z"}
    keys = [listed_key(), listed_key(1, **long), listed_key(2, application_id=iam_id(9))]
    api = ScwApiStub(keys=keys, users={ADMIN: answer(user_body(ADMIN, type=PERSON_MARK))})
    code, output = scw_online_run(scw_repo, monkeypatch, capsys, api, Store(), json_mode)
    assert (code, set(api.secrets)) == (2, {PROFILE_SECRET})
    for value in (PROFILE_SECRET, ANSWER_SECRET, "192.0.2.1", iam_id(9), PERSON_MARK, ADMIN):
        assert value not in output
    assert not [n for n in range(3) if access_key(n) in output]
    assert "has 1 active API key(s) of neither" in " ".join(output.split())
    found = {"GUARD-IDENTITY-009", "GUARD-ORG-003", "GUARD-SESSION-001", "GUARD-INCOMPLETE-001"}
    if not json_mode:
        assert all(one in output for one in found)
        return
    assert set(codes(json.loads(output))) == found

    def place(envelope: Any) -> Any:
        (one,) = (f for f in envelope["findings"] if f["code"] == "GUARD-SESSION-001")
        return one["location"]["field"]

    # W-A1: the same code for the key of the profile differs in ``location``.
    api = ScwApiStub(key=answer(key_body(**long)))
    _, own = scw_online_run(scw_repo, monkeypatch, capsys, api, Store(), True)
    assert place(json.loads(output)) == "identities.scaleway.operators[0].application_id"
    assert place(json.loads(own)) == "scaleway-api GetAPIKey"


@pytest.mark.parametrize("json_mode", [True, False], ids=["json", "text"])
def test_a_rule_outside_the_role_is_reported_without_a_value(
    scw_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    json_mode: bool,
) -> None:
    # Plan Z1.2.5n, D11, W-N6: numbers and our own list, never a name of the organization.
    policies = iam_policies(admin=[rule("SetOfTheOrganization", condition="request.marker")])
    api = ScwApiStub(policies=policies)
    code, output = scw_online_run(scw_repo, monkeypatch, capsys, api, Store(), json_mode)
    assert (code, set(api.secrets)) == (2, {PROFILE_SECRET})
    for value in (PROFILE_SECRET, IAM_MARK, "SetOfTheOrganization", "request.marker", iam_id(21)):
        assert value not in output
    assert "0 rule(s) with another scope and 1 rule(s)" in " ".join(output.split())
    expected = ["GUARD-INCOMPLETE-001", "GUARD-POLICY-002", "GUARD-POLICY-005"]
    if json_mode:
        assert sorted(codes(json.loads(output))) == expected
    else:
        assert all(one in output for one in expected)


@pytest.mark.parametrize("json_mode", [True, False], ids=["json", "text"])
@pytest.mark.parametrize(
    "alerts", [[], [alert(1, f'{KEY_QUERY} && principalId != "x"')]], ids=["empty", "old-people"]
)
def test_the_missing_alerts_are_reported_without_a_value(
    scw_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    alerts: list[Any],
    json_mode: bool,
) -> None:
    # Plan Z1.2.5q, D9, W-Q7, R3: two findings, neither the query nor anyone of project.yaml.
    api = ScwApiStub(alerts=alerts)
    code, output = scw_online_run(scw_repo, monkeypatch, capsys, api, Store(), json_mode)
    assert (code, set(api.secrets)) == (2, {PROFILE_SECRET})
    for value in (PROFILE_SECRET, ALERT_MARK, "principalId", *OPERATORS, ADMIN, iam_id(1)):
        assert value not in output
    said = " ".join(output.split())
    assert 0 < said.index("alert on API keys") < said.index("alert on changes of IAM")
    if json_mode:
        expected = ["GUARD-ALERT-001", "GUARD-ALERT-001", "GUARD-INCOMPLETE-001"]
        assert codes(json.loads(output)) == expected
    else:
        assert output.count("GUARD-ALERT-001") == 2


def test_a_takeover_is_reported_without_a_text_of_the_event_or_the_token(
    scw_repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Plan Z1.2.5c, D9, W3, W4: the second page repeats the first one, so the read fails as well.
    asked = {"user_id": ADMIN, "note": EVENT_MARK, EVENT_MARK: 1}
    taken = event(1, principal={"id": OPERATORS[0]}, request_body=asked)
    page = events_page([*creation_events([listed_key()]), taken], TOKEN_MARK)
    api = ScwApiStub(lists={"ListEvents": page})
    code, output = scw_online_run(scw_repo, monkeypatch, capsys, api, Store(), True)
    assert (code, api.calls[-1][0], set(api.secrets)) == (1, "ListEvents", {PROFILE_SECRET})
    assert sorted(codes(json.loads(output))) == ["GUARD-API-003", "GUARD-CREATION-001", N1]
    assert taken["id"] in output and "2026-12-11T09:59:58Z" in output
    for value in (PROFILE_SECRET, EVENT_MARK, "marker", access_key(0), access_key(1)):
        assert value not in output


@pytest.mark.parametrize("json_mode", [True, False], ids=["json", "text"])
@pytest.mark.parametrize("lifted", [False, True], ids=["n1", "every-check-done"])
@pytest.mark.parametrize("exists", [False, True], ids=["first-bootstrap", "application-exists"])
def test_a_bootstrap_on_the_key_of_an_administrator(
    scw_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    exists: bool,
    lifted: bool,
    json_mode: bool,
) -> None:
    # Exit code 3 only when the approval is all that is missing; a block beside it is 2. No body
    # either way (``scw_online_run``), and neither the administrator nor an answer is shown.
    if lifted:
        lift_n1(monkeypatch)
    api = first_bootstrap(applications=[application(APPLICATION)] if exists else [])
    code, output = scw_online_run(scw_repo, monkeypatch, capsys, api, Store(), json_mode, ())
    blocks = [*(["GUARD-BOOTSTRAP-002"] if exists else []), *([] if lifted else [N1])]
    assert (code, set(api.secrets)) == (2 if blocks else 3, {PROFILE_SECRET})
    for value in (PROFILE_SECRET, ACCESS_KEY, ANSWER_SECRET, ADMIN, APPLICATION, IAM_MARK):
        assert value not in output
    if json_mode:
        envelope = json.loads(output)
        assert sorted(codes(envelope)) == sorted(["GUARD-BOOTSTRAP-001", *blocks])
        assert envelope["data"] is None
    else:
        assert all(one in output for one in ["GUARD-BOOTSTRAP-001", *blocks])


def test_an_exception_of_the_online_phase_cleans_up_without_a_value(
    scw_repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # W-N6: e.g. a BaseException handed over from the client's thread; the files of the AWS
    # guard are removed, and CLI-INTERNAL-001 carries no value.
    class Raising(ScwApiStub):
        def get(self, request: Any, secret: str) -> Any:
            super().get(request, secret)
            raise RuntimeError(f"{secret} {ACCESS_KEY}")

    api, store = Raising(), Store()
    code, output = scw_online_run(scw_repo, monkeypatch, capsys, api, store, True)
    assert (code, codes(json.loads(output))) == (1, ["CLI-INTERNAL-001"])
    assert PROFILE_SECRET not in output and ACCESS_KEY not in output
    assert (len(api.calls), store.closed) == (1, True)
