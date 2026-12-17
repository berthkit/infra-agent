"""Shared data of the AWS guard tests: the valid tenancy fixture, contexts and stand-ins.

``Files``, ``Store`` and ``Source`` stand in for the three ports of ``guard_aws``: nothing is
written and no subprocess starts (tests/app/test_guard_aws.py, tests/cli/test_cloud_command.py).
"""

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from infra.app.guard import AwsAccountGuard, AwsGuardPorts
from infra.domain.catalog.models import Platform
from infra.domain.context import AwsProfile, Context
from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.guard.aws_protocol import (
    CallerIdentity,
    CredentialInfo,
    IdentityFacts,
    IdentityRequest,
    RoleInfo,
)
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from infra.ports.account_guard import AccountGuard
from infra.ports.aws_identity import (
    IsolatedPaths,
    MaterializedConfig,
    ToolEnv,
    UserAwsFiles,
    WorkerAccess,
)

VALID = Path(__file__).resolve().parent / "fixtures" / "tenancy" / "valid" / "s3"
PROFILE = AwsProfile("dev", "flag")
ACCOUNT = "123456789012"  # dev of tests/fixtures/tenancy/valid/s3, moto's default account
HELPER = "/opt/helpers/aws-creds"
ROLE_ID = "AROAEXAMPLEPLAN00001"
TOOL_ENV = ToolEnv(base_env=("PATH",), set_env={"AWS_PROFILE": "infra"})
_GENERATED = Path("generated")
WORKER = WorkerAccess(
    IsolatedPaths(_GENERATED, _GENERATED / "config", _GENERATED / "credentials"),
    IdentityRequest(
        region="eu-west-1",
        stage_account=ACCOUNT,
        stage_partition="aws",
        expected_sections={"profiles": {}, "sso_sessions": {}},
    ),
    ROLE_ID,
)

MFA_TRUST: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }
    ],
}


def profile(role: str = "infra-plan") -> str:
    return (
        f"[profile dev]\nrole_arn = arn:aws:iam::{ACCOUNT}:role/{role}\nsource_profile = base\n\n"
        f"[profile base]\ncredential_process = {HELPER}\n"
    )


class Files:
    """``AwsUserFiles`` with a fixed config file; counts the reads (plan Z1.2.5j, W-J2)."""

    def __init__(self, config: str = profile()) -> None:
        self._config = config.encode("utf-8")
        self.reads = 0

    def read_user_files(self, environ: Mapping[str, str]) -> UserAwsFiles:
        self.reads += 1
        return UserAwsFiles(self._config, None)


class Store:
    """``AwsConfigStore`` that writes nothing; counts what it was asked."""

    def __init__(self, cleanup: tuple[Finding, ...] = ()) -> None:
        self.materialized: list[IsolatedAwsConfig] = []
        self.handed_out = 0
        self.closed = False
        self._cleanup = cleanup

    @contextmanager
    def materialize(self, config: IsolatedAwsConfig) -> Iterator[MaterializedConfig]:
        self.materialized.append(config)
        directory = Path("generated")
        paths = IsolatedPaths(directory, directory / "config", directory / "credentials")
        materialized = MaterializedConfig(paths)
        try:
            yield materialized
        finally:
            self.closed = True
            materialized.cleanup_findings.extend(self._cleanup)

    def tool_env(self, paths: IsolatedPaths) -> ToolEnv:
        self.handed_out += 1
        return TOOL_ENV


Answer = IdentityFacts | Finding | Callable[[IdentityRequest], IdentityFacts | Finding]


class Source:
    """``AwsIdentitySource`` with a fixed answer; keeps the requests."""

    def __init__(self, answer: Answer) -> None:
        self._answer = answer
        self.requests: list[IdentityRequest] = []

    def probe(self, paths: IsolatedPaths, request: IdentityRequest) -> IdentityFacts | Finding:
        self.requests.append(request)
        return self._answer(request) if callable(self._answer) else self._answer


def aws_guards(ports: AwsGuardPorts) -> dict[Platform, AccountGuard]:
    """The AWS guard alone on stand-in ports, as ``run_guarded`` takes it (plan Z1.2.5a)."""
    return {"aws": AwsAccountGuard(ports)}


def facts(role: str = "infra-plan", path: str = "/", account: str = ACCOUNT) -> IdentityFacts:
    gate = account == ACCOUNT and role in ("infra-plan", "infra-bootstrap")
    return IdentityFacts(
        credentials=CredentialInfo(access_key_prefix="ASIA", method="assume-role"),
        caller=CallerIdentity(
            account=account,
            partition="aws",
            kind="assumed-role",
            role_name=role,
            role_id_prefix=ROLE_ID,
        ),
        role=RoleInfo(path=path, role_id=ROLE_ID, name=role, trust_policy=MFA_TRUST)
        if gate
        else None,
        role_skipped=not gate,
    )


def valid_tenancy(*, dev_without_aws: bool = False) -> Tenancy:
    """tests/fixtures/tenancy/valid/s3: backend 012345678901 in eu-central-1, dev
    123456789012 in eu-west-1, prod 111122223333 in eu-central-1."""
    tenancy = load_tenancy(RepoRoot.resolve(VALID), "shop")
    if not dev_without_aws:
        return tenancy
    # A future cloud may leave an environment without aws (model_copy skips validation).
    environments = dict(tenancy.project.environments)
    environments["dev"] = environments["dev"].model_copy(update={"aws": None})
    project = tenancy.project.model_copy(update={"environments": environments})
    return Tenancy(tenancy.client, project, tenancy.project_dir)


def context(
    *,
    project: str | None = "shop",
    environment: str | None = "dev",
    stage: str | None = None,
    aws_profile: AwsProfile | None = PROFILE,
) -> Context:
    return Context(
        client="acme",
        project=project,
        environment=environment,
        stage=stage,
        aws_profile=aws_profile,
    )
