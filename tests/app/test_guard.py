"""The offline phase of the AWS guard (plan Z1.2.4, D14 pkt 1; B12, B18-B21b).

B18 in its structural form: ``offline_aws_check`` takes only the read-only port
``AwsUserFiles``, so it cannot write the generated directory or start the subprocess. Every
rule of the offline phase is checked for its code, ``isolated is None`` and zero socket
attempts in this process; the rules that stop before the files also leave them unread.
"""

import inspect
import typing
from collections.abc import Mapping
from dataclasses import replace

import pytest

import network_guard
from aws_guard_fixtures import context, valid_tenancy
from infra.app.guard import offline_aws_check
from infra.domain.context import AwsProfile, Context
from infra.domain.guard.aws_env import AwsStage
from infra.domain.guard.aws_isolation import OfflineCheck
from infra.domain.results import Finding
from infra.ports.aws_identity import AwsConfigStore, AwsIdentitySource, UserAwsFiles

HOME = {"HOME": "/home/user"}
# dev of tests/fixtures/tenancy/valid/s3: 123456789012 in eu-west-1.
ACCOUNT = "123456789012"
PROCESS = "[profile dev]\ncredential_process = /opt/helpers/aws-creds\n"
SESSION = "[sso-session corp]\nsso_start_url = https://corp.invalid/start\nsso_region = {region}\n"


def sso(account: str = ACCOUNT, region: str = "eu-west-1") -> str:
    return (
        f"[profile dev]\nsso_session = corp\nsso_account_id = {account}\n"
        "sso_role_name = Admin\n\n" + SESSION.format(region=region)
    )


def role(arn: str, source_arn: str | None = None) -> str:
    base = "[profile base]\ncredential_process = /opt/helpers/aws-creds\n"
    if source_arn is not None:
        base = (
            f"[profile base]\nrole_arn = {source_arn}\nsource_profile = root\n\n"
            "[profile root]\ncredential_process = /opt/helpers/aws-creds\n"
        )
    return f"[profile dev]\nrole_arn = {arn}\nsource_profile = base\n\n" + base


class Files:
    """``AwsUserFiles`` with fixed contents; counts the reads."""

    def __init__(
        self,
        config: str | bytes | None = PROCESS,
        credentials: str | None = None,
        findings: tuple[Finding, ...] = (),
    ) -> None:
        self._config = config.encode("utf-8") if isinstance(config, str) else config
        self._credentials = None if credentials is None else credentials.encode("utf-8")
        self._findings = findings
        self.reads = 0

    def read_user_files(self, environ: Mapping[str, str]) -> UserAwsFiles:
        self.reads += 1
        return UserAwsFiles(self._config, self._credentials, self._findings)


def check(
    files: Files | None = None,
    environ: Mapping[str, str] = HOME,
    ctx: Context | None = None,
) -> OfflineCheck:
    return offline_aws_check(
        ctx or context(), valid_tenancy(), environ, files or Files(), windows=False
    )


def codes(result: OfflineCheck) -> set[str]:
    return {finding.code for finding in result.findings}


# --- no hit ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "config", [PROCESS, sso(), role(f"arn:aws:iam::{ACCOUNT}:role/infra-plan")]
)
def test_a_clean_profile_and_environment_pass(config: str) -> None:
    result = check(Files(config))
    assert result.findings == ()
    assert result.stage == AwsStage(ACCOUNT, "eu-west-1", "aws")
    assert result.isolated is not None
    assert result.isolated.profile == "infra"


def test_a_region_variable_is_only_a_warning() -> None:
    result = check(environ={**HOME, "AWS_REGION": "us-east-1"})
    assert codes(result) == {"GUARD-REGION-002"}
    assert result.isolated is not None


def test_the_bootstrap_stage_uses_the_backend_account() -> None:
    backend = sso(account="012345678901", region="eu-central-1")
    result = check(Files(backend), ctx=context(environment=None, stage="bootstrap"))
    assert result.findings == ()
    assert result.stage == AwsStage("012345678901", "eu-central-1", "aws")


# --- B18: every rule of the offline phase starts nothing ---------------------------------------

ENV_RULES = {
    "GUARD-ENV-001": {"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"},
    "CONTEXT-PROFILE-001": {"AWS_DEFAULT_PROFILE": "other"},
    "GUARD-ENDPOINT-001": {"AWS_ENDPOINT_URL_STS": "https://proxy.invalid"},
    "GUARD-TLS-001": {"AWS_CA_BUNDLE": "/x/ca.pem"},
    "GUARD-TLS-002": {"HTTPS_PROXY": "http://proxy.invalid:3128"},
}
FILE_RULES = {
    "GUARD-PROFILE-001": "[profile other]\ncredential_process = /opt/h\n",
    "GUARD-PROFILE-002": PROCESS + "role_arn = arn:aws:iam::123456789012:role/x\n",
    "GUARD-PROFILE-003": PROCESS + "mfa_serial = arn:aws:iam::123456789012:mfa/x\n",
    "GUARD-PROFILE-004": "[profile dev]\nrole_arn = arn:aws:iam::123456789012:role/x\n"
    "credential_source = Environment\n",
    "GUARD-PROFILE-005": PROCESS + "external_id\t= abc\n",
    "GUARD-PROFILE-006": PROCESS + "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
    "GUARD-PROFILE-007": PROCESS + "tcp_keepalive = true\n",
    "GUARD-SESSION-002": PROCESS + "login_session = arn:aws:iam::123456789012:user/x\n",
    "GUARD-ENDPOINT-001": PROCESS + "endpoint_url = https://proxy.invalid\n",
    "GUARD-TLS-001": PROCESS + "ca_bundle = /x/ca.pem\n",
    # B20: the account of the final role_arn; without one, sso_account_id (Q1).
    "GUARD-ACCOUNT-001": role("arn:aws:iam::444455556666:role/infra-plan"),
    # B21: the partition of the final role_arn.
    "GUARD-REGION-001": role(f"arn:aws-cn:iam::{ACCOUNT}:role/infra-plan"),
}


def _nothing_started(result: OfflineCheck) -> None:
    assert result.isolated is None
    assert network_guard.ATTEMPTS == []


@pytest.mark.parametrize(("code", "changes"), sorted(ENV_RULES.items()))
def test_an_environment_rule_starts_nothing(code: str, changes: dict[str, str]) -> None:
    result = check(environ={**HOME, **changes})
    assert code in codes(result)
    _nothing_started(result)


@pytest.mark.parametrize(("code", "config"), sorted(FILE_RULES.items()))
def test_a_file_rule_starts_nothing(code: str, config: str) -> None:
    files = Files(config)
    result = check(files)
    assert code in codes(result)
    assert files.reads == 1
    _nothing_started(result)


def test_a_file_that_is_not_utf8_starts_nothing() -> None:
    result = check(Files(b"[profile dev]\nx = \xff\n"))
    assert codes(result) == {"GUARD-PROFILE-005"}
    _nothing_started(result)


def test_static_keys_in_the_credentials_file_start_nothing() -> None:
    result = check(Files(PROCESS, "[dev]\naws_secret_access_key = fake-secret-for-tests\n"))
    assert codes(result) == {"GUARD-PROFILE-006"}
    assert "fake-secret" not in str([f.message for f in result.findings])
    _nothing_started(result)


def test_an_unreadable_file_starts_nothing() -> None:
    problem = Finding(source="guard", severity="error", code="GUARD-PROFILE-001", message="x.")
    result = check(Files(findings=(problem,)))
    assert codes(result) == {"GUARD-PROFILE-001"}
    _nothing_started(result)


@pytest.mark.parametrize(
    ("ctx", "environ", "code"),
    [
        pytest.param(context(project=None, environment=None), HOME, "GUARD-CONTEXT-001", id="ctx"),
        pytest.param(context(aws_profile=None), HOME, "GUARD-PROFILE-001", id="no-profile"),
        pytest.param(context(), {}, "GUARD-ENV-003", id="no-home"),
    ],
)
def test_rules_before_the_files_leave_them_unread(
    ctx: Context, environ: dict[str, str], code: str
) -> None:
    files = Files()
    result = check(files, environ, ctx)
    assert code in codes(result)
    assert files.reads == 0
    _nothing_started(result)


def test_the_offline_phase_cannot_reach_the_store_or_the_subprocess() -> None:
    # B18, structural: no parameter of offline_aws_check can write or run anything.
    hints = typing.get_type_hints(offline_aws_check)
    parameters = inspect.signature(offline_aws_check).parameters
    # backend: the backend account of a Scaleway stage, a value (plan Z1.2.5a, W-R18);
    # tls: the names of the two TLS findings, a value (plan Z1.2.5j, J2, W-Q4).
    assert set(parameters) == {
        "context",
        "tenancy",
        "environ",
        "files",
        "windows",
        "backend",
        "tls",
    }
    for name in parameters:
        assert hints[name] not in {AwsConfigStore, AwsIdentitySource}
    assert {"materialize", "probe", "tool_env"}.isdisjoint(dir(hints["files"]))


# --- B12, B19-B21b -----------------------------------------------------------------------------


def test_b12_aws_default_profile_blocks() -> None:
    result = check(environ={**HOME, "AWS_DEFAULT_PROFILE": "other"})
    (finding,) = result.findings
    assert (finding.code, finding.severity) == ("CONTEXT-PROFILE-001", "blocked")
    assert "other" not in finding.message


def test_b12_the_same_aws_default_profile_is_fine() -> None:
    assert check(environ={**HOME, "AWS_DEFAULT_PROFILE": "dev"}).findings == ()


@pytest.mark.parametrize(
    "ctx",
    [
        pytest.param(context(project=None, environment=None), id="no-project"),
        pytest.param(context(environment=None), id="project-without-environment"),
    ],
)
def test_b19_no_aws_stage(ctx: Context) -> None:
    files = Files()
    result = check(files, ctx=ctx)
    assert codes(result) == {"GUARD-CONTEXT-001"}
    assert (result.stage, result.isolated, files.reads) == (None, None, 0)


def test_b19_an_environment_without_an_aws_block() -> None:
    files = Files()
    result = offline_aws_check(
        context(), valid_tenancy(dev_without_aws=True), HOME, files, windows=False
    )
    assert codes(result) == {"GUARD-CONTEXT-001"}
    assert files.reads == 0


def test_b20_the_sso_account_of_the_profile() -> None:
    result = check(Files(sso(account="444455556666")))
    assert codes(result) == {"GUARD-ACCOUNT-001"}
    _nothing_started(result)


def test_b21_a_role_in_the_chain_in_another_partition() -> None:
    config = role(
        f"arn:aws:iam::{ACCOUNT}:role/infra-plan",
        source_arn=f"arn:aws-us-gov:iam::{ACCOUNT}:role/jump",
    )
    result = check(Files(config))
    assert codes(result) == {"GUARD-REGION-001"}
    _nothing_started(result)


def test_b21b_the_sso_region_of_the_profile() -> None:
    result = check(Files(sso(region="cn-north-1")))
    assert codes(result) == {"GUARD-REGION-001"}
    _nothing_started(result)
    assert check(Files(sso(region="eu-central-1"))).findings == ()


def test_every_finding_at_once() -> None:
    environ = {**HOME, "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "HTTPS_PROXY": "http://p:1"}
    result = check(Files(sso(account="444455556666")), environ)
    assert codes(result) == {"GUARD-ENV-001", "GUARD-TLS-002", "GUARD-ACCOUNT-001"}


def test_the_profile_name_comes_from_the_context() -> None:
    ctx = replace(context(), aws_profile=AwsProfile("client-a", "AWS_PROFILE"))
    result = check(Files(PROCESS.replace("[profile dev]", "[profile client-a]")), ctx=ctx)
    assert result.findings == ()
