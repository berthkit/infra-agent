"""The AWS stage and the rules on infra's environment (plan Z1.2.4, D2, D4, N6; B5, B13,
B14, B19, B27, U16)."""

import pytest

from aws_guard_fixtures import context, valid_tenancy
from infra.domain.context import Context
from infra.domain.guard.aws_env import (
    CREDENTIAL_VARIABLES,
    AwsStage,
    env_findings,
    stage_of,
)
from infra.domain.results import Finding

STAGE = AwsStage(account="123456789012", region="eu-west-1", partition="aws")
POSIX_HOME = {"HOME": "/home/jan"}
WINDOWS_HOME = {"USERPROFILE": "C:\\Users\\jan"}


def _context(**changes: object) -> Context:
    return context(**changes)  # type: ignore[arg-type]


def _codes(found: list[Finding]) -> set[str]:
    return {f.code for f in found}


# --- the stage (D5, N6; B19) ------------------------------------------------------------------


def test_the_stage_of_an_environment() -> None:
    assert stage_of(_context(), valid_tenancy()) == STAGE


def test_the_bootstrap_stage_is_the_backend() -> None:
    stage = stage_of(_context(environment=None, stage="bootstrap"), valid_tenancy())
    assert stage == AwsStage("012345678901", "eu-central-1", "aws")


@pytest.mark.parametrize(
    ("changes", "tenancy"),
    [
        pytest.param({"project": None, "environment": None}, "none", id="no-project"),
        pytest.param({"environment": None}, "valid", id="project-without-environment"),
        pytest.param({}, "dev-without-aws", id="environment-without-aws"),
        pytest.param({"environment": "qa"}, "valid", id="unknown-environment"),
    ],
)
def test_no_aws_stage(changes: dict[str, object], tenancy: str) -> None:
    project = None if tenancy == "none" else valid_tenancy(dev_without_aws=tenancy != "valid")
    found = stage_of(_context(**changes), project)
    assert isinstance(found, Finding)
    assert (found.code, found.severity) == ("GUARD-CONTEXT-001", "error")


# --- the environment (D2, D4) -----------------------------------------------------------------


def test_a_clean_environment_has_no_finding() -> None:
    environ = {**POSIX_HOME, "PATH": "/usr/bin", "AWS_PROFILE": "dev", "AWS_REGION": "eu-west-1"}
    assert env_findings(environ, _context(), STAGE, windows=False) == []


@pytest.mark.parametrize("name", [*CREDENTIAL_VARIABLES, "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"])
def test_credential_variables_block(name: str) -> None:
    found = env_findings({**POSIX_HOME, name: "fake-value-for-tests"}, _context(), STAGE, False)
    (only,) = found
    assert (only.code, only.severity) == ("GUARD-ENV-001", "blocked")
    assert name in only.message
    assert "fake-value-for-tests" not in only.message


def test_other_letter_case_counts_on_windows_only() -> None:
    environ = {**WINDOWS_HOME, "aws_access_key_id": "x", "Http_Proxy": "http://p.invalid"}
    assert _codes(env_findings(environ, _context(), STAGE, windows=True)) == {
        "GUARD-ENV-001",
        "GUARD-TLS-002",
    }
    posix = {**POSIX_HOME, "aws_access_key_id": "x", "Http_Proxy": "http://p.invalid"}
    assert env_findings(posix, _context(), STAGE, windows=False) == []


@pytest.mark.parametrize(
    "name", ["AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_STS", "AWS_ENDPOINT_URL_SSO"]
)
def test_endpoint_variables_block(name: str) -> None:
    found = env_findings({**POSIX_HOME, name: "https://x.invalid"}, _context(), STAGE, False)
    assert [(f.code, f.severity) for f in found] == [("GUARD-ENDPOINT-001", "blocked")]


@pytest.mark.parametrize("char", ["\x1b", "\n", "‮"])
@pytest.mark.parametrize(
    ("prefix", "code"),
    [
        ("AWS_ENDPOINT_URL", "GUARD-ENDPOINT-001"),
        ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "GUARD-ENV-001"),
    ],
)
def test_a_name_with_a_control_character_is_escaped(prefix: str, code: str, char: str) -> None:
    # impl-rv r1, note 2: names from the environment are untrusted text; a rejected
    # character is a finding with an escape, not a ValidationError from Finding.
    name = f"{prefix}_X{char}Y"
    found = env_findings({**POSIX_HOME, name: "fake"}, _context(), STAGE, windows=False)
    (only,) = found
    assert (only.code, only.severity) == (code, "blocked")
    assert f"{prefix}_X\\u{ord(char):04x}Y" in only.message
    assert char not in only.message


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("AWS_CA_BUNDLE", "GUARD-TLS-001"),
        ("REQUESTS_CA_BUNDLE", "GUARD-TLS-001"),
        ("CURL_CA_BUNDLE", "GUARD-TLS-001"),
        ("SSL_CERT_FILE", "GUARD-TLS-001"),
        ("SSL_CERT_DIR", "GUARD-TLS-001"),
        ("HTTP_PROXY", "GUARD-TLS-002"),
        ("HTTPS_PROXY", "GUARD-TLS-002"),
        ("NO_PROXY", "GUARD-TLS-002"),
        ("http_proxy", "GUARD-TLS-002"),
        ("https_proxy", "GUARD-TLS-002"),
        ("no_proxy", "GUARD-TLS-002"),
    ],
)
def test_trust_and_proxy_need_an_approval(name: str, code: str) -> None:
    found = env_findings({**POSIX_HOME, name: "/x"}, _context(), STAGE, windows=False)
    assert [(f.code, f.severity) for f in found] == [(code, "approval_required")]


def test_all_proxy_and_empty_values_give_no_finding() -> None:
    # N5: ALL_PROXY reaches neither tofu nor the guard.
    environ = {**POSIX_HOME, "ALL_PROXY": "socks5://p.invalid", "HTTPS_PROXY": ""}
    assert env_findings(environ, _context(), STAGE, windows=False) == []


def test_the_tls_findings_of_an_aws_stage_are_pinned() -> None:
    # Plan Z1.2.5j, W-R3, W-P3: no new argument, so this passes on b00328e as well; ALL_PROXY
    # stays without a finding on an AWS stage (the sum of the lists is a Scaleway stage's).
    environ = {
        **POSIX_HOME,
        "ALL_PROXY": "socks5://p.invalid",
        "all_proxy": "socks5://p.invalid",
        "HTTPS_PROXY": "http://p.invalid",
        "SSL_CERT_FILE": "/x/ca.pem",
    }
    found = env_findings(environ, _context(), STAGE, windows=False)
    assert [(f.code, f.severity, f.message) for f in found] == [
        (
            "GUARD-TLS-001",
            "approval_required",
            "A source of TLS trust is set: SSL_CERT_FILE. Until approvals exist (ADR-043)"
            " unset it; later it needs an approval bound to its value.",
        ),
        (
            "GUARD-TLS-002",
            "approval_required",
            "A proxy is set: HTTPS_PROXY. Until approvals exist (ADR-043) unset it; later it"
            " needs an approval bound to its value.",
        ),
    ]


@pytest.mark.parametrize(
    ("environ", "windows"),
    [
        ({}, False),
        ({"HOME": ""}, False),
        ({"HOME": "home/jan"}, False),
        ({}, True),
        ({"USERPROFILE": "Users\\jan"}, True),
        ({"HOME": "/home/jan"}, True),
    ],
)
def test_the_home_directory_is_required(environ: dict[str, str], windows: bool) -> None:
    found = env_findings(environ, _context(), STAGE, windows=windows)
    assert [(f.code, f.severity) for f in found] == [("GUARD-ENV-003", "error")]


def test_aws_default_profile_that_differs_blocks() -> None:
    # Z1.2.3, U4: a warning in infra context, a block in the guard (B12).
    found = env_findings({**POSIX_HOME, "AWS_DEFAULT_PROFILE": ""}, _context(), STAGE, False)
    assert [(f.code, f.severity) for f in found] == [("CONTEXT-PROFILE-001", "blocked")]
    same = {**POSIX_HOME, "AWS_DEFAULT_PROFILE": "dev"}
    assert env_findings(same, _context(), STAGE, windows=False) == []


@pytest.mark.parametrize("name", ["AWS_REGION", "AWS_DEFAULT_REGION"])
def test_a_region_variable_that_differs_is_a_warning(name: str) -> None:
    found = env_findings({**POSIX_HOME, name: "us-east-1"}, _context(), STAGE, windows=False)
    assert [(f.code, f.severity) for f in found] == [("GUARD-REGION-002", "warning")]
    assert "us-east-1" not in found[0].message


def test_no_profile_in_the_context() -> None:
    found = env_findings(POSIX_HOME, _context(aws_profile=None), STAGE, windows=False)
    assert [(f.code, f.severity) for f in found] == [("GUARD-PROFILE-001", "error")]


def test_every_rule_reports_at_once() -> None:
    environ = {
        "AWS_ACCESS_KEY_ID": "x",
        "AWS_ENDPOINT_URL": "x",
        "AWS_CA_BUNDLE": "x",
        "HTTPS_PROXY": "x",
        "AWS_DEFAULT_PROFILE": "other",
        "AWS_REGION": "us-east-1",
    }
    assert _codes(env_findings(environ, _context(), STAGE, windows=False)) == {
        "GUARD-ENV-001",
        "GUARD-ENV-003",
        "GUARD-ENDPOINT-001",
        "GUARD-TLS-001",
        "GUARD-TLS-002",
        "CONTEXT-PROFILE-001",
        "GUARD-REGION-002",
    }
