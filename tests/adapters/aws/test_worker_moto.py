"""The identity steps of the guard's subprocess against moto (plan Z1.2.4, D5-D8, D14 pkt 2,
D18; B1, B3, B4, B6, B16, B17, B32c; Z1.2.4c).

``infra.adapters.aws.worker.logic`` runs in this process, where moto (``mock_aws``) answers
STS and IAM and the network guard of pytest counts every socket: each test ends with zero
attempts. The profile is the generated one: ``infra`` assumes a role with ``role_arn`` and
gets its source credentials from a ``credential_process`` helper (helper_process.py, fake
keys). moto has no IAM Identity Center portal, so the SSO answers are in
test_worker_stubber.py. A counter on ``before-send`` shows which services were asked: a
session outside the stage's account or with a role the mode does not allow never reaches
IAM (T1).
"""

import io
import json
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import botocore.session
import pytest
from aws_isolated import BOTOCORE_READS_IN_LOCALE, REGION, build, helper_command, process_config
from moto import mock_aws

import network_guard
from infra.adapters.aws.protocol import encode_facts, encode_request
from infra.adapters.aws.worker import logic
from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.guard.aws_protocol import IdentityFacts, IdentityRequest

pytestmark = BOTOCORE_READS_IN_LOCALE

STAGE = "123456789012"  # moto's default account
OTHER = "111122223333"
MFA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{STAGE}:root"},
            "Action": "sts:AssumeRole",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }
    ],
}
NO_MFA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{STAGE}:root"}, "Action": "*"}
    ],
}
SESSION_NAME = "jan.kowalski"


@pytest.fixture
def aws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """The subprocess's environment in this process under moto; yields the services asked
    (one entry per request, from ``before-send``)."""
    for name in list(os.environ):
        if name.upper().startswith(("AWS_", "BOTO")):
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    sent: list[str] = []
    real = logic.build_session

    def counting(request: IdentityRequest) -> Any:
        session = real(request)

        def record(**kwargs: Any) -> None:
            sent.append(str(kwargs["event_name"]).split(".")[1])

        session.register("before-send", record)
        return session

    monkeypatch.setattr(logic, "build_session", counting)
    with mock_aws():
        yield sent
    assert network_guard.ATTEMPTS == []


def write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: IsolatedAwsConfig) -> Path:
    directory = tmp_path / "generated"
    directory.mkdir(exist_ok=True)
    (directory / "config").write_text(config.config_text, encoding="ascii", newline="\n")
    (directory / "credentials").write_text("", encoding="ascii")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(directory / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(directory / "credentials"))
    monkeypatch.setenv("AWS_PROFILE", "infra")
    return directory


def role_chain(role_arn: str) -> IsolatedAwsConfig:
    """``infra`` assumes ``role_arn`` with the helper's fake keys from ``infra-1``."""
    return build(
        {
            "infra": {
                "role_arn": role_arn,
                "role_session_name": SESSION_NAME,
                "source_profile": "infra-1",
            },
            "infra-1": {"credential_process": helper_command("ok", "3600")},
        }
    )


def request(
    config: IsolatedAwsConfig,
    mode: str = "plan",
    names: tuple[str, ...] = (),
    account: str = STAGE,
) -> IdentityRequest:
    return IdentityRequest.model_validate(
        {
            "region": REGION,
            "stage_account": account,
            "stage_partition": "aws",
            "mode": mode,
            "bootstrap_role_names": names,
            "expected_sections": {k: dict(v) for k, v in config.expected_sections.items()},
        }
    )


def create_role(name: str, path: str = "/", trust: dict[str, Any] | None = None) -> str:
    iam: Any = botocore.session.Session().create_client(
        "iam",
        region_name=REGION,
        aws_access_key_id="AKIAIOSFODNN7EXAMPLE",
        aws_secret_access_key="fake-secret-for-tests",  # noqa: S106 (a fake value)
    )
    created = iam.create_role(
        RoleName=name, Path=path, AssumeRolePolicyDocument=json.dumps(trust or MFA_TRUST)
    )
    return str(created["Role"]["RoleId"])


Run = Callable[[IsolatedAwsConfig, IdentityRequest | None], IdentityFacts]


@pytest.fixture
def run(aws: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    def go(config: IsolatedAwsConfig, req: IdentityRequest | None = None) -> IdentityFacts:
        write(tmp_path, monkeypatch, config)
        return logic.run(req or request(config))

    return go


def test_b16_infra_plan_in_the_stage_reads_the_role(run: Run, aws: list[str]) -> None:
    role_id = create_role("infra-plan")
    facts = run(role_chain(f"arn:aws:iam::{STAGE}:role/infra-plan"), None)
    assert facts.error is None, facts
    assert facts.credentials is not None
    assert facts.credentials.method == "assume-role"
    assert facts.credentials.expiry is not None
    assert facts.caller is not None
    assert (facts.caller.account, facts.caller.partition, facts.caller.kind) == (
        STAGE,
        "aws",
        "assumed-role",
    )
    assert (facts.caller.role_name, facts.caller.role_id_prefix) == ("infra-plan", role_id)
    assert facts.caller.response_time is not None
    seconds = (facts.credentials.expiry - facts.caller.response_time).total_seconds()
    assert 3590 <= seconds <= 3605
    assert facts.role is not None
    assert (facts.role.name, facts.role.path, facts.role.role_id) == ("infra-plan", "/", role_id)
    assert facts.role.trust_policy == MFA_TRUST
    assert not facts.role_skipped
    assert aws == ["sts", "sts", "iam"]
    # U12, N9: neither the session name nor a secret leaves the subprocess.
    answer = encode_facts(facts).decode()
    assert SESSION_NAME not in answer
    assert "fake-secret" not in answer


def test_b1_another_account_never_reaches_iam(run: Run, aws: list[str]) -> None:
    facts = run(role_chain(f"arn:aws:iam::{OTHER}:role/infra-plan"), None)
    assert facts.error is None, facts
    assert facts.caller is not None
    assert facts.caller.account == OTHER
    assert facts.role_skipped
    assert facts.role is None
    assert "iam" not in aws
    assert aws == ["sts", "sts"]


def test_b3_another_role_never_reaches_iam(run: Run, aws: list[str]) -> None:
    create_role("Admin")
    facts = run(role_chain(f"arn:aws:iam::{STAGE}:role/Admin"), None)
    assert facts.caller is not None
    assert facts.caller.role_name == "Admin"
    assert facts.role_skipped
    assert "iam" not in aws


def test_b4_infra_plan_in_another_path(run: Run) -> None:
    create_role("infra-plan", "/other/")
    facts = run(role_chain(f"arn:aws:iam::{STAGE}:role/other/infra-plan"), None)
    assert facts.role is not None
    assert facts.role.path == "/other/"


def test_a_role_that_get_role_does_not_find(run: Run) -> None:
    # moto lets anyone assume a role that does not exist; GetRole then answers NoSuchEntity.
    facts = run(role_chain(f"arn:aws:iam::{STAGE}:role/infra-plan"), None)
    assert (facts.error_step, facts.error) == ("role", "no-such-role")
    assert facts.caller is not None
    assert facts.credentials is not None


def test_b6_and_b17_the_bootstrap_role_with_and_without_mfa(run: Run, aws: list[str]) -> None:
    create_role("infra-bootstrap", "/admins/")
    create_role("no-mfa", "/admins/", NO_MFA_TRUST)
    for name, trust in (("infra-bootstrap", MFA_TRUST), ("no-mfa", NO_MFA_TRUST)):
        config = role_chain(f"arn:aws:iam::{STAGE}:role/admins/{name}")
        facts = run(config, request(config, "human-bootstrap", ("infra-bootstrap", "no-mfa")))
        assert facts.role is not None, facts
        assert (facts.role.name, facts.role.path) == (name, "/admins/")
        assert facts.role.trust_policy == trust
    assert aws.count("iam") == 2


def test_the_plan_mode_does_not_read_a_bootstrap_role(run: Run, aws: list[str]) -> None:
    create_role("infra-bootstrap", "/admins/")
    facts = run(role_chain(f"arn:aws:iam::{STAGE}:role/admins/infra-bootstrap"), None)
    assert facts.role_skipped
    assert "iam" not in aws


def test_b32c_main_with_a_helper_and_moto(
    aws: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # B32 moved into the pytest process (D18): the credentials and caller steps end without
    # an error and without a socket; moto knows no user for the helper's fake key.
    config = process_config("ok", "3600")
    directory = write(tmp_path, monkeypatch, config)
    request_file = directory / "request.json"
    request_file.write_bytes(encode_request(request(config)))
    out = io.BytesIO()
    assert logic.main([str(request_file)], out) == 0
    facts = IdentityFacts.model_validate_json(out.getvalue())
    assert facts.error is None
    assert facts.credentials is not None
    assert (facts.credentials.method, facts.credentials.access_key_prefix) == (
        "custom-process",
        "ASIA",
    )
    # The helper's Expiration (one hour) is the expiry; moto's Date is the response time.
    assert facts.credentials.expiry is not None
    assert facts.caller is not None
    # moto answers an unknown key with arn:aws:sts::<account>:user/moto; a user is
    # arn:aws:iam::...:user/... in AWS, so the subprocess reports "other" (no role, no GetRole).
    assert facts.caller.kind == "other"
    assert facts.caller.response_time is not None
    assert facts.role_skipped
    assert aws == ["sts"]
