"""Shared parts of the log mode's tests (plan Z1.11.7b): the subprocess's environment in the
pytest process, a startup profile, requests, a moto bucket like the production one and
Stubbers that answer one client after another."""

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import botocore.session
import pytest
from aws_isolated import REGION, build, helper_command
from botocore.stub import Stubber

from infra.adapters.aws.worker import log, logic
from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.guard.aws_log_protocol import LogAnswer, LogRequest
from infra.domain.guard.aws_protocol import IdentityRequest
from infra.domain.log.codec import MAX_ENTRY_BYTES

STAGE = "123456789012"  # moto's default account
BACKEND = "444455556666"
OTHER = "111122223333"
OTHER_REGION = "eu-central-1"
BUCKET = "acme-shop-log"
OP_ID = "0123456789abcdef"
SESSION = f"infra-{OP_ID}"
KEY = "acme/shop/prod/app/00000001.json"
FAKE_KEYS = {
    "aws_access_key_id": "AKIAIOSFODNN7EXAMPLE",
    "aws_secret_access_key": "fake-secret-for-tests",  # a fake value
}
Configure = Callable[[Stubber], None]
RETENTION = {"Mode": "GOVERNANCE", "Days": 1}  # the sandbox's, ADR-017


def isolate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The subprocess's environment in this process; returns the run's directory."""
    for name in list(os.environ):
        if name.upper().startswith(("AWS_", "BOTO")):
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    # Retries (3 attempts, D15) without their back-off pauses.
    monkeypatch.setattr("botocore.endpoint.time.sleep", lambda seconds: None)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    return run_dir


def startup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: IsolatedAwsConfig) -> None:
    directory = tmp_path / "generated"
    directory.mkdir(exist_ok=True)
    (directory / "config").write_text(config.config_text, encoding="ascii", newline="\n")
    (directory / "credentials").write_text("", encoding="ascii")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(directory / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(directory / "credentials"))
    monkeypatch.setenv("AWS_PROFILE", "infra")


def role_profile(role_arn: str | None) -> IsolatedAwsConfig:
    """``infra`` assumes ``role_arn`` with the helper's fake keys, or is the helper itself."""
    if role_arn is None:
        return build({"infra": {"credential_process": helper_command("ok", "3600")}})
    return build(
        {
            "infra": {
                "role_arn": role_arn,
                "role_session_name": "jan.kowalski",
                "source_profile": "infra-1",
            },
            "infra-1": {"credential_process": helper_command("ok", "3600")},
        }
    )


def request(
    config: IsolatedAwsConfig,
    operation: dict[str, Any],
    role_id: str,
    shape: str = "writer",
    stage: str = STAGE,
    **target: Any,
) -> LogRequest:
    identity = IdentityRequest.model_validate(
        {
            "region": REGION,
            "stage_account": stage,
            "stage_partition": "aws",
            "mode": "plan" if shape == "writer" else "human-bootstrap",
            "bootstrap_role_names": ("infra-bootstrap",),
            "expected_sections": {k: dict(v) for k, v in config.expected_sections.items()},
        }
    )
    return LogRequest.model_validate(
        {
            "kind": "log",
            "identity": identity,
            "expected_role_id": role_id,
            "target": {
                "bucket": BUCKET,
                "backend_account": BACKEND,
                "backend_region": REGION,
                "partition": "aws",
                "shape": shape,
                "plan_account": stage if shape == "plan-writer" else None,
                "op_id": OP_ID,
                **target,
            },
            "operation": operation,
            "max_entry_bytes": MAX_ENTRY_BYTES,
        }
    )


def calls(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, Any]]]:
    """Every API call of the subprocess's session as (operation, parameters)."""
    seen: list[tuple[str, dict[str, Any]]] = []
    real = logic.build_session

    def recording(req: IdentityRequest) -> Any:
        session = real(req)

        def record(params: dict[str, Any], model: Any, **kwargs: Any) -> None:
            seen.append((model.name, dict(params)))

        session.register("provide-client-params", record)
        return session

    monkeypatch.setattr(logic, "build_session", recording)
    return seen


def log_calls(seen: list[tuple[str, dict[str, Any]]]) -> list[tuple[str, dict[str, Any]]]:
    """The calls of the log mode itself: AssumeRole with its session name, and S3."""
    return [
        (name, params)
        for name, params in seen
        if params.get("RoleSessionName") == SESSION or "Bucket" in params
    ]


def aws_client(service: str, region: str = REGION, account: str | None = None) -> Any:
    """A client outside the subprocess, to set the scene; in ``account`` through a role."""
    session: Any = botocore.session.Session()
    keys: dict[str, str] = dict(FAKE_KEYS)
    if account is not None:
        sts = session.create_client("sts", region_name=REGION, **FAKE_KEYS)
        answer = sts.assume_role(
            RoleArn=f"arn:aws:iam::{account}:role/setup", RoleSessionName="setup"
        )["Credentials"]
        keys = {
            "aws_access_key_id": answer["AccessKeyId"],
            "aws_secret_access_key": answer["SecretAccessKey"],
            "aws_session_token": answer["SessionToken"],
        }
    return session.create_client(service, region_name=region, **keys)


def create_role(name: str, account: str = STAGE) -> str:
    iam = aws_client("iam", account=None if account == STAGE else account)
    trust = {"Version": "2012-10-17", "Statement": []}
    created = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))
    return str(created["Role"]["RoleId"])


def make_bucket(
    region: str = REGION,
    name: str = BUCKET,
    *,
    lock: bool = True,
    retention: dict[str, Any] | None = RETENTION,
) -> Any:
    """The log bucket in the backend account: versioning and Object Lock (condition 12) with
    the default ``retention``, set before any object because moto refuses it later."""
    s3 = aws_client("s3", region, BACKEND)
    s3.create_bucket(
        Bucket=name,
        CreateBucketConfiguration={"LocationConstraint": region},
        ObjectLockEnabledForBucket=lock,
    )
    if retention is not None:
        rule = {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": retention}}
        s3.put_object_lock_configuration(Bucket=name, ObjectLockConfiguration=rule)
    return s3


def stub_clients(
    monkeypatch: pytest.MonkeyPatch, stubs: dict[str, list[Configure]]
) -> list[Stubber]:
    """The n-th client of a service in ``stubs`` answers from a Stubber set up by the n-th
    function; one client more than functions fails the test."""
    real = botocore.session.Session.create_client
    made: list[Stubber] = []

    def create(self: Any, service_name: str, *args: Any, **kwargs: Any) -> Any:
        client = real(self, service_name, *args, **kwargs)
        if service_name in stubs:
            stubber = Stubber(client)
            stubs[service_name].pop(0)(stubber)
            stubber.activate()
            made.append(stubber)
        return client

    monkeypatch.setattr(botocore.session.Session, "create_client", create)
    return made


def run(req: LogRequest, run_dir: Path) -> LogAnswer:
    return log.run_log(req, run_dir)


def pair(answer: LogAnswer) -> tuple[str | None, str | None]:
    return answer.error_step, answer.error
