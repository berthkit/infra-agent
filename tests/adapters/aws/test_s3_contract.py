"""The contract of the decision log port on ``S3DecisionLog`` with moto (plan Z1.11.7g;
acceptance: the contract suite on the adapter).

The adapter writes each run's directory and request, ``InProcessRunner`` runs the
subprocess's logic in this process where moto answers STS, IAM and S3, and the bucket has
versioning and Object Lock like the production one. The network guard counts every socket.
"""

from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from aws_isolated import BOTOCORE_READS_IN_LOCALE
from log_worker import BUCKET, aws_client, isolate, make_bucket
from moto import mock_aws
from s3_log import BACKEND, InProcessRunner, moto_access, target

import network_guard
from infra.adapters.aws.decision_log import S3DecisionLog
from infra.domain.results import sanitize_text
from log_fakes import BOOT, CLIENT, PROD, PROJECT
from log_port_contract import CONTRACT, CONTRACT_IDS, Harness

pytestmark = BOTOCORE_READS_IN_LOCALE


@pytest.fixture
def harness(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Harness]:
    isolate(tmp_path, monkeypatch)
    with mock_aws():
        access = moto_access(tmp_path, monkeypatch)
        make_bucket()
        s3 = aws_client("s3", account=BACKEND)
        base = f"{CLIENT}/{PROJECT}/"

        def plant(name: str, data: bytes) -> None:
            s3.put_object(Bucket=BUCKET, Key=base + name, Body=data)

        log = S3DecisionLog(access, target(), CLIENT, PROJECT, InProcessRunner(monkeypatch))
        yield Harness(
            log=log,
            plant=plant,
            shown=lambda name: sanitize_text(base + name),
            chains=(BOOT, PROD),
            unsupported=(),
            local_queue=False,
        )
    assert network_guard.ATTEMPTS == []


@pytest.mark.parametrize("check", CONTRACT, ids=CONTRACT_IDS)
def test_the_adapter_keeps_the_contract(harness: Harness, check: Callable[[Harness], None]) -> None:
    check(harness)
