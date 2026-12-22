"""``verify_log_bucket`` on the real adapter and the log mode's logic, against moto (plan
Z1.11.7i, acceptance; A5, S5): the bucket's configuration and every entry's retention end in
``GUARD-LOG-002`` and exit code 2, a protected chain passes, and the runs are only ``lock``,
``list`` and ``read``. The event hold, which moto does not keep, comes from a Stubber on the
first S3 client, the one of the ``lock`` run.
"""

from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Any

import botocore.session
import pytest
from aws_isolated import BOTOCORE_READS_IN_LOCALE, REGION
from botocore.stub import Stubber
from log_worker import isolate, make_bucket
from moto import mock_aws
from s3_log import BACKEND, Recording, moto_access

import network_guard
from aws_guard_fixtures import TOOL_ENV, context, valid_tenancy
from infra.adapters.aws.decision_log import AwsLogBackendAdapter
from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.decision_queue import LocalDecisionQueue
from infra.adapters.fs.paths import RepoRoot
from infra.app.guard import GuardedSession
from infra.app.log_verify_bucket import BucketVerifyResult, verify_log_bucket
from infra.cli.exit_codes import exit_code_for
from infra.domain.guard.aws_rules import GuardData
from infra.domain.log.keys import object_key
from infra.domain.naming import (
    LogicalName,
    Placement,
    ResourceName,
    merged_lock,
    names_lock_bytes,
    resource_name,
)
from infra.domain.results import Blocked
from infra.domain.tenancy.check import Tenancy
from log_fakes import BOOT, approval, chain_bytes

pytestmark = BOTOCORE_READS_IN_LOCALE
AWS = load_catalogs()["aws"]
NAMED = resource_name(
    LogicalName("acme", "shop", "project", "log"), "bucket", Placement("aws", BACKEND, REGION), AWS
)
assert isinstance(NAMED, ResourceName)
BUCKET = NAMED.name
LOCK = names_lock_bytes(merged_lock(None, "acme", "shop", [("project", "log", NAMED)]))
ENTRIES = chain_bytes([approval(BOOT, op=n) for n in range(3)])
OWNER = {"Bucket": BUCKET, "ExpectedBucketOwner": BACKEND}


class Locks:
    def names_lock(self, stage: PurePosixPath) -> bytes:
        return LOCK


@pytest.fixture
def moto(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    isolate(tmp_path, monkeypatch)
    with mock_aws():
        yield
    assert network_guard.ATTEMPTS == []


def seed(*, lock: bool = True, retention: dict[str, Any] | None = None, third: Any = None) -> None:
    """The bucket with three entries; ``third`` are the lock parameters of entry 3."""
    s3 = make_bucket(name=BUCKET, lock=lock, retention=retention)
    if not lock:  # versioned, as Object Lock would make it; a bucket without is another error
        s3.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
    for seq, data in enumerate(ENTRIES, start=1):
        extra = third if seq == 3 and third else {}
        s3.put_object(Bucket=BUCKET, Key=object_key(BOOT, seq), Body=data, **extra)


def verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Recording, BucketVerifyResult | Blocked]:
    access = moto_access(tmp_path, monkeypatch)
    runner = Recording(monkeypatch)
    tenancy = valid_tenancy()
    backend = tenancy.project.backend.model_copy(update={"account": BACKEND, "region": REGION})
    tenancy = Tenancy(
        tenancy.client, tenancy.project.model_copy(update={"backend": backend}), tenancy.project_dir
    )
    found = context(environment=None, stage="bootstrap")
    session = GuardedSession(found, tenancy, GuardData(), TOOL_ENV, access, None)
    repo = RepoRoot.resolve(tmp_path)

    def queue(client: str, project: str) -> LocalDecisionQueue:
        return LocalDecisionQueue(repo, client, project)

    try:
        adapter = AwsLogBackendAdapter(runner)
        return runner, verify_log_bucket(session, Locks(), queue, adapter, AWS, None)
    except Blocked as exc:
        return runner, exc


def blocked(outcome: BucketVerifyResult | Blocked) -> list[tuple[str, str | None]]:
    assert isinstance(outcome, Blocked) and exit_code_for(outcome.findings) == 2
    return [(f.code, f.location.address if f.location else None) for f in outcome.findings]


@pytest.mark.usefixtures("moto")
def test_a_protected_chain_passes_and_only_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(retention={"Mode": "GOVERNANCE", "Days": 1})
    runner, outcome = verify(tmp_path, monkeypatch)
    assert isinstance(outcome, BucketVerifyResult)
    assert (outcome.entries, outcome.runs, runner.runs) == (3, 3, 3)  # A5
    assert runner.operations == ["lock", "list", "read"]  # S5: no create, no probe
    lock = {"enabled": True, "mode": "GOVERNANCE", "days": 1, "event_hold": False}
    assert outcome.data()["object_lock"] == lock


@pytest.mark.usefixtures("moto")
@pytest.mark.parametrize("lock", [True, False], ids=["without-a-rule", "without-object-lock"])
def test_an_unprotected_bucket_blocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, lock: bool
) -> None:
    seed(lock=lock)
    runner, outcome = verify(tmp_path, monkeypatch)
    found = blocked(outcome)
    assert found[0] == ("GUARD-LOG-002", None)
    assert {code for code, _ in found} == {"GUARD-LOG-002"}
    assert isinstance(outcome, Blocked) and outcome.data is not None
    assert outcome.data["object_lock"]["enabled"] is lock  # type: ignore[call-overload,index]
    assert runner.operations == ["lock", "list", "read"]


@pytest.mark.usefixtures("moto")
def test_an_entry_with_a_shorter_retention_blocks_under_its_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    short = datetime.now(UTC) + timedelta(days=1)
    third = {"ObjectLockMode": "GOVERNANCE", "ObjectLockRetainUntilDate": short}
    seed(retention={"Mode": "GOVERNANCE", "Days": 30}, third=third)
    assert blocked(verify(tmp_path, monkeypatch)[1]) == [("GUARD-LOG-002", object_key(BOOT, 3))]


def stub_the_first_s3_client(
    monkeypatch: pytest.MonkeyPatch, configure: Callable[[Stubber], None]
) -> None:
    real = botocore.session.Session.create_client
    made: list[Stubber] = []

    def create(self: Any, service_name: str, *args: Any, **kwargs: Any) -> Any:
        client = real(self, service_name, *args, **kwargs)
        if service_name == "s3" and not made:
            made.append(Stubber(client))
            configure(made[0])
            made[0].activate()
        return client

    monkeypatch.setattr(botocore.session.Session, "create_client", create)


@pytest.mark.usefixtures("moto")
def test_a_default_event_hold_blocks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seed(retention={"Mode": "GOVERNANCE", "Days": 1})
    rule = {"Mode": "GOVERNANCE", "Days": 1, "DefaultEventHold": {"Days": 1}}
    answer = {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": rule}}

    def configure(stubber: Stubber) -> None:
        stubber.add_response("head_bucket", {"BucketRegion": REGION}, OWNER)
        stubber.add_response(
            "get_object_lock_configuration", {"ObjectLockConfiguration": answer}, OWNER
        )

    stub_the_first_s3_client(monkeypatch, configure)
    runner, outcome = verify(tmp_path, monkeypatch)
    assert blocked(outcome) == [("GUARD-LOG-002", None)]
    assert isinstance(outcome, Blocked) and "event hold" in outcome.findings[0].message
    assert runner.operations == ["lock", "list", "read"]
