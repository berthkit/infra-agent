"""From the application to S3 and back, with moto (plan Z1.11.7g; acceptance "404 → queue").

``open_log_for_write`` and ``append_entry`` run on the real ``AwsLogBackendAdapter``; only the
start of the subprocess is ``InProcessRunner``. In the mode ``human-bootstrap`` the chain
``bootstrap`` goes to the local queue exactly when the probe answers 404, and to the bucket
when it exists; in the mode ``plan`` a missing bucket is ``LOG-BUCKET-003`` and the queue
stays untouched. Every answer, result file and finding of these runs is free of secrets and
of the session name ``infra-<op_id>`` (condition 9).
"""

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from aws_isolated import BOTOCORE_READS_IN_LOCALE
from log_worker import BUCKET, aws_client, isolate, make_bucket
from moto import mock_aws
from s3_log import BACKEND, KEY_ID, Scene

import network_guard
from infra.adapters.aws.decision_log import AwsLogBackendAdapter, S3DecisionLog
from infra.adapters.fs.decision_queue import LocalDecisionQueue
from infra.app.decision_log import Independent, append_entry
from infra.domain.guard.aws_log_lock import entry_lock_findings, judge_bucket_lock
from infra.domain.log.keys import object_key
from infra.domain.results import Failed
from log_fakes import BOOT, approval

pytestmark = BOTOCORE_READS_IN_LOCALE
QUEUED = Path(".infra", "pending-log", "shop", "_bootstrap", "00000001.json")


@pytest.fixture
def moto(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    isolate(tmp_path, monkeypatch)
    with mock_aws():
        yield
    assert network_guard.ATTEMPTS == []


@pytest.mark.usefixtures("moto")
def test_without_the_bucket_the_bootstrap_writes_to_the_local_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scene = Scene(tmp_path, monkeypatch, "human-bootstrap")
    log, _ = scene.open()
    assert isinstance(log, LocalDecisionQueue)
    recorded = append_entry(log, approval(op=1), Independent())
    assert (scene.repo.path / QUEUED).read_bytes() == recorded.data
    assert scene.runner.runs == 1  # the probe; the queue starts nothing
    scene.assert_clean()


@pytest.mark.usefixtures("moto")
def test_with_the_bucket_the_bootstrap_writes_to_s3_and_not_to_the_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_bucket()
    scene = Scene(tmp_path, monkeypatch, "human-bootstrap")
    log, _ = scene.open()
    assert isinstance(log, S3DecisionLog)
    recorded = append_entry(log, approval(op=1), Independent())
    s3: Any = aws_client("s3", account=BACKEND)
    stored = s3.get_object(Bucket=BUCKET, Key=object_key(BOOT, 1))["Body"].read()
    assert stored == recorded.data
    assert not (scene.repo.path / ".infra").exists()
    assert scene.runner.runs == 3  # probe, list, create
    scene.assert_clean()


@pytest.mark.usefixtures("moto")
def test_an_entry_with_a_shorter_retention_of_its_own_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Plan Z1.11.7h, acceptance: entry 2 was written around the tool with its own retention.
    s3 = make_bucket(retention={"Mode": "GOVERNANCE", "Days": 30})
    scene = Scene(tmp_path, monkeypatch, "plan")
    append_entry(scene.open()[0], approval(op=1), Independent())
    until = s3.head_object(Bucket=BUCKET, Key=object_key(BOOT, 1))["LastModified"]
    short = {"ObjectLockMode": "GOVERNANCE", "ObjectLockRetainUntilDate": until + timedelta(days=1)}
    s3.put_object(Bucket=BUCKET, Key=object_key(BOOT, 2), Body=b"2\n", **short)
    backend = AwsLogBackendAdapter(scene.runner)
    rule = judge_bucket_lock(backend.bucket_lock(scene.access, scene.target), None)
    assert rule.findings == ()
    log = backend.open_locked(scene.access, scene.target, "acme", "shop")
    found: list[tuple[int, str]] = []
    for item in log.list_chain(BOOT).of(BOOT):
        entry = log.read_locked(BOOT, item.seq)
        assert entry is not None
        key = object_key(BOOT, item.seq)
        findings = entry_lock_findings(key, item.stored_at, entry.lock, rule.retention)
        found += [(item.seq, finding.code) for finding in findings]
    assert found == [(2, "GUARD-LOG-002")]
    scene.assert_clean()


@pytest.mark.usefixtures("moto")
def test_a_missing_bucket_in_the_mode_plan_is_an_error_and_never_the_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scene = Scene(tmp_path, monkeypatch, "plan")
    log, _ = scene.open()
    assert isinstance(log, S3DecisionLog)
    with pytest.raises(Failed) as raised:
        append_entry(log, approval(op=1), Independent())
    findings = raised.value.findings
    # append_entry says the entry is not written, the adapter says why; both exit code 1.
    assert [(f.code, f.severity) for f in findings] == [
        ("LOG-WRITE-001", "error"),
        ("LOG-BUCKET-003", "error"),
    ]
    assert scene.runner.runs == 1  # the listing stopped at the bucket; no PutObject
    assert not (scene.repo.path / ".infra").exists()
    scene.assert_clean(*(f"{f.message} {f.location}".encode() for f in findings))


@pytest.mark.usefixtures("moto")
def test_the_pattern_of_a_key_id_matches_the_keys_of_assume_role() -> None:
    sts: Any = aws_client("sts")
    role = f"arn:aws:iam::{BACKEND}:role/infra-log-writer"
    answer = sts.assume_role(RoleArn=role, RoleSessionName="pattern")["Credentials"]
    assert KEY_ID.fullmatch(answer["AccessKeyId"].encode()) is not None
    assert KEY_ID.search(b'{"error":"AccessDenied"}') is None
