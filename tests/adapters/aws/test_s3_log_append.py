"""``append_entry`` on ``S3DecisionLog`` with moto (plan Z1.11.7g, D4, D5, D10; F10, P10).

The writes of the application run on the adapter end to end: the walk back reads batches by
the listing's version ids, a 412 after botocore's own retry of a write that went through is
a success, a 412 with another writer's entry moves the entry to the next number, and a
version added after the listing changes neither the read pinned to its version nor the
check of the next listing.
"""

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from aws_isolated import BOTOCORE_READS_IN_LOCALE
from botocore.awsrequest import AWSResponse
from botocore.compat import HTTPHeaders
from log_worker import BUCKET, aws_client, isolate, make_bucket
from moto import mock_aws
from s3_log import BACKEND, InProcessRunner, moto_access, target

import network_guard
from infra.adapters.aws.decision_log import S3DecisionLog
from infra.adapters.aws.worker import log as worker_log
from infra.adapters.aws.worker import logic
from infra.app.decision_log import Independent, LastStatus, append_entry
from infra.domain.log.codec import GUARD_LOG, entry_hash
from infra.domain.log.keys import object_key
from infra.domain.results import Blocked
from log_fakes import BOOT, CLIENT, PROJECT, approval, chain_bytes, entry_bytes, transition

pytestmark = BOTOCORE_READS_IN_LOCALE
Scene = tuple[S3DecisionLog, InProcessRunner, Any]


@pytest.fixture
def scene(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Scene]:
    isolate(tmp_path, monkeypatch)
    with mock_aws():
        access = moto_access(tmp_path, monkeypatch)
        make_bucket()
        runner = InProcessRunner(monkeypatch)
        log = S3DecisionLog(access, target(), CLIENT, PROJECT, runner)
        yield log, runner, aws_client("s3", account=BACKEND)
    assert network_guard.ATTEMPTS == []


def seed(s3: Any, count: int) -> list[bytes]:
    data = chain_bytes([transition(BOOT, op=1), *(approval(op=n) for n in range(2, count + 1))])
    for seq, body in enumerate(data, start=1):
        s3.put_object(Bucket=BUCKET, Key=object_key(BOOT, seq), Body=body)
    return data


def stored(s3: Any, seq: int) -> bytes:
    return bytes(s3.get_object(Bucket=BUCKET, Key=object_key(BOOT, seq))["Body"].read())


def test_the_walk_back_reads_in_batches(scene: Scene) -> None:
    log, runner, s3 = scene
    data = seed(s3, 18)
    recorded = append_entry(log, transition(BOOT, op=50), LastStatus(entry_hash(data[0])))
    assert recorded.seq == 19
    assert stored(s3, 19) == recorded.data
    # list, entries 18..3 and 2..1 in two runs, create
    assert runner.runs == 4
    recorded = append_entry(log, approval(op=51), Independent())
    assert (recorded.seq, runner.runs) == (20, 7)


def on_put(monkeypatch: pytest.MonkeyPatch, hook: Callable[..., AWSResponse | None]) -> None:
    real = logic.build_session

    def hooked(request: Any) -> Any:
        session = real(request)
        session.get_component("event_emitter").register_first("before-send.s3.PutObject", hook)
        return session

    monkeypatch.setattr(logic, "build_session", hooked)


class _Raw:
    def stream(self, **kwargs: Any) -> Iterator[bytes]:
        yield b"<Error><Code>InternalError</Code><Message>retry</Message></Error>"


def test_a_retry_that_meets_its_own_write_is_recorded(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    # F10: the first PutObject stores the entry and its answer is lost as a 500; botocore's
    # retry meets the object with 412, and the read shows the same bytes.
    log, _, s3 = scene
    seed(s3, 1)
    sends: list[str] = []
    bodies: list[bytes] = []
    real = worker_log.read_limited

    def keeping(path: Path, limit: int) -> bytes:
        bodies.append(real(path, limit))
        return bodies[-1]

    def lost(request: Any, **kwargs: Any) -> AWSResponse | None:
        sends.append(request.url)
        if len(sends) == 1:
            s3.put_object(Bucket=BUCKET, Key=object_key(BOOT, 2), Body=bodies[-1])
            return AWSResponse(request.url, 500, HTTPHeaders(), _Raw())
        return None

    monkeypatch.setattr(worker_log, "read_limited", keeping)

    on_put(monkeypatch, lost)
    recorded = append_entry(log, approval(op=50), Independent())
    assert (recorded.seq, len(sends)) == (2, 2)
    assert stored(s3, 2) == recorded.data


def test_another_writers_entry_moves_the_entry_on(
    scene: Scene, monkeypatch: pytest.MonkeyPatch
) -> None:
    log, _, s3 = scene
    first = seed(s3, 1)[0]
    other = entry_bytes(approval(op=7), 2, first)

    def race(request: Any, **kwargs: Any) -> None:
        if "00000002" in request.url:
            s3.put_object(Bucket=BUCKET, Key=object_key(BOOT, 2), Body=other)

    on_put(monkeypatch, race)
    recorded = append_entry(log, approval(op=50), Independent())
    assert recorded.seq == 3
    assert (stored(s3, 2), stored(s3, 3)) == (other, recorded.data)


def test_a_version_after_the_listing_is_seen_by_the_next_listing_only(scene: Scene) -> None:
    log, _, s3 = scene
    first = seed(s3, 1)[0]
    assert [item.versions for item in log.list_chain(BOOT).entries] == [1]
    s3.put_object(Bucket=BUCKET, Key=object_key(BOOT, 1), Body=b"replaced\n")
    assert log.read(BOOT, 1) == first  # pinned to the listed version
    with pytest.raises(Blocked) as raised:
        append_entry(log, approval(op=50), Independent())
    assert [f.code for f in raised.value.findings] == [GUARD_LOG]
