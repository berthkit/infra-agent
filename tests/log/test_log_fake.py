"""The in-memory fake of the decision log port (plan Z1.11.7a, D14)."""

import pytest

from infra.domain.log.chain import Listed
from infra.domain.log.keys import ChainRef
from infra.domain.results import Failed
from infra.ports.decision_log import CreateOutcome, DecisionLog
from log_fakes import (
    FAKE_CODE,
    PROD,
    STORED_AT,
    MemoryDecisionLog,
    deny,
    lose_response,
    outcome_only,
    race,
)


def test_the_fake_is_a_port() -> None:
    log: DecisionLog = MemoryDecisionLog(local_queue=True)
    assert log.local_queue


def test_faults_are_used_in_order() -> None:
    log = MemoryDecisionLog()
    log.create_faults = [deny(), lose_response(), outcome_only(CreateOutcome.EXISTS), race(b"x\n")]
    with pytest.raises(Failed) as raised:
        log.create(PROD, 1, b"a\n")
    assert [f.code for f in raised.value.findings] == [FAKE_CODE]
    assert log.read(PROD, 1) is None
    assert log.create(PROD, 1, b"a\n") is CreateOutcome.UNKNOWN
    assert log.read(PROD, 1) == b"a\n"
    assert log.create(PROD, 2, b"b\n") is CreateOutcome.EXISTS
    assert log.read(PROD, 2) is None
    assert log.create(PROD, 2, b"b\n") is CreateOutcome.EXISTS
    assert log.read(PROD, 2) == b"x\n"
    assert (log.creates, log.reads) == (4, 4)


def test_tampering_shows_in_the_listing() -> None:
    log = MemoryDecisionLog()
    log.create(PROD, 1, b"a\n")
    log.put(PROD, 1, b"b\n")
    log.put(PROD, 2, b"c\n")
    log.put(PROD, 2, None)
    assert log.list_chain(PROD).entries == (
        Listed(PROD, 1, 2, False, STORED_AT),
        Listed(PROD, 2, 2, True, STORED_AT.replace(second=1)),
    )
    assert log.read(PROD, 2) is None


def test_failures_of_listing_and_reading() -> None:
    log = MemoryDecisionLog()
    log.fail_lists = True
    with pytest.raises(Failed):
        log.list_project()
    log.fail_reads = True
    with pytest.raises(Failed):
        log.read(PROD, 1)


def test_an_oversized_object_fails_the_read() -> None:
    log = MemoryDecisionLog()
    log.put(PROD, 1, b"x" * (64 * 1024 + 1))
    with pytest.raises(Failed):
        log.read(PROD, 1)


def test_another_project_is_a_bug() -> None:
    log = MemoryDecisionLog()
    with pytest.raises(ValueError, match="another project"):
        log.read(ChainRef("acme", "other", "prod", "data"), 1)
