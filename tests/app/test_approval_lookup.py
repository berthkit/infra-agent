"""Finding confirmed approvals in the decision log (plan Z1.8.3b, D6; deferral "find_confirmed
deterministic, stored_at of the same entry, another op_id"; conditions A2, S1, R2-1, R2-2,
W10, W14)."""

import inspect
import json
from collections.abc import Callable
from typing import Any

import pytest

from approval_fakes import BUCKET, PLAN, SPEC, QueueLog, required, resource_document, seed
from infra.app.approval_lookup import (
    ApprovalEvaluation,
    Confirmed,
    ProjectScope,
    StageScope,
    evaluate_approvals,
    find_confirmed,
)
from infra.domain.approval.document import (
    ResourceActionApproval,
    document_hash,
    raw_document_hash,
)
from infra.domain.approval.resource import RequiredApproval
from infra.domain.log.codec import GUARD_LOG, LOG_ENTRY
from infra.domain.log.entry import ApprovalDraft, ApprovalEntry
from infra.domain.log.keys import ChainRef, object_key
from infra.domain.results import Blocked, Failed
from infra.domain.serialization import dumps_json
from infra.ports.decision_log import DecisionLogReader
from log_fakes import (
    BOOT,
    CLIENT,
    FAKE_CODE,
    PROD,
    PROJECT,
    MemoryDecisionLog,
    approval,
    entry_bytes,
    exception_document,
    mfa_document,
    op_id,
    transition,
)

DEV = ChainRef(CLIENT, PROJECT, "dev", "data")
WHOLE = ProjectScope(CLIENT, PROJECT)


def _any(entry: ApprovalEntry) -> bool:
    return entry.approval.document.kind == "resource-action"


def _of(chain: ChainRef, op: int) -> ApprovalDraft:
    return approval(chain, op=op, document=resource_document(chain))


def _op(found: Confirmed | None) -> str | None:
    return None if found is None else found.found.entry.op_id


def test_the_newest_match_of_a_stage() -> None:
    log = QueueLog(local_queue=False)
    data = seed(log, PROD, [_of(PROD, 1), transition(op=2), _of(PROD, 3), transition(op=4)])
    found = find_confirmed(log, StageScope(PROD), _any, accept_queued=False)
    assert found is not None and (found.chain, found.queued) == (PROD, False)
    assert (found.found.seq, found.found.entry.op_id, found.found.data) == (3, op_id(3), data[2])
    listed = {item.seq: item.stored_at for item in log.list_chain(PROD).entries}
    assert found.found.stored_at == listed[3] is not None


def _project(log: QueueLog, *chains: ChainRef) -> None:
    for number, chain in enumerate(chains, start=1):
        seed(log, chain, [_of(chain, 10 * number), _of(chain, 10 * number + 1)])


@pytest.mark.parametrize("reverse", [False, True])
def test_the_project_takes_the_first_chain_in_order(reverse: bool) -> None:
    log = QueueLog(local_queue=False, reverse=reverse)
    _project(log, PROD, DEV, BOOT)
    found = find_confirmed(log, WHOLE, _any, accept_queued=False)
    assert found is not None and (found.chain, found.found.seq, _op(found)) == (BOOT, 2, op_id(31))
    assert log.project_lists == 1  # R2-1: one listing of the project per search
    log = QueueLog(local_queue=False, reverse=reverse)
    _project(log, PROD, DEV)
    found = find_confirmed(log, WHOLE, _any, accept_queued=False)
    assert found is not None and (found.chain, _op(found)) == (DEV, op_id(21))


def test_the_project_finds_an_approval_of_another_stage() -> None:
    """C49, general part: an approval written in stage A answers a search for stage B."""
    log = QueueLog(local_queue=False)
    _project(log, DEV)
    seed(log, PROD, [transition(op=5)])
    assert find_confirmed(log, StageScope(PROD), _any, accept_queued=False) is None
    found = find_confirmed(log, WHOLE, _any, accept_queued=False)
    assert found is not None and found.chain == DEV
    assert find_confirmed(log, ProjectScope(CLIENT, "web"), _any, accept_queued=False) is None


SCOPES = [StageScope(PROD), WHOLE]


@pytest.mark.parametrize("scope", SCOPES, ids=["stage", "project"])
def test_a_queued_entry_counts_only_when_accepted(scope: StageScope | ProjectScope) -> None:
    log = QueueLog(local_queue=False)
    seed(log, PROD, [_of(PROD, 1)], True)
    assert find_confirmed(log, scope, _any, accept_queued=False) is None
    found = find_confirmed(log, scope, _any, accept_queued=True)
    assert found is not None and found.queued is True


@pytest.mark.parametrize("scope", SCOPES, ids=["stage", "project"])
def test_a_planted_file_of_the_queue_is_from_the_queue(scope: StageScope | ProjectScope) -> None:
    """S1, W14: in the local queue ``queued: false`` of the file does not make it trusted."""
    log = QueueLog(local_queue=True)
    seed(log, PROD, [_of(PROD, 1)], False)
    assert find_confirmed(log, scope, _any, accept_queued=False) is None
    found = find_confirmed(log, scope, _any, accept_queued=True)
    assert found is not None and found.found.entry.queued is False
    assert (found.queued, found.found.stored_at) == (True, None)


def test_a_newer_queued_entry_does_not_hide_an_older_trusted_one() -> None:
    """R2-2: the rule of the queue is part of the predicate of the search."""
    log = QueueLog(local_queue=False)
    seed(log, PROD, [_of(PROD, 1), _of(PROD, 2)], False, True)
    found = find_confirmed(log, StageScope(PROD), _any, accept_queued=False)
    assert found is not None and (found.found.seq, found.queued) == (1, False)
    found = find_confirmed(log, StageScope(PROD), _any, accept_queued=True)
    assert found is not None and (found.found.seq, found.queued) == (2, True)


def test_the_match_sees_only_approval_entries() -> None:
    log, seen = QueueLog(local_queue=False), list[object]()
    seed(log, PROD, [transition(op=1, approvals=(document_hash(resource_document()),))])

    def anything(entry: ApprovalEntry) -> bool:
        seen.append(entry)
        return True

    assert find_confirmed(log, StageScope(PROD), anything, accept_queued=True) is None
    assert seen == []


def test_an_approval_of_another_call_is_no_approval() -> None:
    """Deferral: an entry with the op_id of another call does not meet the requirement."""
    log = QueueLog(local_queue=False)
    seed(log, BOOT, [approval(op=1)])
    wanted = document_hash(exception_document(op=2))

    def this_call(entry: ApprovalEntry) -> bool:
        return entry.approval.document_hash == wanted

    assert find_confirmed(log, StageScope(BOOT), this_call, accept_queued=False) is None
    assert find_confirmed(log, WHOLE, this_call, accept_queued=False) is None


def test_ten_searches_give_the_same_answer_and_write_nothing() -> None:
    """C54, general part: one approval without hashes answers many searches."""
    log = QueueLog(local_queue=False)
    seed(log, BOOT, [approval(op=1, document=mfa_document(op=1)), transition(BOOT, op=2)])
    before = {key: list(versions) for key, versions in log.objects.items()}

    def mfa(entry: ApprovalEntry) -> bool:
        return entry.approval.document.kind == "mfa-setting"

    answers = {find_confirmed(log, WHOLE, mfa, accept_queued=False) for _ in range(10)}
    assert len(answers) == 1 and None not in answers
    assert (log.objects, log.creates) == (before, 0)


def _unreadable() -> bytes:
    data = json.loads(seed(MemoryDecisionLog(), PROD, [_of(PROD, 1)])[0])
    data["approval"]["document"]["kind"] = "state-versions"
    data["approval"]["document_hash"] = raw_document_hash(data["approval"]["document"])
    return dumps_json(data, compact=True).encode("ascii")


@pytest.mark.parametrize("scope", SCOPES, ids=["stage", "project"])
def test_errors_of_the_log_are_never_an_answer(scope: StageScope | ProjectScope) -> None:
    """W10: an unreadable entry, a broken link and a failed read end the search."""
    log = QueueLog(local_queue=False)
    log.put(PROD, 1, _unreadable())
    with pytest.raises(Failed) as failed:
        find_confirmed(log, scope, _any, accept_queued=True)
    assert failed.value.findings[0].code == LOG_ENTRY

    log = QueueLog(local_queue=False)
    data = seed(log, PROD, [_of(PROD, 1), _of(PROD, 2)])
    other = data[0].replace(b'"op_id":"0000000000000001"', b'"op_id":"0000000000000009"')
    log.objects[object_key(PROD, 1)] = [other]  # the same key, other bytes: a broken link
    with pytest.raises(Blocked) as blocked:
        find_confirmed(log, scope, lambda _: False, accept_queued=True)
    assert blocked.value.findings[0].code == GUARD_LOG

    log.fail_reads = True
    with pytest.raises(Failed) as failed:
        find_confirmed(log, scope, _any, accept_queued=True)
    assert failed.value.findings[0].code == FAKE_CODE


# --- evaluate_approvals (D7; conditions S3, U7, W7-W10) ----------------------------------

A = required("terraform_data.a", "delete")
B = required(BUCKET, "forget")
C = required("terraform_data.b", "delete")  # its hash sorts before the hash of A


def _granted(log: QueueLog, *documents: ResourceActionApproval) -> list[str]:
    seed(
        log,
        PROD,
        [transition(op=90)]
        + [approval(PROD, op=n, document=d) for n, d in enumerate(documents, start=1)],
    )
    return sorted(document_hash(document) for document in documents)


def _evaluate(
    log: DecisionLogReader, *requirements: RequiredApproval, chain: ChainRef = PROD, **hashes: str
) -> ApprovalEvaluation:
    values = {"spec_hash": SPEC, "plan_hash": PLAN} | hashes
    return evaluate_approvals(log, chain, requirements, **values, accept_queued=False)


def test_every_approval_is_granted() -> None:
    """``granted`` is sorted by hash, not in the order of the requirements (G9)."""
    log = QueueLog(local_queue=False)
    documents = [resource_document(address=r.address, action=r.action) for r in (B, A, C)]
    expected = _granted(log, *documents)
    assert [document_hash(document) for document in documents] != expected
    log.reads = 0
    assert _evaluate(log, B, A, C) == ApprovalEvaluation(granted=tuple(expected), missing=())
    assert log.reads == 6  # U7: one search per requirement (3 + 2 + 1 reads), recorded, no limit


@pytest.mark.parametrize(
    ("local_queue", "queued"), [(True, False), (False, True)], ids=["planted", "queued"]
)
def test_the_evaluation_passes_the_rule_of_the_queue(local_queue: bool, queued: bool) -> None:
    """S1, W14 on the path of a package: an approval from the queue (a planted file with
    ``queued: false`` in the local queue, or an entry with ``queued: true``) is granted only
    with ``accept_queued=True``."""
    log = QueueLog(local_queue=local_queue)
    seed(log, PROD, [_of(PROD, 1)], queued)
    values = {"spec_hash": SPEC, "plan_hash": PLAN}
    refused = evaluate_approvals(log, PROD, (B,), **values, accept_queued=False)
    assert refused == ApprovalEvaluation(granted=(), missing=(B,))
    accepted = evaluate_approvals(log, PROD, (B,), **values, accept_queued=True)
    assert accepted == ApprovalEvaluation(granted=(document_hash(resource_document()),), missing=())


def test_a_status_entry_with_the_hash_is_no_approval() -> None:
    log = QueueLog(local_queue=False)
    seed(log, PROD, [transition(op=1, approvals=(document_hash(resource_document()),))])
    assert _evaluate(log, B) == ApprovalEvaluation(granted=(), missing=(B,))


@pytest.mark.parametrize(
    "change",
    [
        {"chain": DEV},
        {"chain": ChainRef(CLIENT, PROJECT, "prod", "app")},
        {"spec_hash": "f" * 64},
        {"plan_hash": "f" * 64},
    ],
    ids=["environment", "stage", "spec_hash", "plan_hash"],
)
def test_another_stage_or_plan_is_missing(change: dict[str, Any]) -> None:
    """W7 and the criterion: an approval of another stage, of another plan or from before a
    change of spec_hash does not pass."""
    log = QueueLog(local_queue=False)
    other = change.pop("chain", None)
    if other is None:
        _granted(log, resource_document())
    else:  # the same subject approved in another stage only
        seed(log, other, [_of(other, 1)])
        seed(log, PROD, [transition(op=2)])
    assert _evaluate(log, B, **change) == ApprovalEvaluation(granted=(), missing=(B,))


@pytest.mark.parametrize(
    "other", [required(BUCKET, "delete"), required(BUCKET.replace("[0]", "[1]"), "forget")]
)
def test_another_address_or_action_is_missing(other: RequiredApproval) -> None:
    log = QueueLog(local_queue=False)
    _granted(log, resource_document())
    assert _evaluate(log, other) == ApprovalEvaluation(granted=(), missing=(other,))


def test_another_client_or_project_is_another_document() -> None:
    """W7: a log holds one project and its entries only documents of it (ApprovalDraft), so
    an approval of another client or project is another hash that no entry here carries."""
    base = document_hash(resource_document())
    for chain in (
        ChainRef("beta", PROJECT, "prod", "data"),
        ChainRef(CLIENT, "web", "prod", "data"),
    ):
        assert document_hash(resource_document(chain)) != base


def test_an_empty_list_reads_nothing() -> None:
    log = QueueLog(local_queue=False)
    log.fail_lists = log.fail_reads = True
    assert _evaluate(log) == ApprovalEvaluation(granted=(), missing=())


@pytest.mark.parametrize(
    "requirements", [(A, B), (A, A), (A, required(A.address, A.action, "POLICY-ALPHA-001"))]
)
def test_a_list_not_from_requirements_of_is_a_bug(
    requirements: tuple[RequiredApproval, ...],
) -> None:
    """W9: never a partial evaluation; nothing is read."""
    log = QueueLog(local_queue=False)
    log.fail_lists = log.fail_reads = True
    with pytest.raises(ValueError, match="requirements_of"):
        _evaluate(log, *requirements)


def test_an_error_after_a_found_approval_ends_the_evaluation() -> None:
    """W10: no result with part of the requirements found."""
    log = QueueLog(local_queue=False)
    log.put(PROD, 1, _unreadable())
    log.put(PROD, 2, entry_bytes(_of(PROD, 2), 2, _unreadable()))
    with pytest.raises(Failed) as failed:
        _evaluate(log, B, A)
    assert failed.value.findings[0].code == LOG_ENTRY


@pytest.mark.parametrize("function", [find_confirmed, evaluate_approvals])
def test_accept_queued_is_named_and_without_a_default(function: Callable[..., object]) -> None:
    """W8: every caller decides about the queue."""
    parameter = inspect.signature(function).parameters["accept_queued"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty
