"""Writing to the decision log as a condition of an operation, and the queries (plan Z1.11.7a,
D11-D13; acceptance "a failed write gives exit code 1", conditions 5-8)."""

import re
from collections.abc import Callable

import pytest

from infra.app import decision_log
from infra.app.decision_log import (
    LOG_STALE,
    LOG_WRITE,
    Independent,
    LastStatus,
    Recorded,
    append_entry,
    find_last,
    last_entry,
    last_status_entry,
    last_verified_entry,
    new_op_id,
    record_then,
)
from infra.cli.exit_codes import exit_code_for
from infra.domain.log.chain import Anchor, verify_chain
from infra.domain.log.codec import GUARD_LOG, LOG_ENTRY, decode, entry_hash
from infra.domain.log.entry import Entry, EntryDraft, TransitionEntry
from infra.domain.log.keys import SEQ_MAX, ChainRef, object_key
from infra.domain.results import Blocked, Failed, Finding
from infra.ports.decision_log import CreateOutcome
from log_fakes import (
    BOOT,
    FAKE_CODE,
    PROD,
    STORED_AT,
    Fault,
    MemoryDecisionLog,
    approval,
    chain_bytes,
    deny,
    entry_bytes,
    lose_response,
    op_id,
    outcome_only,
    race,
    transition,
)

OURS = 50  # op of the entry under test; the seeded entries use smaller ones


def seeded(drafts: list[EntryDraft], *, local_queue: bool = False) -> MemoryDecisionLog:
    log = MemoryDecisionLog(local_queue=local_queue)
    for seq, data in enumerate(chain_bytes(drafts), start=1):
        log.put(BOOT, seq, data)
    return log


def tail_hash(log: MemoryDecisionLog, seq: int) -> str:
    data = log.read(BOOT, seq)
    assert data is not None
    return entry_hash(data)


def contents(log: MemoryDecisionLog, chain: ChainRef = BOOT) -> dict[int, bytes]:
    result: dict[int, bytes] = {}
    for item in log.list_chain(chain).entries:
        data = log.read(chain, item.seq)
        assert data is not None
        result[item.seq] = data
    return result


def entries(log: MemoryDecisionLog) -> list[Entry]:
    decoded = [decode(data) for data in contents(log).values()]
    assert all(not isinstance(entry, Finding) for entry in decoded)
    return [entry for entry in decoded if not isinstance(entry, Finding)]


def ours() -> EntryDraft:
    return transition(BOOT, from_="package-ready", to="applied", op=OURS)


def codes(error: Failed | Blocked) -> list[str]:
    return [finding.code for finding in error.findings]


def unknown_kind(prev: bytes, seq: int) -> bytes:
    """A linked entry of a kind this version does not know (a newer infra wrote it)."""
    data = entry_bytes(approval(op=9), seq, prev)
    return data.replace(b'"kind":"approval"', b'"kind":"incident"')


# --- acceptance: a failed write gives exit code 1 (table "Cel", condition 7) ----------


def _failed_write(log: MemoryDecisionLog) -> Failed:
    called: list[Recorded] = []
    before = contents(log)
    with pytest.raises(Failed) as raised:
        record_then(log, ours(), LastStatus(tail_hash(log, 1)), called.append)
    assert called == []
    assert exit_code_for(raised.value.findings) == 1
    assert all(entry.op_id != op_id(OURS) for entry in entries(log))
    assert {seq: data for seq, data in contents(log).items() if seq in before} == before
    return raised.value


def test_eval_scenario_failed_write_gives_exit_code_1_without_the_local_update() -> None:
    log = seeded([transition(BOOT, op=1)])
    log.create_faults = [deny()]
    failed = _failed_write(log)
    assert codes(failed) == [LOG_WRITE, FAKE_CODE]
    assert len(log.list_chain(BOOT).entries) == 1
    assert "was not written" in failed.findings[0].message


def test_a_second_conflict_gives_exit_code_1() -> None:
    log = seeded([transition(BOOT, op=1)])
    first = log.read(BOOT, 1)
    other_2 = entry_bytes(approval(op=7), 2, first)
    other_3 = entry_bytes(approval(op=8, spec="5" * 64), 3, other_2)
    log.create_faults = [race(other_2), race(other_3)]
    assert codes(_failed_write(log)) == [LOG_WRITE]
    assert log.creates == 2
    assert verify_chain(BOOT, log.list_chain(BOOT), contents(log)) == []


def test_a_failed_read_before_the_write_gives_exit_code_1() -> None:
    log = seeded([transition(BOOT, op=1), approval(op=2)])
    hash_1 = tail_hash(log, 1)
    log.fail_reads = True
    called: list[Recorded] = []
    with pytest.raises(Failed) as raised:
        record_then(log, ours(), LastStatus(hash_1), called.append)
    assert codes(raised.value) == [LOG_WRITE, FAKE_CODE]
    assert exit_code_for(raised.value.findings) == 1
    assert (called, log.creates) == ([], 0)


def test_a_failed_listing_gives_exit_code_1() -> None:
    log = seeded([transition(BOOT, op=1)])
    log.fail_lists = True
    with pytest.raises(Failed) as raised:
        append_entry(log, ours(), Independent())
    assert codes(raised.value) == [LOG_WRITE, FAKE_CODE]
    assert log.creates == 0


def test_eval_scenario_changed_middle_entry_blocks_the_next_write() -> None:
    log = seeded([transition(BOOT, op=1), approval(op=2), approval(op=3, spec="5" * 64)])
    key = object_key(BOOT, 2)
    stored = log.objects[key][0]
    assert stored is not None
    log.objects[key] = [stored.replace(b"10:00:00Z", b"10:00:01Z")]
    called: list[Recorded] = []
    with pytest.raises(Blocked) as raised:
        record_then(log, ours(), LastStatus(tail_hash(log, 1)), called.append)
    assert codes(raised.value) == [GUARD_LOG]
    assert exit_code_for(raised.value.findings) == 2
    assert (called, log.creates) == ([], 0)


def test_eval_scenario_replaced_last_entry_is_found_by_the_anchor() -> None:
    log = seeded([transition(BOOT, op=1), approval(op=2)])
    anchor = Anchor(2, tail_hash(log, 2))
    first = log.read(BOOT, 1)
    log.objects[object_key(BOOT, 2)] = [entry_bytes(approval(op=9), 2, first)]
    found = verify_chain(BOOT, log.list_chain(BOOT), contents(log), anchor)
    assert [finding.code for finding in found] == [GUARD_LOG]
    assert verify_chain(BOOT, log.list_chain(BOOT), contents(log)) == []


# --- writing ----------------------------------------------------------------------------


def test_the_first_entry_of_a_chain() -> None:
    log = MemoryDecisionLog(local_queue=True)
    recorded = append_entry(log, ours(), LastStatus(None))
    assert (recorded.chain, recorded.seq) == (BOOT, 1)
    assert recorded.entry_hash == entry_hash(recorded.data)
    entry = decode(recorded.data)
    assert isinstance(entry, TransitionEntry)
    assert (entry.prev_hash, entry.queued, entry.op_id) == (None, True, op_id(OURS))
    assert log.read(BOOT, 1) == recorded.data


def test_an_entry_after_the_last_status() -> None:
    log = seeded([transition(BOOT, op=1), approval(op=2)])
    recorded = append_entry(log, ours(), LastStatus(tail_hash(log, 1)))
    assert recorded.seq == 3
    entry = decode(recorded.data)
    assert isinstance(entry, TransitionEntry)
    assert (entry.prev_hash, entry.queued) == (tail_hash(log, 2), False)
    assert verify_chain(BOOT, log.list_chain(BOOT), contents(log)) == []


def test_writing_a_chain_of_a_stage_with_an_environment() -> None:
    """Review r1, note 3: status entries of ``prod/data`` are written and verified too."""
    log = MemoryDecisionLog()
    first = append_entry(log, transition(PROD, op=1), LastStatus(None))
    later = transition(PROD, from_="package-ready", to="applied", op=OURS)
    recorded = append_entry(log, later, LastStatus(first.entry_hash))
    assert (recorded.chain, recorded.seq) == (PROD, 2)
    entry = decode(recorded.data)
    assert isinstance(entry, TransitionEntry)
    assert (entry.environment, entry.stage, entry.prev_hash) == ("prod", "data", first.entry_hash)
    assert verify_chain(PROD, log.list_chain(PROD), contents(log, PROD)) == []
    assert log.list_chain(BOOT).entries == ()


def test_record_then_runs_the_update_after_the_write() -> None:
    log = MemoryDecisionLog()
    seen: list[int] = []

    def update(recorded: Recorded) -> str:
        seen.append(len(log.list_chain(BOOT).entries))
        return f"stage.yaml at {recorded.seq}"

    assert record_then(log, ours(), Independent(), update) == "stage.yaml at 1"
    assert seen == [1]


@pytest.mark.parametrize("basis", [LastStatus("0" * 64), LastStatus(None)])
def test_an_operation_on_an_old_status_writes_nothing(basis: LastStatus) -> None:
    log = seeded([transition(BOOT, op=1), approval(op=2)])
    with pytest.raises(Failed) as raised:
        append_entry(log, ours(), basis)
    assert codes(raised.value) == [LOG_STALE]
    assert exit_code_for(raised.value.findings) == 1
    assert log.creates == 0


def test_a_status_on_an_empty_chain_is_old() -> None:
    log = MemoryDecisionLog()
    with pytest.raises(Failed) as raised:
        append_entry(log, ours(), LastStatus("0" * 64))
    assert codes(raised.value) == [LOG_STALE]


def test_a_lost_response_is_a_success_without_a_second_create() -> None:
    log = seeded([transition(BOOT, op=1)])
    log.create_faults = [lose_response()]
    recorded = append_entry(log, ours(), LastStatus(tail_hash(log, 1)))
    assert (recorded.seq, log.creates) == (2, 1)
    assert log.read(BOOT, 2) == recorded.data
    assert [entry.op_id for entry in entries(log)] == [op_id(1), op_id(OURS)]


def test_an_unknown_outcome_without_an_object_retries_the_same_bytes() -> None:
    log = seeded([transition(BOOT, op=1)])
    log.create_faults = [outcome_only(CreateOutcome.UNKNOWN)]
    written: list[bytes] = []
    log.create_faults.append(lambda fake, chain, seq, data: written.append(data))
    recorded = append_entry(log, ours(), LastStatus(tail_hash(log, 1)))
    assert (recorded.seq, log.creates) == (2, 2)
    assert written == [recorded.data]


def test_two_unknown_outcomes_say_the_entry_may_exist() -> None:
    log = seeded([transition(BOOT, op=1)])
    log.create_faults = [outcome_only(CreateOutcome.UNKNOWN)] * 2
    with pytest.raises(Failed) as raised:
        append_entry(log, ours(), LastStatus(tail_hash(log, 1)))
    assert codes(raised.value) == [LOG_WRITE]
    assert log.creates == 2
    message = raised.value.findings[0].message
    assert "may have been written" in message
    assert "was not written" not in message


def test_exists_without_an_object_is_an_error_without_a_retry() -> None:
    log = seeded([transition(BOOT, op=1)])
    log.create_faults = [outcome_only(CreateOutcome.EXISTS)]
    with pytest.raises(Failed) as raised:
        append_entry(log, ours(), LastStatus(tail_hash(log, 1)))
    assert codes(raised.value) == [LOG_WRITE]
    assert log.creates == 1
    assert "may have been written" in raised.value.findings[0].message


# --- what the reading of the key says after EXISTS and UNKNOWN (impl-rv Z1.11.7a r1, 1-2) -------


def _first(log: MemoryDecisionLog, kind: str) -> Fault:
    """The first ``create``: nothing known and nothing written, or another writer's entry."""
    if kind == "unknown":
        return outcome_only(CreateOutcome.UNKNOWN)
    return race(entry_bytes(approval(op=7), 2, log.read(BOOT, 1)))


def _then(outcome: CreateOutcome, found: str) -> Fault:
    """The additional ``create`` answers ``outcome``; the read after it finds ``found``."""

    def fault(log: MemoryDecisionLog, chain: ChainRef, seq: int, data: bytes) -> CreateOutcome:
        if found == "own":
            log.put(chain, seq, data)
        elif found == "other":
            log.put(chain, seq, entry_bytes(approval(op=8), seq, log.read(chain, seq - 1)))
        log.fail_reads = found == "error"
        return outcome

    return fault


@pytest.mark.parametrize("found", ["own", "other", "nothing", "error"])
@pytest.mark.parametrize("outcome", [CreateOutcome.EXISTS, CreateOutcome.UNKNOWN])
@pytest.mark.parametrize("first", ["unknown", "race"])
def test_the_reading_settles_the_additional_create(
    first: str, outcome: CreateOutcome, found: str
) -> None:
    log = seeded([transition(BOOT, op=1)])
    log.create_faults = [_first(log, first), _then(outcome, found)]
    seq = 2 if first == "unknown" else 3
    if found == "own":
        recorded = append_entry(log, ours(), LastStatus(tail_hash(log, 1)))
        assert (recorded.seq, recorded.data) == (seq, log.read(BOOT, seq))
    else:
        with pytest.raises(Failed) as raised:
            append_entry(log, ours(), LastStatus(tail_hash(log, 1)))
        assert codes(raised.value) == [LOG_WRITE, FAKE_CODE][: 2 if found == "error" else 1]
        # Another entry's bytes at the number: ours is certainly not there.
        expected = "was not written" if found == "other" else "may have been written"
        assert expected in raised.value.findings[0].message
    assert log.creates == 2


@pytest.mark.parametrize("outcome", [CreateOutcome.EXISTS, CreateOutcome.UNKNOWN])
def test_a_failed_read_after_an_unconfirmed_create_never_says_not_written(
    outcome: CreateOutcome,
) -> None:
    # A retry of botocore after a lost response ends with EXISTS on the entry's own bytes.
    log = seeded([transition(BOOT, op=1)])
    log.create_faults = [_then(outcome, "error")]
    with pytest.raises(Failed) as raised:
        append_entry(log, ours(), Independent())
    assert codes(raised.value) == [LOG_WRITE, FAKE_CODE]
    assert "may have been written" in raised.value.findings[0].message
    assert log.creates == 1


def test_a_failure_after_another_writers_entry_says_not_written() -> None:
    log = seeded([transition(BOOT, op=1)])
    log.create_faults = [_first(log, "race"), deny()]
    with pytest.raises(Failed) as raised:
        append_entry(log, ours(), Independent())
    assert codes(raised.value) == [LOG_WRITE, FAKE_CODE]
    assert "was not written" in raised.value.findings[0].message


def test_a_conflict_with_an_approval_goes_to_the_next_number() -> None:
    log = seeded([transition(BOOT, op=1)])
    other = entry_bytes(approval(op=7), 2, log.read(BOOT, 1))
    log.create_faults = [race(other)]
    recorded = append_entry(log, ours(), LastStatus(tail_hash(log, 1)))
    assert (recorded.seq, log.creates) == (3, 2)
    entry = decode(recorded.data)
    assert isinstance(entry, TransitionEntry)
    assert entry.prev_hash == entry_hash(other)
    assert verify_chain(BOOT, log.list_chain(BOOT), contents(log)) == []


def test_a_conflict_after_an_unknown_outcome() -> None:
    log = seeded([transition(BOOT, op=1)])
    other = entry_bytes(approval(op=7), 2, log.read(BOOT, 1))

    def written_by_another(fake: MemoryDecisionLog, chain: ChainRef, seq: int, _: bytes) -> None:
        fake.put(chain, seq, other)

    log.create_faults = [outcome_only(CreateOutcome.UNKNOWN), written_by_another]
    with pytest.raises(Failed) as raised:
        append_entry(log, ours(), LastStatus(tail_hash(log, 1)))
    assert codes(raised.value) == [LOG_WRITE]
    # Z1.11.7f, D1 f: the number holds another entry, so ours was never written.
    assert "was not written" in raised.value.findings[0].message


def test_a_conflict_with_a_status_makes_the_operation_old() -> None:
    log = seeded([transition(BOOT, op=1)])
    other = entry_bytes(transition(BOOT, op=7), 2, log.read(BOOT, 1))
    log.create_faults = [race(other)]
    with pytest.raises(Failed) as raised:
        append_entry(log, ours(), LastStatus(tail_hash(log, 1)))
    assert codes(raised.value) == [LOG_STALE]
    assert log.creates == 1


def test_an_independent_entry_follows_any_conflict() -> None:
    log = seeded([transition(BOOT, op=1)])
    other = entry_bytes(transition(BOOT, op=7), 2, log.read(BOOT, 1))
    log.create_faults = [race(other)]
    recorded = append_entry(log, approval(op=OURS), Independent())
    assert recorded.seq == 3
    assert verify_chain(BOOT, log.list_chain(BOOT), contents(log)) == []


def test_a_conflicting_entry_with_a_broken_link_blocks() -> None:
    log = seeded([transition(BOOT, op=1)])
    other = entry_bytes(approval(op=7), 2, b"not the first entry\n")
    log.create_faults = [race(other)]
    with pytest.raises(Blocked) as raised:
        append_entry(log, ours(), Independent())
    assert codes(raised.value) == [GUARD_LOG]
    assert log.creates == 1


def test_a_broken_listing_blocks_the_write() -> None:
    log = seeded([transition(BOOT, op=1), approval(op=2)])
    log.put(BOOT, 2, None)
    with pytest.raises(Blocked) as raised:
        append_entry(log, ours(), Independent())
    assert set(codes(raised.value)) == {GUARD_LOG}
    assert exit_code_for(raised.value.findings) == 2
    assert log.creates == 0


def test_an_entry_of_an_unknown_kind_stops_a_write_on_the_status() -> None:
    log = seeded([transition(BOOT, op=1)])
    first = log.read(BOOT, 1)
    assert first is not None
    log.put(BOOT, 2, unknown_kind(first, 2))
    with pytest.raises(Failed) as raised:
        append_entry(log, ours(), LastStatus(entry_hash(first)))
    assert codes(raised.value) == [LOG_ENTRY]
    assert log.creates == 0


# --- D6 of plan Z1.8.3a: nothing is appended after an entry this version cannot read ------


def _bad_value(prev: bytes, seq: int) -> bytes:
    """A linked entry of a known kind with a wrong value (a broken writer, not a newer one)."""
    return entry_bytes(approval(op=9), seq, prev).replace(b'"mfa":"not-applicable"', b'"mfa":"x"')


@pytest.mark.parametrize(
    ("tail", "code"), [(unknown_kind, LOG_ENTRY), (_bad_value, GUARD_LOG)], ids=["kind", "value"]
)
def test_an_independent_entry_is_not_appended_after_an_unreadable_end(
    tail: Callable[[bytes, int], bytes], code: str
) -> None:
    log = seeded([transition(BOOT, op=1)])
    first = log.read(BOOT, 1)
    assert first is not None
    log.put(BOOT, 2, tail(first, 2))
    with pytest.raises((Failed, Blocked)) as raised:
        append_entry(log, approval(op=OURS), Independent())
    assert isinstance(raised.value, Failed | Blocked)
    assert codes(raised.value) == [code]
    assert log.creates == 0


@pytest.mark.parametrize(
    ("other", "code"), [(unknown_kind, LOG_ENTRY), (_bad_value, GUARD_LOG)], ids=["kind", "value"]
)
def test_an_independent_entry_is_not_appended_after_an_unreadable_conflict(
    other: Callable[[bytes, int], bytes], code: str
) -> None:
    log = seeded([transition(BOOT, op=1)])
    first = log.read(BOOT, 1)
    assert first is not None
    log.create_faults = [race(other(first, 2))]
    with pytest.raises((Failed, Blocked)) as raised:
        append_entry(log, approval(op=OURS), Independent())
    assert isinstance(raised.value, Failed | Blocked)
    assert codes(raised.value) == [code]
    assert log.creates == 1


def test_an_independent_entry_after_readable_entries_keeps_its_bytes() -> None:
    log = seeded([transition(BOOT, op=1), approval(op=2)])
    second = log.read(BOOT, 2)
    assert second is not None
    recorded = append_entry(log, approval(op=OURS), Independent())
    assert recorded.data == entry_bytes(approval(op=OURS), 3, second)
    other = entry_bytes(approval(op=7), 4, recorded.data)
    log.create_faults = [race(other)]
    again = append_entry(log, approval(op=OURS + 1), Independent())
    assert again.data == entry_bytes(approval(op=OURS + 1), 5, other)


# --- queries ----------------------------------------------------------------------------


def test_queries_on_an_empty_chain() -> None:
    log = MemoryDecisionLog()
    assert last_entry(log, BOOT) is None
    assert last_status_entry(log, BOOT) is None
    assert last_verified_entry(log, BOOT) is None


def test_the_last_status_skips_approvals() -> None:
    log = seeded([transition(BOOT, op=1), approval(op=2)])
    found = last_status_entry(log, BOOT)
    assert found is not None
    assert (found.seq, found.data, found.stored_at) == (1, log.read(BOOT, 1), STORED_AT)
    last = last_entry(log, BOOT)
    assert last is not None
    assert last.seq == 2


def test_the_last_verified_entry_is_from_outside_the_queue() -> None:
    log = MemoryDecisionLog()
    first = entry_bytes(transition(BOOT, from_="applied", to="verified", op=1), 1, None)
    queued = entry_bytes(
        transition(BOOT, from_="verified", to="verified", op=2), 2, first, queued=True
    )
    package = entry_bytes(transition(BOOT, from_="verified", to="package-ready", op=3), 3, queued)
    for seq, data in enumerate([first, queued, package], start=1):
        log.put(BOOT, seq, data)
    found = last_verified_entry(log, BOOT)
    assert found is not None
    assert found.seq == 1


def test_a_query_reads_from_the_end_to_the_first_match() -> None:
    log = seeded([approval(op=n, spec=f"{n:064x}") for n in range(1, 1001)])
    found = find_last(log, BOOT, lambda entry: entry.op_id == op_id(998))
    assert found is not None
    assert (found.seq, log.reads) == (998, 3)


def test_a_changed_byte_in_the_read_part_blocks() -> None:
    log = seeded([transition(BOOT, op=1), approval(op=2), approval(op=3, spec="5" * 64)])
    key = object_key(BOOT, 2)
    stored = log.objects[key][0]
    assert stored is not None
    log.objects[key] = [stored.replace(b"10:00:00Z", b"10:00:01Z")]
    with pytest.raises(Blocked) as raised:
        last_status_entry(log, BOOT)
    assert codes(raised.value) == [GUARD_LOG]
    location = raised.value.findings[0].location
    assert location is not None
    assert location.address == object_key(BOOT, 3)


def test_an_entry_of_an_unknown_kind_newer_than_the_match_stops_a_query() -> None:
    log = seeded([transition(BOOT, op=1), approval(op=2)])
    second = log.read(BOOT, 2)
    assert second is not None
    log.put(BOOT, 3, unknown_kind(second, 3))
    with pytest.raises(Failed) as raised:
        last_status_entry(log, BOOT)
    assert codes(raised.value) == [LOG_ENTRY]
    assert exit_code_for(raised.value.findings) == 1


def test_a_listed_entry_without_an_object_blocks() -> None:
    class Vanishing(MemoryDecisionLog):
        def read(self, chain: ChainRef, seq: int) -> bytes | None:
            return None

    log = Vanishing()
    for seq, data in enumerate(chain_bytes([transition(BOOT, op=1)]), start=1):
        log.put(BOOT, seq, data)
    with pytest.raises(Blocked) as raised:
        last_entry(log, BOOT)
    assert codes(raised.value) == [GUARD_LOG]


def test_new_op_ids() -> None:
    first, second = new_op_id(), new_op_id()
    assert re.fullmatch(r"[0-9a-f]{16}", first)
    assert first != second


# --- an entry that cannot be built (impl-rv Z1.11.7a r1, 6) ------------------------------


def test_the_last_number_taken_gives_exit_code_1_without_a_create(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A listing of 99 999 999 entries cannot be built in a test: the count is patched, and
    # the last entry, the only one an independent entry reads, is under its real key.
    log = MemoryDecisionLog()
    log.put(BOOT, SEQ_MAX, entry_bytes(transition(BOOT, op=1), SEQ_MAX, b"previous\n"))
    monkeypatch.setattr(decision_log, "entries_of", lambda _chain, _listing: SEQ_MAX)
    with pytest.raises(Failed) as raised:
        append_entry(log, ours(), Independent())
    assert codes(raised.value) == [LOG_WRITE]
    assert "cannot be built" in raised.value.findings[0].message
    assert exit_code_for(raised.value.findings) == 1
    assert log.creates == 0


def test_a_draft_out_of_range_gives_exit_code_1_without_a_create() -> None:
    log = seeded([transition(BOOT, op=1)])
    draft = ours().model_copy(update={"tool_version": "1" * 33})  # no validation on copy
    with pytest.raises(Failed) as raised:
        append_entry(log, draft, Independent())
    assert codes(raised.value) == [LOG_WRITE]
    assert "1" * 33 not in raised.value.findings[0].model_dump_json()
    assert log.creates == 0
