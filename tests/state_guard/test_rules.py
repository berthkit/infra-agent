"""The rules of the state guard (plan Z1.7.2a, D4, D5, D8; human decision 2026-12-21 after the
Fable reviews; conditions W9, W10, FW1, FW3, FW6, AF1, AF3).

The tests of the criterion read the fixtures through ``read_pulled_state``; the exhaustive test
checks properties over every combination, not a second copy of the table.
"""

import inspect
import itertools
import re
from pathlib import Path

import pytest

import infra.domain.state_guard as guard_package
from infra.domain.state_guard import (
    ExpectedFirstState,
    FirstStateAccepted,
    NoState,
    PulledState,
    PullFailed,
    RegistryRecord,
    StateBlocked,
    StateLock,
    StateOk,
    UnreadableState,
    classify_pull_failure,
    judge_lock,
    judge_state,
    read_lock,
    read_pulled_state,
)
from state_guard.guard_data import (
    BUCKET_ADDRESS,
    EMPTY_LINEAGE,
    FIRST_LINEAGE,
    FIXTURES,
    FULL_LINEAGE,
    KEY,
    OTHER_LINEAGE,
    SENTINEL,
    VERSIONING_ADDRESS,
    backend,
    encoded,
    fixture,
    resource,
    state,
)

type Pulled = PulledState | NoState | UnreadableState | PullFailed
type Decision = StateOk | FirstStateAccepted | StateBlocked

CREATES = (BUCKET_ADDRESS, VERSIONING_ADDRESS)
EXPECTED = ExpectedFirstState(state_key=KEY, creates=CREATES)
_ADVICE_TO_REMOVE = re.compile(r"remov|delet|destroy", re.IGNORECASE)


def judge(
    pulled: Pulled,
    record: RegistryRecord | None = None,
    expected: ExpectedFirstState | None = None,
    others: frozenset[str] = frozenset(),
    key: str = KEY,
) -> Decision:
    return judge_state(
        backend=backend(key),
        pulled=pulled,
        record=record,
        expected=expected,
        other_lineages=others,
    )


def read(name: str) -> PulledState | NoState | UnreadableState:
    return read_pulled_state(fixture(name))


def stderr(name: str) -> PullFailed:
    return classify_pull_failure((FIXTURES / "stderr" / name).read_text(encoding="utf-8"))


def record(lineage: str, serial: int, *, retired: bool = False) -> RegistryRecord:
    return RegistryRecord(lineage=lineage, serial=serial, retired=retired)


def code(decision: Decision | None) -> str | None:
    return decision.code if isinstance(decision, StateBlocked) else None


def message(decision: Decision | None) -> str:
    assert isinstance(decision, StateBlocked)
    return decision.finding.message


FULL = record(FULL_LINEAGE, 7)


# The rules of the criterion: one hit and one miss each.


def test_another_lineage_than_in_the_registry_blocks() -> None:
    assert code(judge(read("stage-full.json"), record(OTHER_LINEAGE, 7))) == "GUARD-STATE-001"
    assert judge(read("stage-full.json"), FULL) == StateOk(reason="matches")


def test_a_lower_serial_than_in_the_registry_blocks() -> None:
    assert code(judge(read("stage-full.json"), record(FULL_LINEAGE, 8))) == "GUARD-STATE-002"
    for serial in (7, 6):
        matches = judge(read("stage-full.json"), record(FULL_LINEAGE, serial))
        assert matches == StateOk(reason="matches")


def test_an_empty_state_with_an_entry_in_the_registry_blocks() -> None:
    assert code(judge(NoState(), FULL)) == "GUARD-STATE-005"
    empty = read("first-apply-empty.json")
    assert code(judge(empty, record(EMPTY_LINEAGE, 1), EXPECTED)) == "GUARD-STATE-005"
    assert "retir" in message(judge(NoState(), FULL)).lower()
    assert judge(read("stage-full.json"), FULL) == StateOk(reason="matches")


def test_a_state_without_an_entry_blocks() -> None:
    assert code(judge(read("stage-full.json"))) == "GUARD-STATE-006"
    other_key = ExpectedFirstState(state_key="shop/prod/app.tfstate", creates=CREATES)
    assert code(judge(read("first-apply-partial.json"), None, other_key)) == "GUARD-STATE-006"
    assert (
        "after checking that the state belongs to this stage"
        in message(judge(read("stage-full.json"))).lower()
    )
    assert judge(NoState()) == StateOk(reason="no-state")


def test_a_retired_stage_passes_only_with_its_own_state() -> None:
    retired = record(FULL_LINEAGE, 7, retired=True)
    assert judge(NoState(), retired) == StateOk(reason="retired")
    assert judge(read("stage-full.json"), retired) == StateOk(reason="retired")
    assert judge(read("first-apply-empty.json"), record(EMPTY_LINEAGE, 1, retired=True)) == (
        StateOk(reason="retired")
    )
    other = record(OTHER_LINEAGE, 7, retired=True)
    assert code(judge(read("stage-full.json"), other)) == "GUARD-STATE-001"
    rolled_back = record(FULL_LINEAGE, 8, retired=True)
    assert code(judge(read("stage-full.json"), rolled_back)) == "GUARD-STATE-002"


def test_interrupted_first_apply_is_accepted() -> None:
    decision = judge(read("first-apply-partial.json"), None, EXPECTED)
    assert decision == FirstStateAccepted(lineage=FIRST_LINEAGE, serial=3)
    stolen = judge(read("first-apply-partial.json"), None, EXPECTED, frozenset({FIRST_LINEAGE}))
    assert code(stolen) == "GUARD-STATE-007"


def test_a_first_apply_without_any_resource_passes_without_a_record() -> None:
    empty = read("first-apply-empty.json")
    assert judge(empty, None, EXPECTED) == StateOk(reason="empty-first-state")
    no_creates = ExpectedFirstState(state_key=KEY, creates=())
    assert judge(empty, None, no_creates) == StateOk(reason="empty-first-state")
    assert code(judge(empty)) == "GUARD-STATE-006"


def test_address_outside_the_package_blocks() -> None:
    decision = judge(read("stage-full.json"), None, EXPECTED)
    assert code(decision) == "GUARD-STATE-007"
    assert "aws_iam_role.worker[0]" in message(decision)


def test_address_outside_the_grammar_blocks() -> None:
    decision = judge(read("outside-grammar.json"), None, EXPECTED)
    assert code(decision) == "GUARD-STATE-007"
    assert "Prod Key" not in message(decision)


def test_a_deposed_object_blocks_the_first_state() -> None:
    assert code(judge(read("deposed.json"), None, EXPECTED)) == "GUARD-STATE-007"


_DEPOSED_ONLY = read_pulled_state(encoded(state(resource(instances=[{"deposed": "0a1b2c3d"}]))))
_ODD_ONLY = read_pulled_state(encoded(state(resource(instances=[{"index_key": "Prod Key"}]))))


@pytest.mark.parametrize("pulled", [_DEPOSED_ONLY, _ODD_ONLY])
def test_a_state_of_only_deposed_or_odd_instances_is_not_empty(pulled: Pulled) -> None:
    assert isinstance(pulled, PulledState)
    assert (pulled.addresses, pulled.outside_grammar + pulled.deposed) == ((), 1)
    assert code(judge(pulled, None, EXPECTED)) == "GUARD-STATE-007"
    assert judge(pulled, record(FIRST_LINEAGE, 1)) == StateOk(reason="matches")


def test_a_message_shows_three_addresses_and_a_cut_key() -> None:
    names = ("a", "b", "c", "d", "e")
    many = read_pulled_state(encoded(state(*(resource(name=name) for name in names))))
    text = message(judge(many, None, EXPECTED))
    assert "5 address(es) outside the package" in text
    assert [name for name in names if f"aws_s3_bucket.{name}" in text] == ["a", "b", "c"]
    where = message(judge(read("stage-full.json"), key="k/" + "a" * 1000))
    kept = 300 - len("s3://infra-state-example/k/")
    assert "a" * kept in where
    assert "a" * (kept + 1) not in where


@pytest.mark.parametrize(
    ("name", "words"),
    [
        ("synthetic-incorrect-key.txt", ["another KMS key", "alias/shop-prod-state"]),
        ("synthetic-key-missing.txt", ["alias/shop-prod-state", "bootstrap", "names.lock.yaml"]),
        ("synthetic-key-denied.txt", ["alias/shop-prod-state", "may not use"]),
        ("synthetic-other.txt", ["infra-state-example", "alias/shop-prod-state"]),
    ],
)
def test_an_error_of_kms_blocks_with_its_advice(name: str, words: list[str]) -> None:
    decision = judge(stderr(name), FULL)
    assert code(decision) == "GUARD-STATE-009"
    assert all(word in message(decision) for word in words)
    text = (FIXTURES / "stderr" / name).read_text(encoding="utf-8")
    assert not any(line.strip() in message(decision) for line in text.splitlines())
    assert code(judge(read("stage-full.json"), FULL)) is None


def test_a_missing_alias_names_the_alias_of_the_project_key_too() -> None:
    project = judge_state(
        backend=backend("shop/_bootstrap.tfstate", key_of="project"),
        pulled=stderr("synthetic-key-missing.txt"),
        record=None,
        expected=None,
        other_lineages=frozenset(),
    )
    assert "alias/shop-prod-state of the project" in message(project)
    assert "bootstrap package first" in message(project)


def test_an_unreadable_state_blocks() -> None:
    assert code(judge(UnreadableState(reason="serial"), FULL)) == "GUARD-STATE-008"
    assert code(judge(read("stage-full.json"), FULL)) is None


# Order, inputs and messages.


@pytest.mark.parametrize("rec", [None, FULL, record(FULL_LINEAGE, 7, retired=True)])
def test_a_failed_or_unreadable_pull_comes_before_the_table(rec: RegistryRecord | None) -> None:
    assert code(judge(PullFailed(hint="other"), rec, EXPECTED)) == "GUARD-STATE-009"
    assert code(judge(UnreadableState(reason="json"), rec, EXPECTED)) == "GUARD-STATE-008"


@pytest.mark.parametrize("expected", [None, EXPECTED])
def test_the_state_of_another_stage_gets_no_advice_to_remove_anything(
    expected: ExpectedFirstState | None,
) -> None:
    decision = judge(read("stage-full.json"), None, expected, frozenset({FULL_LINEAGE}))
    assert code(decision) == ("GUARD-STATE-006" if expected is None else "GUARD-STATE-007")
    assert "another stage" in message(decision)
    assert "restores" in message(decision)
    assert not _ADVICE_TO_REMOVE.search(message(decision))


@pytest.mark.parametrize("bad", ["NOT-A-LINEAGE", FIRST_LINEAGE.upper(), FIRST_LINEAGE + "\n"])
def test_a_wrong_lineage_of_another_key_blocks(bad: str) -> None:
    decision = judge(read("first-apply-partial.json"), None, EXPECTED, frozenset({bad}))
    assert code(decision) == "GUARD-STATE-008"


def test_the_rules_take_only_required_named_arguments() -> None:
    for function in (judge_state, judge_lock):
        for parameter in inspect.signature(function).parameters.values():
            assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
            assert parameter.default is inspect.Parameter.empty


def test_a_pulled_value_of_an_unknown_type_is_never_a_decision() -> None:
    with pytest.raises(TypeError) as raised:
        judge(SENTINEL.encode())  # type: ignore[arg-type]
    assert SENTINEL not in repr(raised.value)


_ODD_KEY = "shop/prod/da\nta x\u202e\u0434.tfstate"  # a Cyrillic letter too
_EVERY_CODE: list[tuple[Pulled, RegistryRecord | None, ExpectedFirstState | None]] = [
    (read_pulled_state(encoded(state(resource()))), record(OTHER_LINEAGE, 1), None),
    (read_pulled_state(encoded(state(resource()))), record(FIRST_LINEAGE, 2), None),
    (NoState(), record(FIRST_LINEAGE, 1), None),
    (read_pulled_state(encoded(state(resource()))), None, None),
    (read_pulled_state(encoded(state(resource()))), None, EXPECTED),
    (UnreadableState(reason="json"), None, None),
    *((PullFailed(hint=hint), None, None) for hint in ("wrong-key", "key-missing", "key-denied")),
    (PullFailed(hint="other"), None, None),
]


@pytest.mark.parametrize(("pulled", "rec", "expected"), _EVERY_CODE)
def test_a_key_with_odd_characters_still_gives_a_block(
    pulled: Pulled, rec: RegistryRecord | None, expected: ExpectedFirstState | None
) -> None:
    odd = None if expected is None else ExpectedFirstState(state_key=_ODD_KEY, creates=())
    decision = judge(pulled, rec, odd, key=_ODD_KEY)
    assert isinstance(decision, StateBlocked)
    assert message(decision).isascii()
    lock = judge_lock(backend=backend(_ODD_KEY), lock=read_lock(fixture("apply.tflock.txt")))
    assert lock is not None
    assert message(lock).isascii()


# The lock file (ADR-004).


def test_every_lock_file_blocks_and_none_does_not() -> None:
    assert judge_lock(backend=backend(), lock=None) is None
    unknown = judge_lock(backend=backend(), lock=read_lock(b"\x00 not a lock"))
    assert code(unknown) == "GUARD-STATE-003"
    assert "who=(not shown)" in message(unknown)
    known = judge_lock(backend=backend(), lock=read_lock(fixture("apply.tflock.txt")))
    assert code(known) == "GUARD-STATE-003"
    assert "who=user@host.example" in message(known)
    assert "force-unlock" in message(known)


def test_a_windows_user_is_shown_in_the_message() -> None:
    lock = StateLock(operation=None, who="HOST01\\jan@HOST01", created=None)
    assert "who=HOST01\\jan@HOST01" in message(judge_lock(backend=backend(), lock=lock))


# Every combination.

_L, _S, _OTHER = FIRST_LINEAGE, 5, "1f2e3d4c-5b6a-4798-8a6b-5c4d3e2f1a0b"
_RECORDS = [
    None,
    record(_L, _S),
    record(OTHER_LINEAGE, _S),
    record(_L, _S + 2),
    record(_L, _S - 2),
    record(_L, _S, retired=True),
    record(OTHER_LINEAGE, _S, retired=True),
    record(_L, _S + 2, retired=True),
]


def _pulled(addresses: tuple[str, ...] = (), outside: int = 0, deposed: int = 0) -> PulledState:
    return PulledState(
        lineage=_L, serial=_S, addresses=addresses, outside_grammar=outside, deposed=deposed
    )


_DATA_ONLY = read_pulled_state(encoded(state(resource(mode="data"), serial=_S)))
_PULLED: list[Pulled] = [
    *(PullFailed(hint=hint) for hint in ("wrong-key", "key-missing", "key-denied", "other")),
    UnreadableState(reason="instances"),
    NoState(),
    _pulled(),
    _DATA_ONLY,
    _pulled((BUCKET_ADDRESS,)),
    _pulled(CREATES),
    _pulled((BUCKET_ADDRESS, "module.x.aws_s3_bucket.this")),
    _pulled((), outside=1),
    _pulled((), deposed=1),
    _pulled((BUCKET_ADDRESS,), outside=1),
    _pulled((BUCKET_ADDRESS,), deposed=1),
]
_EXPECTED = [
    None,
    EXPECTED,
    ExpectedFirstState(state_key=KEY, creates=()),
    ExpectedFirstState(state_key="shop/prod/app.tfstate", creates=CREATES),
]
_OTHERS = [frozenset(), frozenset({_L}), frozenset({_OTHER})]


def _no_instance(pulled: Pulled) -> bool:
    """Emptiness from the fields, not from ``PulledState.empty``, which is under test."""
    if isinstance(pulled, NoState):
        return True
    return isinstance(pulled, PulledState) and not (
        pulled.addresses or pulled.outside_grammar or pulled.deposed
    )


def test_every_combination_keeps_the_properties_of_the_table() -> None:
    assert _pulled() == _DATA_ONLY
    for rec, pulled, expected, others in itertools.product(_RECORDS, _PULLED, _EXPECTED, _OTHERS):
        decision = judge(pulled, rec, expected, others)
        blocked = code(decision)
        empty = _no_instance(pulled)
        ours = expected is not None and expected.state_key == KEY
        if isinstance(pulled, PullFailed | UnreadableState):
            assert blocked == (
                "GUARD-STATE-009" if isinstance(pulled, PullFailed) else "GUARD-STATE-008"
            )
            continue
        acceptable = (
            rec is None
            and ours
            and isinstance(pulled, PulledState)
            and pulled.addresses
            and set(pulled.addresses) <= set(expected.creates)  # type: ignore[union-attr]
            and pulled.outside_grammar == 0
            and pulled.deposed == 0
            and _L not in others
        )
        assert isinstance(decision, FirstStateAccepted) == bool(acceptable)
        if isinstance(decision, FirstStateAccepted):
            assert decision == FirstStateAccepted(lineage=_L, serial=_S)
            again = judge(pulled, record(_L, _S), expected, others)
            assert again == StateOk(reason="matches")
        assert (decision == StateOk(reason="no-state")) == (rec is None and pulled == NoState())
        first_empty = rec is None and isinstance(pulled, PulledState) and empty
        assert (decision == StateOk(reason="empty-first-state")) == (
            first_empty and ours and _L not in others
        )
        if rec is not None and not rec.retired and empty:
            assert isinstance(decision, StateBlocked)
        if rec is not None and isinstance(pulled, PulledState) and rec.lineage != _L:
            assert blocked == "GUARD-STATE-001"
        if rec is not None and isinstance(pulled, PulledState) and rec.lineage == _L:
            if rec.serial > _S:
                assert blocked == "GUARD-STATE-002"
            elif rec.retired:
                assert decision == StateOk(reason="retired")
            elif empty:
                assert blocked == "GUARD-STATE-005"
            else:
                assert decision == StateOk(reason="matches")
        if decision == StateOk(reason="retired"):
            assert rec is not None and rec.retired
        if rec is None and isinstance(pulled, PulledState) and _L in others:
            assert blocked in {"GUARD-STATE-006", "GUARD-STATE-007"}
            assert not _ADVICE_TO_REMOVE.search(message(decision))
        if isinstance(decision, StateBlocked):
            assert decision.finding.message.isascii()


def test_the_package_has_no_suspended_code_and_converts_no_value() -> None:
    sources = Path(guard_package.__file__).parent.glob("*.py")
    text = "".join(path.read_text(encoding="utf-8") for path in sources)
    assert "GUARD-STATE-00" + "4" not in text  # suspended, ADR-031
    assert not re.search(r"\b(?:int|float|str|repr)\(", text)
