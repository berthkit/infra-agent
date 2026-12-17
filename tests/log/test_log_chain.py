"""Integrity of a chain: the proofs of the acceptance criterion (plan Z1.11.7a, "Cel"; D17;
conditions 4, 13, 14).

Mutations of one entry: every byte position with two substituted values, every byte
deleted, a byte inserted at every position, and the whole entry replaced by another valid
entry with the same ``seq`` and ``prev_hash``.

The mutation loops give ``verify_chain`` the mutated entry with its neighbours only (D12
allows part of the chain; the listing stays whole): the entry that links to the mutated one
is enough, and the full chain would decode the unchanged entries again for every mutation.
"""

from collections.abc import Iterator

import pytest

from infra.cli.exit_codes import exit_code_for
from infra.domain.log.chain import Anchor, Listed, Listing, check_listing, verify_chain
from infra.domain.log.codec import (
    GUARD_LOG,
    LOG_ENTRY,
    EntryHeader,
    decode,
    entry_hash,
    read_header,
)
from infra.domain.log.entry import ApprovalDraft, ApprovalEntry, EntryDraft, TransitionEntry
from infra.domain.results import Finding
from log_fakes import (
    BOOT,
    PROD,
    STORED_AT,
    approval,
    chain_bytes,
    entry_bytes,
    listing_of,
    transition,
)

DRAFTS: list[EntryDraft] = [
    transition(BOOT, op=1),
    approval(op=2),
    transition(BOOT, from_="package-ready", to="applied", op=3),
    approval(op=4, spec="5" * 64),
    transition(BOOT, from_="applied", to="verified", op=5),
]
CHAIN = chain_bytes(DRAFTS)
N = len(CHAIN)


def _contents(chain: list[bytes]) -> dict[int, bytes]:
    return dict(enumerate(chain, start=1))


def _replaced(seq: int, data: bytes) -> dict[int, bytes]:
    """Entry ``seq`` replaced by ``data``, with the entry that links to it (the previous
    one for the last entry)."""
    neighbour = seq + 1 if seq < N else seq - 1
    return {neighbour: CHAIN[neighbour - 1], seq: data}


def _with_op(draft: EntryDraft, op_id: str) -> EntryDraft:
    if isinstance(draft, ApprovalDraft):  # the op_id of an approval is in its document too
        return approval(op=int(op_id, 16))
    return draft.model_copy(update={"op_id": op_id})


def mutations(seq: int) -> Iterator[bytes]:
    data = CHAIN[seq - 1]
    for i, byte in enumerate(data):
        for flip in (0x01, 0x20):
            yield data[:i] + bytes([byte ^ flip]) + data[i + 1 :]
        yield data[:i] + data[i + 1 :]
        yield data[:i] + b"0" + data[i:]
    prev = CHAIN[seq - 2] if seq > 1 else None
    other = entry_bytes(_with_op(DRAFTS[seq - 1], "f" * 16), seq, prev)
    assert other != data
    yield other


def _codes(findings: list[Finding]) -> set[str]:
    return {finding.code for finding in findings}


def test_the_chain_is_clean() -> None:
    assert verify_chain(BOOT, listing_of(BOOT, N), _contents(CHAIN)) == []


@pytest.mark.parametrize("seq", range(1, N))
def test_every_change_of_entries_before_the_last_is_found(seq: int) -> None:
    listing = listing_of(BOOT, N)
    count = 0
    for mutated in mutations(seq):
        findings = verify_chain(BOOT, listing, _replaced(seq, mutated))
        assert _codes(findings) == {GUARD_LOG}, (seq, mutated)
        count += 1
    assert count > 3 * len(CHAIN[seq - 1])


ENV_CHAIN = chain_bytes(
    [
        transition(PROD, op=1),
        transition(PROD, from_="package-ready", to="applied", op=2),
        transition(PROD, from_="applied", to="verified", op=3),
    ]
)


def test_a_chain_of_a_stage_with_an_environment() -> None:
    """Review r1, note 3: status entries of ``prod/data`` (the tests above use ``bootstrap``,
    the chain of approvals)."""
    listing = listing_of(PROD, len(ENV_CHAIN))
    assert verify_chain(PROD, listing, _contents(ENV_CHAIN)) == []
    middle = ENV_CHAIN[1]
    for i, byte in enumerate(middle):
        mutated = middle[:i] + bytes([byte ^ 0x01]) + middle[i + 1 :]
        findings = verify_chain(PROD, listing, {2: mutated, 3: ENV_CHAIN[2]})
        assert _codes(findings) == {GUARD_LOG}, mutated
    elsewhere = verify_chain(BOOT, listing_of(BOOT, len(ENV_CHAIN)), _contents(ENV_CHAIN))
    assert _codes(elsewhere) == {GUARD_LOG}


def _header_fits(header: EntryHeader | Finding) -> bool:
    return isinstance(header, EntryHeader) and (header.chain, header.seq, header.prev_hash) == (
        BOOT,
        N,
        entry_hash(CHAIN[N - 2]),
    )


def test_last_entry_every_format_breaking_change_is_found() -> None:
    """Each mutation of the last entry falls into exactly one class: (a) GUARD-LOG-001 from
    verify_chain, (b) a fitting header and LOG-ENTRY-001 from decode, (c) a valid fitting
    entry of v0. (a) holds exactly the mutations that break the format."""
    listing = listing_of(BOOT, N)
    classes = {"a": 0, "b": 0, "c": 0}
    for mutated in mutations(N):
        findings = verify_chain(BOOT, listing, _replaced(N, mutated))
        decoded = decode(mutated)
        fits = _header_fits(read_header(mutated))
        is_b = fits and isinstance(decoded, Finding) and decoded.code == LOG_ENTRY
        is_c = fits and isinstance(decoded, TransitionEntry | ApprovalEntry)
        assert bool(findings) == (not is_b and not is_c), mutated
        assert _codes(findings) <= {GUARD_LOG}
        classes["a" if findings else "b" if is_b else "c"] += 1
    assert all(classes.values()), classes


@pytest.mark.parametrize("anchor_on", [N])
def test_anchor_finds_every_change_of_the_last_entry_and_a_cut(anchor_on: int) -> None:
    anchor = Anchor(anchor_on, entry_hash(CHAIN[anchor_on - 1]))
    listing = listing_of(BOOT, N)
    for mutated in mutations(N):
        findings = verify_chain(BOOT, listing, _replaced(N, mutated), anchor)
        assert _codes(findings) == {GUARD_LOG}, mutated
    cut = verify_chain(BOOT, listing_of(BOOT, N - 1), _contents(CHAIN[:-1]), anchor)
    assert _codes(cut) == {GUARD_LOG}
    assert all(anchor.entry_hash not in finding.message for finding in cut)


def test_anchor_without_hit() -> None:
    contents = _contents(CHAIN)
    for seq in (N, 3):
        anchor = Anchor(seq, entry_hash(CHAIN[seq - 1]))
        assert verify_chain(BOOT, listing_of(BOOT, N), contents, anchor) == []
    longer = [
        *CHAIN,
        entry_bytes(transition(BOOT, from_="verified", to="verified", op=6), N + 1, CHAIN[-1]),
    ]
    anchor = Anchor(N, entry_hash(CHAIN[-1]))
    assert verify_chain(BOOT, listing_of(BOOT, N + 1), _contents(longer), anchor) == []


def test_limits_without_anchor_are_as_documented() -> None:
    """docs/formats/log.md, "Limits of the chain": a cut end and a replaced last entry pass."""
    other = list(mutations(N))[-1]
    assert verify_chain(BOOT, listing_of(BOOT, N - 1), _contents(CHAIN[:-1])) == []
    assert verify_chain(BOOT, listing_of(BOOT, N), _replaced(N, other)) == []
    anchor = Anchor(3, entry_hash(CHAIN[2]))
    assert verify_chain(BOOT, listing_of(BOOT, N - 1), _contents(CHAIN[:-1]), anchor) == []


def _rewritten(start: int) -> list[bytes]:
    """CHAIN with entries start..N replaced by another correctly linked tail."""
    result = CHAIN[: start - 1]
    for seq in range(start, N + 1):
        draft = _with_op(DRAFTS[seq - 1], f"{seq:x}" * 16)
        result.append(entry_bytes(draft, seq, result[-1] if result else None))
    return result


@pytest.mark.parametrize("k", [2, 4])
def test_anchor_and_a_consistently_rewritten_tail(k: int) -> None:
    """Condition 14: the anchor protects entries up to its position, not after it."""
    anchor = Anchor(k, entry_hash(CHAIN[k - 1]))
    listing = listing_of(BOOT, N)
    found = verify_chain(BOOT, listing, _contents(_rewritten(k)), anchor)
    assert _codes(found) == {GUARD_LOG}
    assert verify_chain(BOOT, listing, _contents(_rewritten(k + 1)), anchor) == []


def test_anchor_past_the_end_and_without_contents() -> None:
    contents = _contents(CHAIN)
    past = verify_chain(BOOT, listing_of(BOOT, N), contents, Anchor(N + 1, "0" * 64))
    assert _codes(past) == {GUARD_LOG}
    with pytest.raises(ValueError, match="anchor"):
        verify_chain(BOOT, listing_of(BOOT, N), {1: CHAIN[0]}, Anchor(3, "0" * 64))


@pytest.mark.parametrize(("seq", "digest"), [(0, "0" * 64), (1, "0" * 63), (1, "A" * 64)])
def test_anchor_validates_itself(seq: int, digest: str) -> None:
    with pytest.raises(ValueError):
        Anchor(seq, digest)


def _with_unknown_kind() -> list[bytes]:
    """Entry 3 of a kind this version does not know, correctly linked."""
    first, second = CHAIN[:2]
    third = entry_bytes(approval(op=3), 3, second).replace(b'"kind":"approval"', b'"kind":"cost"')
    fourth = entry_bytes(transition(BOOT, op=4), 4, third)
    return [first, second, third, fourth]


def test_unknown_kind_does_not_break_the_chain_and_the_anchor_reads_its_bytes() -> None:
    chain = _with_unknown_kind()
    assert isinstance(decode(chain[2]), Finding)
    listing = listing_of(BOOT, 4)
    assert verify_chain(BOOT, listing, _contents(chain)) == []
    assert verify_chain(BOOT, listing, _contents(chain), Anchor(3, entry_hash(chain[2]))) == []
    wrong = verify_chain(BOOT, listing, _contents(chain), Anchor(3, entry_hash(chain[1])))
    assert _codes(wrong) == {GUARD_LOG}


def test_chain_functions_never_return_log_entry_001() -> None:
    """Condition 4: a chain with a newer kind and one mutation gives exit code 2."""
    chain = _with_unknown_kind()
    chain[1] = chain[1].replace(b'"op_id":"0000000000000002"', b'"op_id":"0000000000000009"')
    findings = verify_chain(BOOT, listing_of(BOOT, 4), _contents(chain))
    assert _codes(findings) == {GUARD_LOG}
    assert exit_code_for(findings) == 2


def _listed(seq: int, *, versions: int = 1, deleted: bool = False) -> Listed:
    return Listed(BOOT, seq, versions, deleted, STORED_AT)


@pytest.mark.parametrize(
    "listing",
    [
        Listing((_listed(1), _listed(3)), ()),  # gap
        Listing((_listed(2), _listed(3)), ()),  # no first entry
        Listing((_listed(1), _listed(1)), ()),  # repeated number
        Listing((_listed(1), _listed(2, versions=2)), ()),
        Listing((_listed(1), _listed(2, deleted=True)), ()),
        Listing((_listed(1),), ("acme/shop/prod/data/notes.txt",)),
    ],
)
def test_listing_problems_block(listing: Listing) -> None:
    assert _codes(check_listing(BOOT, listing)) == {GUARD_LOG}


def test_foreign_names_are_sanitized_and_limited() -> None:
    names = tuple(f"acme/shop/x‮{n}" for n in range(15))
    findings = check_listing(BOOT, Listing((), names))
    assert len(findings) == 11
    assert all("‮" not in finding.model_dump_json() for finding in findings)


def test_contents_outside_the_listing_are_a_bug() -> None:
    with pytest.raises(ValueError, match="listing"):
        verify_chain(BOOT, listing_of(BOOT, 2), _contents(CHAIN[:3]))
