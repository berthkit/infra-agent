"""The contract of the decision log port, for every adapter (plan Z1.11.7d, D14; decision of
2026-12-02, variant A of Z1.11.7a).

A helper module like ``log_fakes``: each adapter's tests build a ``Harness`` and run every
function of ``CONTRACT`` on a fresh one (the fake, the local queue; S3 with ``moto`` in
Z1.11.7b). ``plant`` puts raw bytes under a name relative to the project's prefix, as
tampering would; ``shown`` is how the adapter reports that name as foreign.
"""

from collections.abc import Callable
from dataclasses import dataclass

import pytest

from infra.domain.log.codec import MAX_ENTRY_BYTES
from infra.domain.log.keys import ChainRef
from infra.domain.results import Failed
from infra.ports.decision_log import CreateOutcome, DecisionLog
from log_fakes import CLIENT, chain_bytes, transition

_REFUSED = r"another project|only the chain"


@dataclass(frozen=True)
class Harness:
    log: DecisionLog
    plant: Callable[[str, bytes], None]
    shown: Callable[[str], str]
    chains: tuple[ChainRef, ...]  # the chains the adapter holds
    unsupported: tuple[ChainRef, ...]  # chains of the project it refuses (ValueError)
    local_queue: bool


def segment(chain: ChainRef) -> str:
    """The chain's prefix relative to the project's prefix."""
    return chain.prefix().removeprefix(f"{chain.client}/{chain.project}/")


def _data(chain: ChainRef, count: int) -> list[bytes]:
    return chain_bytes(
        [transition(chain, from_="planned", to="package-ready", op=n) for n in range(count)]
    )


def creates_and_reads(h: Harness) -> None:
    for chain in h.chains:
        first, other = _data(chain, 1)[0], b"other\n"
        assert h.log.create(chain, 1, first) is CreateOutcome.CREATED
        assert h.log.read(chain, 1) == first
        assert h.log.create(chain, 1, other) is CreateOutcome.EXISTS
        assert h.log.read(chain, 1) == first


def reads_none_for_a_missing_entry(h: Harness) -> None:
    for chain in h.chains:
        assert h.log.read(chain, 5) is None


def fails_above_the_size_limit(h: Harness) -> None:
    for chain in h.chains:
        h.plant(f"{segment(chain)}00000001.json", b"x" * (MAX_ENTRY_BYTES + 1))
        with pytest.raises(Failed):
            h.log.read(chain, 1)


def lists_sorted_numbers_from_names(h: Harness) -> None:
    for chain in h.chains:
        data = _data(chain, 3)
        for seq in (3, 1, 2):
            assert h.log.create(chain, seq, data[seq - 1]) is CreateOutcome.CREATED
        listing = h.log.list_chain(chain)
        assert [(i.chain, i.seq) for i in listing.entries] == [(chain, n) for n in (1, 2, 3)]
        assert all(item.versions == 1 and not item.deleted for item in listing.entries)
        assert listing.foreign == ()
    assert [item.seq for item in h.log.list_project().entries] == [1, 2, 3] * len(h.chains)


def reports_foreign_names_in_their_scope(h: Harness) -> None:
    """``list_chain`` under the chain's prefix, ``list_project`` under the project's
    (condition 4)."""
    for chain in h.chains:
        h.plant(f"{segment(chain)}.DS_Store", b"x")
    h.plant("notes.txt", b"x")
    for chain in h.chains:
        assert h.log.list_chain(chain).foreign == (h.shown(f"{segment(chain)}.DS_Store"),)
    expected = sorted(
        [h.shown("notes.txt"), *(h.shown(f"{segment(c)}.DS_Store") for c in h.chains)]
    )
    assert list(h.log.list_project().foreign) == expected


def refuses_other_chains(h: Harness) -> None:
    other = ChainRef(CLIENT, "other", None, "bootstrap")
    for chain in (other, *h.unsupported):
        with pytest.raises(ValueError, match=_REFUSED):
            h.log.list_chain(chain)
        with pytest.raises(ValueError, match=_REFUSED):
            h.log.read(chain, 1)
        with pytest.raises(ValueError, match=_REFUSED):
            h.log.create(chain, 1, b"x\n")


def says_whether_it_is_the_queue(h: Harness) -> None:
    assert h.log.local_queue is h.local_queue


CONTRACT: list[Callable[[Harness], None]] = [
    creates_and_reads,
    reads_none_for_a_missing_entry,
    fails_above_the_size_limit,
    lists_sorted_numbers_from_names,
    reports_foreign_names_in_their_scope,
    refuses_other_chains,
    says_whether_it_is_the_queue,
]
CONTRACT_IDS = [check.__name__ for check in CONTRACT]
