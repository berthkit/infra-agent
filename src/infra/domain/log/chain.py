"""Integrity of a stage's chain of entries (ADR-017; plan Z1.11.7a, D12, D15, D17).

Three checks, all with ``GUARD-LOG-001`` and never ``LOG-ENTRY-001`` (condition 4):

- the listing without contents: numbers 1..n without gaps, one version per key, no delete
  marker and no name outside the key scheme under the project's prefix;
- the link of an entry: its header matches its key, ``prev_hash`` is the hash of the
  previous entry's bytes, and an entry of v0 of a known kind is valid and canonical;
- the anchor ``(seq, entry_hash)`` held by the caller (a package manifest, ``stage.yaml``):
  the chain has the entry ``seq`` and its bytes hash to ``entry_hash``. Entries after the
  anchor are allowed: appending is the log's normal work.

Without an anchor the chain cannot see the last entry replaced by another valid entry, the
end cut off, or a correctly linked entry appended (``docs/formats/log.md``, "Limits of
the chain"). Messages carry the key built from a checked ``ChainRef`` and never values from
the entries or the anchor's hash.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime

from infra.domain.digests import SHA256_HEX
from infra.domain.log.codec import GUARD_LOG, decode, entry_hash, guard_finding, read_header
from infra.domain.log.keys import SEQ_MIN, ChainRef, check_seq, object_key
from infra.domain.results import Finding, Location, sanitize_text

MAX_FOREIGN: int = 10
MAX_NAME: int = 200


@dataclass(frozen=True)
class Listed:
    """An entry as the backend lists it, without its contents."""

    chain: ChainRef
    seq: int
    versions: int  # versions of the key; 1 in the local queue and the fake
    deleted: bool  # a delete marker
    stored_at: datetime | None  # time of writing attested by the backend; None in the queue


@dataclass(frozen=True)
class Listing:
    entries: tuple[Listed, ...]  # sorted by (chain, seq)
    foreign: tuple[str, ...]  # names under the prefix outside the key scheme, sanitized

    def of(self, chain: ChainRef) -> tuple[Listed, ...]:
        return tuple(item for item in self.entries if item.chain == chain)


@dataclass(frozen=True)
class Anchor:
    """A position of the chain that the caller trusts (D17)."""

    seq: int
    entry_hash: str

    def __post_init__(self) -> None:
        check_seq(self.seq)
        if not isinstance(self.entry_hash, str) or not SHA256_HEX.fullmatch(self.entry_hash):
            msg = "the anchor's hash must be 64 lowercase hex digits"
            raise ValueError(msg)


def guard_at(chain: ChainRef, seq: int, message: str) -> Finding:
    return Finding(
        source="log",
        severity="blocked",
        code=GUARD_LOG,
        message=message,
        location=Location(address=object_key(chain, seq)),
    )


def _foreign(names: tuple[str, ...]) -> list[Finding]:
    findings: list[Finding] = []
    for name in names[:MAX_FOREIGN]:
        shown = sanitize_text(name[:MAX_NAME]) or "(empty name)"
        findings.append(
            Finding(
                source="log",
                severity="blocked",
                code=GUARD_LOG,
                message="an object outside the key scheme is under the log's prefix",
                location=Location(address=shown),
            )
        )
    if len(names) > MAX_FOREIGN:
        findings.append(
            guard_finding(f"{len(names) - MAX_FOREIGN} more objects outside the key scheme")
        )
    return findings


def check_listing(chain: ChainRef, listing: Listing) -> list[Finding]:
    """Numbering, versions, delete markers and foreign names of ``chain`` in ``listing``."""
    findings = _foreign(listing.foreign)
    expected = SEQ_MIN
    for item in listing.of(chain):
        if item.seq != expected:
            findings.append(
                guard_at(
                    chain,
                    item.seq,
                    f"the chain's numbering breaks before this entry (expected {expected})",
                )
            )
            expected = item.seq
        if item.versions != 1:
            findings.append(guard_at(chain, item.seq, "the entry's key has more than one version"))
        if item.deleted:
            findings.append(guard_at(chain, item.seq, "the entry's key has a delete marker"))
        expected += 1
    return findings


def check_link(chain: ChainRef, seq: int, data: bytes, prev: bytes | None) -> list[Finding]:
    """The entry ``seq`` of ``chain``: header against the key, ``prev_hash`` against the
    bytes of entry ``seq - 1`` (not checked when ``prev`` is None and ``seq`` > 1, for a
    partial read), and the format of an entry of v0 of a known kind."""
    header = read_header(data)
    if isinstance(header, Finding):
        return [guard_at(chain, seq, header.message)]
    if header.chain != chain or header.seq != seq:
        return [guard_at(chain, seq, "the entry's header does not match its key")]
    if prev is not None and header.prev_hash != entry_hash(prev):
        return [guard_at(chain, seq, "the entry's prev_hash is not the hash of the previous entry")]
    entry = decode(data)
    if isinstance(entry, Finding) and entry.code == GUARD_LOG:
        return [guard_at(chain, seq, entry.message)]
    return []


def verify_chain(
    chain: ChainRef,
    listing: Listing,
    contents: Mapping[int, bytes],
    anchor: Anchor | None = None,
) -> list[Finding]:
    """Every check of the module over the listed entries whose bytes are in ``contents``.

    ``contents`` may hold part of the chain (D12); a number that is not listed is a bug in
    the caller (ValueError), and so is an anchor on a listed entry without its bytes
    (condition 13).
    """
    findings = check_listing(chain, listing)
    listed = {item.seq for item in listing.of(chain)}
    if not set(contents) <= listed:
        msg = "contents hold an entry that the listing does not have"
        raise ValueError(msg)
    for seq in sorted(contents):
        findings.extend(check_link(chain, seq, contents[seq], contents.get(seq - 1)))
    if anchor is not None:
        if anchor.seq not in listed:
            findings.append(
                guard_at(chain, anchor.seq, "the chain has no entry at the anchor's position")
            )
        elif anchor.seq not in contents:
            msg = "the anchor's entry must be in contents"
            raise ValueError(msg)
        elif entry_hash(contents[anchor.seq]) != anchor.entry_hash:
            findings.append(
                guard_at(chain, anchor.seq, "the entry differs from the anchor at this position")
            )
    return findings
