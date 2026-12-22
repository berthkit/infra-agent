"""Collisions of names (plan Z1.3.6, D5; plan Z1.3.9c, D1).

Two resources collide when their final names are equal within one scope: the platform, the
kind of name and, by the kind, the account and the region (``ResourceName.scope``). The
same component on two platforms never collides (migration, ADR-038), and neither do names
in two accounts of an account-wide kind.

A scope may be open (plan Z1.3.9c, D1): a frozen name whose region is not known has the
scope of its kind without the region, the last member. Such a scope is a prefix of every
full scope it may stand for, and a name in it collides with the equal name in each of
them, and with an equal name of the same open scope; it never joins two full scopes of two
regions. This holds because one kind on one platform has one ``within`` in the catalogue,
so every full scope of a kind has the same length and the region is always last; a kind
with two scopes of different lengths would let a prefix join two accounts.
"""

from collections.abc import Iterable
from typing import Any, Protocol

from infra.domain.naming.names import ResourceName

__all__ = ["collisions"]


class _Ordered(Protocol):
    def __lt__(self, other: Any, /) -> bool: ...


def collisions[K: _Ordered](entries: Iterable[tuple[K, ResourceName]]) -> list[tuple[K, ...]]:
    """The owners of equal names in one scope, a group for each scope and name of
    ``entries`` with the owners whose scope is that scope or a prefix of it (D1); the groups
    and their owners in a fixed order, whatever the order of ``entries`` (review r1,
    condition 8). Linear: each key looks up its prefixes, never the other entries."""
    owners: dict[tuple[tuple[str, ...], str], list[K]] = {}
    for owner, named in entries:
        owners.setdefault((named.scope, named.name), []).append(owner)
    groups = []
    for scope, name in sorted(owners):
        prefixes = (owners.get((scope[:end], name), []) for end in range(len(scope) + 1))
        group = tuple(sorted(owner for found in prefixes for owner in found))
        if len(group) > 1:
            groups.append(group)
    return groups
