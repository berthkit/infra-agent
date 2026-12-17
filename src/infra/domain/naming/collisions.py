"""Collisions of names (plan Z1.3.6, D5).

Two resources collide when their final names are equal within one scope: the platform, the
kind of name and, by the kind, the account and the region (``ResourceName.scope``). The
same component on two platforms never collides (migration, ADR-038), and neither do names
in two accounts of an account-wide kind.
"""

from collections.abc import Iterable
from typing import Any, Protocol

from infra.domain.naming.names import ResourceName

__all__ = ["collisions"]


class _Ordered(Protocol):
    def __lt__(self, other: Any, /) -> bool: ...


def collisions[K: _Ordered](entries: Iterable[tuple[K, ResourceName]]) -> list[tuple[K, ...]]:
    """The owners of equal names in one scope, a group for each such name; the groups and
    their owners in a fixed order, whatever the order of ``entries`` (review r1,
    condition 8)."""
    groups: dict[tuple[tuple[str, ...], str], list[K]] = {}
    for owner, named in entries:
        groups.setdefault((named.scope, named.name), []).append(owner)
    return [tuple(sorted(groups[key])) for key in sorted(groups) if len(groups[key]) > 1]
