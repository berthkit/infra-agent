"""The neutral sizes of compute: what ``size`` means on every platform (plan Z1.3.4, D7).

Decision P2(b) of 2026-11-25: every size is a class without CPU credits or charges that
depend on use, so the whole cost of a database follows from the spec. ``small`` is 2 vCPU
and at least 8 GB of memory, ``medium`` 4 and 16, ``large`` 8 and 32. A platform's class
for a size has exactly its vCPU and memory from its own value up to, but not including,
the next size's (for ``large``, up to ``memory_below_gb``), so no platform gives ``small``
the power of ``large`` (review r1, condition 9). Memory compares in bytes: GiB on AWS and
GB at Scaleway (research F21) meet the same bound.

Changing a definition after a release changes the meaning of the field: an incompatible
change of the format (ADR-022).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

GB = 10**9


@dataclass(frozen=True)
class NeutralSize:
    vcpu: int
    memory_gb: int  # at least, in GB of 10^9 bytes
    memory_below_gb: int  # less than this
    burstable: bool  # whether a class with CPU credits may carry it

    def takes(self, vcpu: int, memory_bytes: int, burstable: bool) -> bool:
        """Whether a node class with these values carries the size."""
        return (
            vcpu == self.vcpu
            and self.memory_gb * GB <= memory_bytes < self.memory_below_gb * GB
            and (self.burstable or not burstable)
        )


# The order is the order of Size in the spec, and of the sizes in messages.
SIZES: Mapping[str, NeutralSize] = MappingProxyType(
    {
        "small": NeutralSize(vcpu=2, memory_gb=8, memory_below_gb=16, burstable=False),
        "medium": NeutralSize(vcpu=4, memory_gb=16, memory_below_gb=32, burstable=False),
        "large": NeutralSize(vcpu=8, memory_gb=32, memory_below_gb=64, burstable=False),
    }
)

__all__ = ["GB", "SIZES", "NeutralSize"]
