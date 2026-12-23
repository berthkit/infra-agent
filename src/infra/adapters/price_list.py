"""The one door from ``cli/`` to the public price list of Scaleway (plan Z2.6.1, D2, S4).

``infra readiness price`` is a local command: it has no account, no token and no guard. The scan
of ``cli/`` lets only ``cli/cloud.py`` import ``infra.adapters.scaleway``, which holds the
clients with a secret, so the client without one is composed here. This module names nothing
else of that package, and only that command imports it; tests/app/test_guard_boundary.py holds
both sides.
"""

from infra.adapters.scaleway.http import ScwPublicApi
from infra.adapters.scaleway.price_list import ScwPriceList
from infra.ports.price_list import PriceList


def public_price_list() -> PriceList:
    return ScwPriceList(ScwPublicApi())


__all__ = ["public_price_list"]
