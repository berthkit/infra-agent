"""Port of the public price list of a target (plan Z2.6.1, D3, D4)."""

from typing import Protocol

from infra.domain.pricing.scaleway import Offers
from infra.domain.results import Finding


class PriceList(Protocol):
    def read(self) -> Offers | Finding:
        """Every price of today that infra uses, or ``PRICING-FETCH-001`` (no answer) or
        ``PRICING-DATA-001`` (an answer that is not the whole list); never a part of it."""
        ...
