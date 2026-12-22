"""The whole public price list, page by page (plan Z2.6.1, D3, D11; S7, S8).

One attempt within ``LIST_TIMEOUT_S``, nothing kept on the disk. The list counts only when it
is complete: every page gives the same ``total_count`` and the number of different SKUs
reaches it. A product left out would look like a product without a price.
"""

from decimal import Decimal
from time import monotonic
from typing import Final, Protocol

from infra.domain.pricing.scaleway import Offers, data_finding, read_page
from infra.domain.results import Finding

LIST_TIMEOUT_S: Final = 60.0
MAX_PAGES: Final = 20


class PublicPages(Protocol):
    def page(self, number: int, deadline: float) -> bytes | Finding: ...


class ScwPriceList:
    """``PriceList`` from the pages of ``ScwPublicApi``."""

    def __init__(self, pages: PublicPages) -> None:
        self._pages = pages

    def read(self) -> Offers | Finding:
        deadline = monotonic() + LIST_TIMEOUT_S
        total: int | None = None
        seen: set[str] = set()
        offers: dict[str, Decimal] = {}
        for number in range(1, MAX_PAGES + 1):
            raw = self._pages.page(number, deadline)
            if isinstance(raw, Finding):
                return raw
            page = read_page(raw)
            if page is None or not page.skus or page.total != (total or page.total):
                break
            total = page.total
            new = seen.union(page.skus)
            if len(new) != len(seen) + len(page.skus) or len(new) > total:
                break  # a repeated SKU, or more products than the list says it has
            seen = new
            offers.update(page.offers)
            if len(seen) == total:
                return offers
        return data_finding()
