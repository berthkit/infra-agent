"""The public price list of Scaleway: a strict reader and the priced components (plan Z2.6.1, D5).

The API is ``v2alpha1`` and gives no period of a price, so a component is a constant here: its
exact SKU, unit, size, period and status. Whatever does not fit gives no price; a price is
never guessed. An SKU is compared as a whole, so a component has one product or none, and a
repeated SKU makes the list unreadable (S7). A new component is checked by hand against the
provider's pricing page, above all its period.

Nothing of the answer leaves this module but numbers and SKUs of the table (S10).
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from itertools import chain
from types import MappingProxyType
from typing import Any, Final, Literal, NoReturn

from infra.domain.results import Finding

CURRENCY: Final = "EUR"
AVAILABLE: Final = "general_availability"
# The provider's own month: its pages multiply a price of one hour by this number.
HOURS_PER_MONTH: Final = 730
MAX_UNITS: Final = 1_000_000
_NANOS: Final = 10**9


def _zones(*regions: str) -> Mapping[str, tuple[str, ...]]:
    return MappingProxyType({r: (f"{r}1", f"{r}2", f"{r}3") for r in regions})


# A region of the file is only a key of these maps (S7).
_BUCKET_REGIONS: Final = MappingProxyType(
    {r: (r,) for r in ("fr-par", "it-mil", "nl-ams", "pl-waw")}
)
_DATABASE_ZONES: Final = _zones("fr-par", "nl-ams", "pl-waw")
_DATABASE_REGIONS: Final = MappingProxyType({r: (r,) for r in _DATABASE_ZONES})


@dataclass(frozen=True)
class Component:
    """One line of the provider's bill. ``places`` gives the last part of the SKU for each
    region; with several (zones), all of them must have the same price."""

    name: str
    sku: str
    unit: Literal["gigabyte", "hour"]
    places: Mapping[str, tuple[str, ...]]
    size: int = 1
    hours: int = HOURS_PER_MONTH  # how many periods of the price one month has


BUCKET_STORAGE: Final = Component(
    "Standard Multi-AZ storage",
    "/storage/obj/usage-new-gen-bucket-standard/",
    "gigabyte",
    _BUCKET_REGIONS,
)
DATABASE_DISK: Final = Component(
    "5K disk", "/storage/rdb/storage/sbs_5k/", "gigabyte", _DATABASE_ZONES
)


def _node(node_class: str) -> tuple[Component, Component]:
    """The price of a main node has two parts, and the provider's page shows their sum."""
    low = node_class.lower()
    return (
        Component(
            f"{node_class} instance", f"/storage/rdb/instance/{low}/", "hour", _DATABASE_REGIONS
        ),
        Component(f"{node_class} node", f"/storage/rdb/node/{low}/", "hour", _DATABASE_ZONES),
    )


# The class of each neutral size (D7); a test compares them with the sizes of the catalogue.
NODE_CLASSES: Final[Mapping[str, str]] = MappingProxyType(
    {"small": "DB-POP2-2C-8G", "medium": "DB-POP2-4C-16G", "large": "DB-POP2-8C-32G"}
)
DATABASE_NODES: Final = MappingProxyType({s: _node(c) for s, c in NODE_CLASSES.items()})

COMPONENTS: Final = (BUCKET_STORAGE, DATABASE_DISK, *chain(*DATABASE_NODES.values()))
_BY_SKU: Final = MappingProxyType(
    {c.sku + place: c for c in COMPONENTS for places in c.places.values() for place in places}
)

# The price of one unit for one period, by SKU. Only products that fit their component; a zero
# of the list stays a zero here, so that the user learns the reason.
type Offers = Mapping[str, Decimal]


@dataclass(frozen=True)
class Page:
    total: int
    skus: tuple[str, ...]  # of every product, also of those that infra does not price
    offers: Offers


class _UnreadableError(ValueError):
    pass


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise _UnreadableError
    return found


def _constant(_: str) -> NoReturn:  # NaN, Infinity
    raise _UnreadableError


def _whole(value: object, most: int) -> int:
    if type(value) is not int or not 0 <= value <= most:  # a bool is no number here
        raise _UnreadableError
    return value


def _price(product: Mapping[str, Any], component: Component) -> Decimal | None:
    """None for a product that does not fit. A field that infra does not know, for example a
    period, may change what the price means, so it gives no price either (S6)."""
    price, unit = product.get("price"), product.get("unit_of_measure")
    money = price.get("retail_price") if isinstance(price, dict) else None
    if not isinstance(price, dict) or not isinstance(money, dict) or not isinstance(unit, dict):
        return None
    if money.keys() != {"currency_code", "units", "nanos"}:
        return None
    amount = (
        _whole(money["units"], MAX_UNITS) + Decimal(_whole(money["nanos"], _NANOS - 1)) / _NANOS
    )
    fits = (
        product.get("status") == AVAILABLE
        and price.keys() == {"retail_price"}
        and money["currency_code"] == CURRENCY
        and unit.keys() == {"unit", "size"}
        and unit["unit"] == component.unit
        and _whole(unit["size"], MAX_UNITS) == component.size
    )
    return amount if fits else None


def read_page(raw: bytes) -> Page | None:
    """One page of the list, or None when it is not one."""
    try:
        document = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_constant
        )
        if not isinstance(document, dict) or not isinstance(document.get("products"), list):
            return None
        skus: list[str] = []
        offers: dict[str, Decimal] = {}
        for product in document["products"]:
            sku = product.get("sku") if isinstance(product, dict) else None
            if not isinstance(sku, str) or not sku:
                return None
            skus.append(sku)
            if (component := _BY_SKU.get(sku)) is not None:
                price = _price(product, component)
                if price is not None:
                    offers[sku] = price
        return Page(_whole(document.get("total_count"), MAX_UNITS), tuple(skus), offers)
    except ValueError, RecursionError:  # also bad UTF-8, bad JSON and a too long number
        return None


def monthly_price(
    offers: Offers, component: Component, region: str
) -> Decimal | Literal["missing", "zero"]:
    """The price of one unit for a month in ``region``; never zero."""
    prices = {offers.get(component.sku + place) for place in component.places.get(region, ())}
    price = prices.pop() if len(prices) == 1 else None
    if price is None:  # no such region, a product that does not fit, or zones that differ
        return "missing"
    return price * component.hours if price > 0 else "zero"


def fetch_finding() -> Finding:
    message = (
        "The public price list of Scaleway gave no answer. Check the network and run the command "
        "again, or write the costs by hand."
    )
    return Finding(source="pricing", severity="error", code="PRICING-FETCH-001", message=message)


def data_finding() -> Finding:
    message = (
        "The public price list of Scaleway is not complete or not in the form that infra reads. "
        "Run the command again; if it repeats, update infra, or write the costs by hand."
    )
    return Finding(source="pricing", severity="error", code="PRICING-DATA-001", message=message)
