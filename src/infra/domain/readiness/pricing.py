"""Rows of ``cost.target`` from the public price list (plan Z2.6.1, D5-D10).

``price_targets`` serves ``infra readiness price`` and later the scan of an account. A cost is
known only when every quantity and every price of the resource is known (D6), and a known cost
is never zero (S19): only a human writes a zero. ``attributes`` describe one resource and
``dataVolume`` the whole row, so a database is multiplied by ``count`` and a bucket is not;
``basis`` says so (D9). Amounts are rounded up, never down (D10).

The result holds numbers, identifiers of the file and fixed text, nothing else of the list
(S10). ``notes`` say in fixed words what is missing for a resource without a cost.
"""

import datetime as dt
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from decimal import ROUND_UP, Decimal, localcontext
from typing import Final

from infra.domain.pricing import scaleway as p
from infra.domain.readiness import models as m
from infra.domain.readiness import values as v
from infra.domain.yaml_output import dump_yaml

SOURCE_ID: Final = "scaleway-price-list"
_TITLE: Final = "Scaleway public product catalog, list prices"
_REF: Final = "https://api.scaleway.com/product-catalog/v2alpha1/public-catalog/products"
_BASIS: Final = "List price before tax, 730 hours a month"
_BUCKET_WITHOUT: Final = "Not included: traffic, other storage classes, announced price changes."
_DATABASE_WITHOUT: Final = (
    "Not included: backups, traffic, public IP address, announced price changes."
)
ZERO_QUANTITY: Final = (
    "is 0, and infra never gives a cost of zero; when it is right, write the amount by hand, "
    'with origin "manual"'
)
_CENT: Final = Decimal("0.01")
_SMALLEST: Final = Decimal("0.0001")
_TOO_LARGE: Final = Decimal(10) ** 12  # an amount of the format has at most 12 digits
_PRECISION: Final = 60  # every product is exact, whatever the context of the caller


class _Unknown(Exception):
    def __init__(self, reason: v.Reason, *notes: str) -> None:
        super().__init__()
        self.reason: v.Reason = reason
        self.note = "; ".join(notes)


class _TargetSide(m.Model):
    target: m.Rows[m.TargetCost]


class _Fragment(m.Model):
    cost: _TargetSide
    sources: dict[v.Id, m.Source]


@dataclass(frozen=True)
class PricedTargets:
    rows: tuple[m.TargetCost, ...]  # one for each resource, in the order of the ids
    source: m.Source  # the entry SOURCE_ID of ``sources``
    notes: Mapping[str, str]  # by id: why a cost is not known

    def fragment(self) -> _Fragment:
        """The rows and their source in the places they have in a readiness file."""
        side = _TargetSide(target=m.Rows[m.TargetCost](status="assessed", rows=self.rows))
        return _Fragment(cost=side, sources={SOURCE_ID: self.source})

    def yaml(self) -> str:
        text = dump_yaml(self.fragment()).decode("utf-8")
        day = self.source.read.isoformat()  # the format wants a day without quotes
        return text.replace(f'read: "{day}"', f"read: {day}")


def _prices(
    offers: p.Offers, components: Iterable[p.Component], region: str, missing: list[str]
) -> list[Decimal]:
    prices: list[Decimal] = []
    for component in components:
        price = p.monthly_price(offers, component, region)
        if price == "missing":
            missing.append(f"no price of {component.name} for the region in the price list")
        elif price == "zero":
            missing.append(f"the price of {component.name} is zero in the price list")
        else:
            prices.append(price)
    return prices


def _quantity(value: int | None, name: str, missing: list[str]) -> int:
    if not value:
        missing.append(f"{name} is not given" if value is None else f"{name} {ZERO_QUANTITY}")
    return value or 0


def _bucket(item: m.Item, region: str, offers: p.Offers) -> tuple[Decimal, str]:
    missing: list[str] = []
    volume = item.data_volume.size_gb if isinstance(item.data_volume, m.DataVolume) else None
    size = _quantity(volume, "dataVolume.sizeGb", missing)
    prices = _prices(offers, (p.BUCKET_STORAGE,), region, missing)
    if missing:
        raise _Unknown("no_source", *missing)
    whole = f", the total of all {item.count} resources" if item.count > 1 else ""
    what = f"{p.BUCKET_STORAGE.name} of {size} GB{whole}"
    return prices[0] * size, f"{_BASIS}: {what}. {_BUCKET_WITHOUT}"


def _database(item: m.Item, region: str, offers: p.Offers) -> tuple[Decimal, str]:
    has = item.attributes
    if has.high_availability:
        # Neither the price list nor the documentation says whether the disk of the second
        # node is billed too (D8, W6); counted once, the cost could be too low.
        note = "highAvailability is true, and infra does not know the price of the second disk"
        raise _Unknown("pending_decision", note)
    missing: list[str] = []
    if has.high_availability is None:
        missing.append("highAvailability is not given")
    disk = _quantity(has.storage_gb, "storageGb", missing)
    nodes = p.DATABASE_NODES.get(has.size_class or "", ())
    if not nodes:
        given = "is not given" if has.size_class is None else "has no class at the target"
        missing.append(f"sizeClass {given}")
    prices = _prices(offers, (p.DATABASE_DISK, *nodes), region, missing)
    if missing:
        raise _Unknown("no_source", *missing)
    each = f"{item.count} resources, each " if item.count > 1 else ""
    what = f"{each}one node {p.NODE_CLASSES[str(has.size_class)]} and a 5K disk of {disk} GB"
    one = prices[0] * disk + sum(prices[1:])
    return one * item.count, f"{_BASIS}: {what}. {_DATABASE_WITHOUT}"


# The options of the catalogue with a price; any other gives no_tool_support (W1).
PRICED: Final = {"object-storage": _bucket, "managed-postgres": _database}


def _amount(cost: Decimal) -> str:
    """Rounded up: to cents, and a cost below a cent to the smallest amount of the format."""
    return f"{cost.quantize(_CENT if cost >= _CENT else _SMALLEST, ROUND_UP):f}"


def _known(cost: Decimal, basis: str) -> m.Monthly:
    if cost <= 0:  # the last check, for every component there will be (S19)
        raise _Unknown("no_source", "the cost is zero")
    if (amount := _amount(cost)) and Decimal(amount) >= _TOO_LARGE:
        raise _Unknown("no_tool_support", "the cost is larger than an amount of the format")
    return m.Monthly(
        status="known",
        amount=amount,
        currency=p.CURRENCY,
        basis=basis,
        period="month",
        method="list_price",
        origin="tool",
        claim="assessment",
        sources=(SOURCE_ID,),
    )


def _monthly(
    item: m.Item, mapping: m.Mapping | None, default_region: str, offers: p.Offers
) -> m.Monthly:
    if mapping is not None and mapping.target_service is None:
        raise _Unknown("no_equivalent", "the target has no such service")
    if mapping is None or mapping.option is None:
        raise _Unknown("pending_decision", "no option is chosen")
    if (price := PRICED.get(mapping.option)) is None:
        raise _Unknown("no_tool_support", "infra has no price for this option")
    return _known(*price(item, mapping.target_region or default_region, offers))


def price_targets(
    items: Iterable[m.Item],
    mappings: Iterable[m.Mapping],
    default_region: str,
    offers: p.Offers,
    read: dt.date,
) -> PricedTargets:
    """One row for each of ``items``, from prices read on the day ``read``."""
    by_item = {mapping.item: mapping for mapping in mappings}
    rows: list[m.TargetCost] = []
    notes: dict[str, str] = {}
    with localcontext(prec=_PRECISION):
        for item in sorted(items, key=lambda each: each.id):
            monthly: m.Monthly | m.UnknownAmount
            try:
                monthly = _monthly(item, by_item.get(item.id), default_region, offers)
            except _Unknown as unknown:
                monthly = m.UnknownAmount(status="unknown", reason=unknown.reason)
                notes[item.id] = unknown.note
            rows.append(m.TargetCost(item=item.id, monthly=monthly))
    source = m.Source(title=_TITLE, ref=_REF, read=read, via="api")
    return PricedTargets(tuple(rows), source, notes)
