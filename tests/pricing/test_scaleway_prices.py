"""The reader of the public price list and its components (plan Z2.6.1, D5, S6, S7)."""

import json
from collections.abc import Callable
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from infra.domain.catalog.sizes import SIZES
from infra.domain.pricing import scaleway as p

RAW = (Path(__file__).parents[1] / "fixtures" / "pricing" / "made-up.json").read_bytes()
BUCKET = "/storage/obj/usage-new-gen-bucket-standard/pl-waw"


def page(change: Callable[[dict[str, Any]], object]) -> p.Page | None:
    """The page after ``change`` of the product of the bucket."""
    document = json.loads(RAW)
    [product] = [x for x in document["products"] if x["sku"] == BUCKET]
    change(product)
    return p.read_page(json.dumps(document).encode())


def test_the_made_up_list_has_every_component() -> None:
    found = p.read_page(RAW)
    assert found is not None and found.total == len(found.skus) == len(set(found.skus)) == 50
    assert set(found.skus) - set(found.offers) == {"/made-up/not-priced"}
    for component in p.COMPONENTS:
        for region in component.places:
            price = p.monthly_price(found.offers, component, region)
            assert isinstance(price, Decimal) and price > 0, (component.name, region)
    # 0.001 for one hour is 0.73 for 730 hours: the month is a number of this test, too.
    assert p.monthly_price(found.offers, p.BUCKET_STORAGE, "pl-waw") == Decimal("0.73")
    assert p.monthly_price(found.offers, p.BUCKET_STORAGE, "eu-west-1") == "missing"
    assert p.monthly_price(found.offers, p.DATABASE_DISK, "it-mil") == "missing"


def test_the_classes_are_the_sizes_of_the_catalogue() -> None:
    named = {size: f"DB-POP2-{n.vcpu}C-{n.memory_gb}G" for size, n in SIZES.items()}
    assert named == p.NODE_CLASSES


NO_PRICE: dict[str, Callable[[dict[str, Any]], object]] = {
    "no-price": lambda x: x.pop("price"),
    "null-price": lambda x: x.update(price=None),
    "no-unit": lambda x: x.pop("unit_of_measure"),
    "no-nanos": lambda x: x["price"]["retail_price"].pop("nanos"),
    "currency": lambda x: x["price"]["retail_price"].update(currency_code="USD"),
    "unit": lambda x: x["unit_of_measure"].update(unit="hour"),
    "size": lambda x: x["unit_of_measure"].update(size=1000),
    "retired": lambda x: x.update(status="retired"),
    "no-status": lambda x: x.pop("status"),
    "period-in-price": lambda x: x["price"].update(period="month"),
    "period-in-money": lambda x: x["price"]["retail_price"].update(period="month"),
    "period-in-unit": lambda x: x["unit_of_measure"].update(period="month"),
    "other-sku": lambda x: x.update(sku=BUCKET + "/x"),
    "other-case": lambda x: x.update(sku=BUCKET.upper()),
}


@pytest.mark.parametrize("case", sorted(NO_PRICE))
def test_a_product_that_does_not_fit_has_no_price(case: str) -> None:
    found = page(NO_PRICE[case])
    assert found is not None and BUCKET not in found.offers
    assert p.monthly_price(found.offers, p.BUCKET_STORAGE, "pl-waw") == "missing"
    assert p.monthly_price(found.offers, p.BUCKET_STORAGE, "fr-par") == Decimal("0.73")


def test_an_unknown_field_of_the_product_itself_is_no_reason() -> None:
    found = page(lambda x: x.update(badges=[], environment={"co2": 1.5}))
    assert found is not None and BUCKET in found.offers


def test_a_price_of_zero_is_told_apart_and_zones_must_agree() -> None:
    found = page(lambda x: x["price"]["retail_price"].update(nanos=0))
    assert found is not None
    assert p.monthly_price(found.offers, p.BUCKET_STORAGE, "pl-waw") == "zero"
    disk = "/storage/rdb/storage/sbs_5k/pl-waw"
    assert p.monthly_price(found.offers, p.DATABASE_DISK, "pl-waw") == Decimal("1.46")
    for other in ({disk + "2": Decimal(1)}, {disk + "2": Decimal(0)}):
        offers = {**found.offers, **other}
        assert p.monthly_price(offers, p.DATABASE_DISK, "pl-waw") == "missing"
    fewer = {sku: price for sku, price in found.offers.items() if sku != disk + "3"}
    assert p.monthly_price(fewer, p.DATABASE_DISK, "pl-waw") == "missing"


@pytest.mark.parametrize("value", [-1, 10**9, 1.0, 1.5, True, "1", None])
def test_nanos_that_are_no_whole_number_make_the_list_unreadable(value: object) -> None:
    assert page(lambda x: x["price"]["retail_price"].update(nanos=value)) is None


@pytest.mark.parametrize("value", [-1, p.MAX_UNITS + 1, 1.0, True, 10**400])
def test_units_and_sizes_have_the_same_rule(value: object) -> None:
    assert page(lambda x: x["price"]["retail_price"].update(units=value)) is None
    assert page(lambda x: x["unit_of_measure"].update(size=value)) is None


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"[]",
        b"\xef\xbb\xbf" + RAW,
        b"\xff",
        b'{"total_count": 0}',
        b'{"total_count": 0, "products": {}}',
        b'{"total_count": 1, "products": [1]}',
        b'{"total_count": 1, "products": [{"sku": 1}]}',
        b'{"total_count": true, "products": []}',
        b'{"total_count": -1, "products": []}',
        b'{"total_count": 0, "total_count": 0, "products": []}',
        b'{"total_count": NaN, "products": []}',
        b'{"total_count": 0, "products": [], "x": Infinity}',
        b'{"total_count": ' + b"9" * 5000 + b', "products": []}',
        b'{"total_count": 0, "products": [], "x": ' + b"[" * 100_000,
        RAW[:-20],
    ],
)
def test_what_is_not_a_page_is_none(raw: bytes) -> None:
    assert p.read_page(raw) is None
