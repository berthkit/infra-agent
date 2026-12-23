"""``price_targets`` on the made-up price list (plan Z2.6.1, D5-D10, W1-W6, S10-S12, S18, S19)."""

import datetime as dt
import json
import re
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
from test_readiness_check import data

from infra.adapters.catalog import load_catalogs
from infra.domain.pricing import scaleway as p
from infra.domain.readiness import models as m
from infra.domain.readiness.pricing import (
    PRICED,
    SOURCE_ID,
    PricedTargets,
    _known,
    _Unknown,
    price_targets,
)

RAW = (Path(__file__).parents[1] / "fixtures" / "pricing" / "made-up.json").read_bytes()
DAY = dt.date(2026, 12, 22)
BUCKET, DATABASE = "inv-001", "inv-003"


def offers() -> dict[str, Decimal]:
    page = p.read_page(RAW)
    assert page is not None
    return dict(page.offers)


def report() -> Any:
    """The made-up report with a cost for every resource that infra has a price for."""
    changed = data()
    changed["inventory"]["items"][2]["attributes"]["highAvailability"] = False
    changed["meta"].update(mode="mixed", toolVersion="0.0.0-made-up")
    return changed


def price(changed: Any, prices: Mapping[str, Decimal] | None = None) -> PricedTargets:
    lists = json.loads(json.dumps(changed, default=str))
    items = [m.Item.model_validate(x) for x in lists["inventory"]["items"]]
    mappings = [m.Mapping.model_validate(x) for x in lists["mapping"]]
    result = price_targets(items, mappings, "pl-waw", offers() if prices is None else prices, DAY)
    assert [row.item for row in result.rows] == sorted(item.id for item in items)
    for row in result.rows:  # a known cost is never zero, whatever the test changed
        assert isinstance(row.monthly, m.UnknownAmount) or Decimal(row.monthly.amount) > 0
        assert isinstance(row.monthly, m.UnknownAmount) == (row.item in result.notes)
    return result


def cost(result: PricedTargets, item: str) -> str:
    """The amount, or the reason why there is none."""
    [row] = [row for row in result.rows if row.item == item]
    return row.monthly.reason if isinstance(row.monthly, m.UnknownAmount) else row.monthly.amount


def basis(result: PricedTargets, item: str) -> str:
    [row] = [row for row in result.rows if row.item == item]
    assert isinstance(row.monthly, m.Monthly)
    return row.monthly.basis


def attributes(changed: Any) -> Any:
    return changed["inventory"]["items"][2]["attributes"]


def test_every_resource_has_a_row() -> None:
    result = price(report())
    assert {row.item: cost(result, row.item) for row in result.rows} == {
        "inv-001": "73.00",  # 0.001 * 730 * 100 GB
        "inv-002": "pending_decision",  # no option
        "inv-003": "365.00",  # (0.1 + 0.2 + 0.002 * 100 GB) * 730
        "inv-004": "no_source",  # no class, disk and highAvailability
        "inv-005": "no_tool_support",
        "inv-006": "no_equivalent",
    }
    assert result.notes["inv-004"] == (
        "highAvailability is not given; storageGb is not given; "
        "sizeClass has no class at the target"
    )
    assert basis(result, BUCKET) == (
        "List price before tax, 730 hours a month: Standard Multi-AZ storage of 100 GB. "
        "Not included: traffic, other storage classes, announced price changes."
    )
    assert basis(result, DATABASE) == (
        "List price before tax, 730 hours a month: one node DB-POP2-2C-8G and a 5K disk of "
        "100 GB. Not included: backups, traffic, public IP address, announced price changes."
    )
    assert (result.source.read, result.source.via) == (DAY, "api")


def test_the_rows_stand_in_the_order_of_the_ids() -> None:
    changed = report()
    changed["inventory"]["items"].reverse()
    assert price(changed) == price(report())


def test_only_a_database_is_multiplied_by_the_count() -> None:
    changed = report()
    changed["inventory"]["items"][0].update(count=3, label="bucket-1..3")
    changed["inventory"]["items"][2].update(count=3, label="database-1..3")
    result = price(changed)
    assert (cost(result, BUCKET), cost(result, DATABASE)) == ("73.00", "1095.00")
    assert ": Standard Multi-AZ storage of 100 GB, the total of all 3 resources. " in basis(
        result, BUCKET
    )
    assert ": 3 resources, each one node DB-POP2-2C-8G and a 5K disk of 100 GB. " in basis(
        result, DATABASE
    )


def test_the_region_of_the_mapping_comes_first() -> None:
    changed = report()
    changed["mapping"][2]["targetRegion"] = "it-mil"  # no class there
    result = price(changed)
    assert (cost(result, DATABASE), cost(result, BUCKET)) == ("no_source", "73.00")
    assert result.notes[DATABASE].count("no price of ") == 3
    changed["mapping"][2]["targetRegion"] = "nl-ams"
    assert cost(price(changed), DATABASE) == "365.00"


PARTS = {c.sku: BUCKET for c in (p.BUCKET_STORAGE,)} | {
    c.sku: DATABASE for c in (p.DATABASE_DISK, *p.DATABASE_NODES["small"])
}


@pytest.mark.parametrize("sku", sorted(PARTS))
def test_without_one_price_the_cost_is_unknown_and_not_lower(sku: str) -> None:
    whole = offers()
    gone = {name: value for name, value in whole.items() if not name.startswith(sku)}
    zero = {name: Decimal(0) if name.startswith(sku) else x for name, x in whole.items()}
    for prices, words in ((gone, "no price of "), (zero, "is zero in the price list")):
        result = price(report(), prices)
        assert cost(result, PARTS[sku]) == "no_source" and words in result.notes[PARTS[sku]]
        others = set(PARTS.values()) - {PARTS[sku]}
        assert all(cost(result, other)[0].isdigit() for other in others)


@pytest.mark.parametrize("name", ["storageGb", "sizeClass", "highAvailability"])
def test_a_missing_quantity_gives_no_cost(name: str) -> None:
    changed = report()
    del attributes(changed)[name]
    result = price(changed)
    assert (cost(result, DATABASE), result.notes[DATABASE]) == ("no_source", f"{name} is not given")


def test_a_bucket_without_a_volume_and_a_volume_of_zero() -> None:
    changed = report()
    volume = changed["inventory"]["items"][0]["dataVolume"]
    volume["sizeGb"] = attributes(changed)["storageGb"] = 0
    result = price(changed)
    for item, name in ((BUCKET, "dataVolume.sizeGb"), (DATABASE, "storageGb")):
        assert cost(result, item) == "no_source"
        assert result.notes[item] == (
            f"{name} is 0, and infra never gives a cost of zero; when it is right, write the "
            'amount by hand, with origin "manual"'
        )
    changed["inventory"]["items"][0]["dataVolume"] = {
        "status": "not_assessed",
        "reason": "no_access",
    }
    result = price(changed)
    assert cost(result, BUCKET) == "no_source"
    assert result.notes[BUCKET] == "dataVolume.sizeGb is not given"


def test_high_availability_waits_for_an_answer() -> None:
    result = price(data())
    assert cost(result, DATABASE) == "pending_decision"
    assert "second disk" in result.notes[DATABASE]


@pytest.mark.parametrize("option", ["vpc", "serverless-sql", "not-in-the-catalogue"])
def test_an_option_without_a_price_list(option: str) -> None:
    changed = report()
    changed["mapping"][0]["option"] = option
    assert cost(price(changed), BUCKET) == "no_tool_support"


def test_the_priced_options_are_in_the_catalogue() -> None:
    # The report itself does not read the catalogue (test_readiness_boundary.py).
    listed = {o.id for e in load_catalogs()["scaleway"].equivalents.values() for o in e.options}
    assert set(PRICED) <= listed


@pytest.mark.parametrize(
    ("hourly", "gb", "amount"),
    [
        # One GB for a month is 730 times the price: the cost just above and at a whole cent.
        ("0.01", 1, "7.30"),
        ("0.010000001", 1, "7.31"),
        ("0.010000001", 10, "73.01"),
        ("0.000013699", 1, "0.02"),  # 0.01000027
        # Below a cent four places: 0.00730 and just above, then the smallest amount.
        ("0.00001", 1, "0.0073"),
        ("0.000010001", 1, "0.0074"),
        ("0.000000001", 1, "0.0001"),
    ],
)
def test_an_amount_is_never_rounded_down(hourly: str, gb: int, amount: str) -> None:
    changed = report()
    changed["inventory"]["items"][0]["dataVolume"]["sizeGb"] = gb
    prices = {sku: Decimal(hourly) for sku in offers()}
    assert cost(price(changed, prices), BUCKET) == amount


def test_the_last_check_refuses_a_cost_of_zero() -> None:
    # Today the checks of the price and the quantity come first; a new component may miss them.
    with pytest.raises(_Unknown) as unknown:
        _known(Decimal(0), "Made-up")
    assert unknown.value.reason == "no_source"


def test_a_cost_too_large_for_the_format_is_unknown() -> None:
    changed = report()
    changed["inventory"]["items"][2].update(count=1_000_000, label="database-1..1000000")
    attributes(changed)["storageGb"] = 1_000_000_000
    result = price(changed)
    assert cost(result, DATABASE) == "no_tool_support"
    assert "larger than an amount" in result.notes[DATABASE]
    # The longest text, and a sum whose last digits count: (146730 + 0.02190146) * 1000000.
    prices = {sku: x / 10**4 + Decimal("0.000000001") for sku, x in offers().items()}
    result = price(changed, prices)
    assert cost(result, DATABASE) == "146730" + "021901.46"  # two texts: no run of 12 digits
    assert "1000000 resources, each one node" in result.yaml()


def test_the_yaml_is_a_part_of_the_file() -> None:
    result = price(report())
    text = result.yaml()
    assert text == price(report()).yaml() and "\r" not in text
    assert text.startswith('cost:\n  target:\n    status: "assessed"\n    rows:\n')
    assert text.endswith(
        f"sources:\n  {json.dumps(SOURCE_ID)}:\n"
        '    title: "Scaleway public product catalog, list prices"\n'
        '    ref: "https://api.scaleway.com/product-catalog/v2alpha1/public-catalog/products"\n'
        '    read: 2026-12-22\n    via: "api"\n'
    )
    assert re.findall(r'item: "([^"]+)"', text) == [f"inv-00{n}" for n in range(1, 7)]
