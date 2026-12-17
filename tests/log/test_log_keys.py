"""Keys of the decision log (plan Z1.11.7a, P6)."""

import pytest

from infra.domain.log.keys import ChainRef, object_key, parse_object_key

PROD = ChainRef("acme", "shop", "prod", "data")
BOOT = ChainRef("acme", "shop", None, "bootstrap")
BOOT_ENV = ChainRef("acme", "shop", "prod", "bootstrap-prod")


def test_object_keys_of_both_forms() -> None:
    assert object_key(PROD, 1) == "acme/shop/prod/data/00000001.json"
    assert object_key(BOOT, 12) == "acme/shop/_bootstrap/00000012.json"
    assert object_key(BOOT_ENV, 99_999_999) == "acme/shop/prod/bootstrap-prod/99999999.json"


@pytest.mark.parametrize("seq", [0, 100_000_000, -1, True])
def test_seq_out_of_range_is_rejected(seq: int) -> None:
    with pytest.raises(ValueError, match="seq"):
        object_key(PROD, seq)


@pytest.mark.parametrize("chain", [PROD, BOOT, BOOT_ENV])
def test_parse_reverses_object_key(chain: ChainRef) -> None:
    assert parse_object_key("acme", "shop", object_key(chain, 7)) == (chain, 7)


@pytest.mark.parametrize(
    "key",
    [
        "acme/shop/prod/data/1.json",
        "acme/shop/prod/data/+0000001.json",
        "acme/shop/prod/data/00000000.json",
        "acme/shop/prod/data/00000001.json.bak",
        "acme/shop/prod/data/00000001.JSON",
        "acme/shop/prod/data/x/00000001.json",
        "acme/shop/prod/00000001.json",
        "acme/shop/prod/bootstrap/00000001.json",
        "acme/shop/_bootstrap/x/00000001.json",
        "acme/shop/Prod/data/00000001.json",
        "acme/shop/project/data/00000001.json",
        "other/shop/prod/data/00000001.json",
        "acme/other/prod/data/00000001.json",
        "acme/shop/notes.txt",
        "acme/shopx/prod/data/00000001.json",
    ],
)
def test_foreign_names_are_not_entries(key: str) -> None:
    assert parse_object_key("acme", "shop", key) is None


@pytest.mark.parametrize(
    ("environment", "stage"),
    [(None, "data"), ("prod", "bootstrap"), ("--", "data"), ("prod", "a")],
)
def test_chain_ref_rejects_parts_that_name_no_stage(environment: str | None, stage: str) -> None:
    with pytest.raises(ValueError):
        ChainRef("acme", "shop", environment, stage)


def test_chain_ref_rejects_a_bad_client() -> None:
    with pytest.raises(ValueError, match="client"):
        ChainRef("ACME", "shop", "prod", "data")
