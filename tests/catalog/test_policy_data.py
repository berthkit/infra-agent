"""The one document of the lists of types for the policies (plan Z1.3.3b, D7; review r1,
condition 6).

A golden of the exact bytes for the packaged catalogues, the content written on its own
(``AWS_ALLOWED``), and the same bytes whatever the order of keys in YAML or of platforms.
"""

import json
import os
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from catalog.catalog_data import AWS_ALLOWED, SCALEWAY_BUCKET_ALLOWED, catalog, data
from infra.adapters.catalog import load_catalogs
from infra.domain.catalog.models import Catalogs
from infra.domain.catalog.policy_data import POLICY_DATA_KEY, policy_data, types_with_data
from infra.domain.serialization import dumps_json

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "catalog-policy-data.json"


def _text(catalogs: Catalogs) -> str:
    return dumps_json(policy_data(catalogs))


def test_the_document_matches_the_golden() -> None:
    actual = _text(load_catalogs())
    if os.environ.get("INFRA_UPDATE_GOLDEN") == "1":
        GOLDEN.write_text(actual, encoding="utf-8", newline="\n")
        pytest.fail("Golden rewritten; review the diff, then run without INFRA_UPDATE_GOLDEN.")
    # Bytes, not text: LF only and one newline at the end (invariant 11).
    assert GOLDEN.read_bytes() == actual.encode("utf-8"), (
        "The document for the policies changed: it is the contract with infra-policies "
        "(docs/catalog.md). If intended, run with INFRA_UPDATE_GOLDEN=1 and review the diff."
    )
    assert b"\r" not in GOLDEN.read_bytes()
    assert actual.endswith("}\n")
    assert not actual.endswith("\n\n")


def test_the_content_of_the_document() -> None:
    """One key at the top, the stage file of ADR-045 and the lists without sources or note."""
    document = json.loads(_text(load_catalogs()))
    assert document == {
        POLICY_DATA_KEY: {
            "apiVersion": "infra/v0",
            "stage": {"managed": [], "data": ["terraform_remote_state"], "ephemeral": []},
            "modules": {**AWS_ALLOWED, "scaleway/bucket": SCALEWAY_BUCKET_ALLOWED},
            "typesWithData": TYPES_WITH_DATA,
        }
    }
    assert POLICY_DATA_KEY == "infra_catalog"


# Plan Z1.8.1, D6, D7 (WA-4): the sum of withData of every module, for stateful-protection.
TYPES_WITH_DATA = ["aws_db_instance", "aws_kms_key", "aws_s3_bucket", "scaleway_object_bucket"]


def test_the_types_with_data_are_one_sorted_sum() -> None:
    """D6: one list of every module of every catalogue, sorted, each type once."""
    assert types_with_data(load_catalogs()) == tuple(TYPES_WITH_DATA)
    value = data()
    node = value["modules"]["aws/rds-postgres"]
    node["managed"] = sorted([*node["managed"], "aws_s3_bucket"])
    node["withData"] = sorted([*node["withData"], "aws_s3_bucket"])
    twice = MappingProxyType({"scaleway": load_catalogs()["scaleway"], "aws": catalog(value)})
    assert types_with_data(twice) == tuple(TYPES_WITH_DATA)
    assert types_with_data(MappingProxyType({})) == ()


def _reordered(value: Any) -> Any:
    """The same catalogue with every mapping of the file in reverse order."""
    if isinstance(value, dict):
        return {key: _reordered(value[key]) for key in reversed(list(value))}
    if isinstance(value, list):
        return [_reordered(item) for item in value]
    return value


def test_the_document_does_not_depend_on_any_order() -> None:
    """Condition 6: the order of keys in YAML and of platforms in Catalogs changes nothing."""
    aws, scaleway = catalog(_reordered(data())), catalog(_reordered(data("scaleway")))
    assert list(aws.modules) != list(load_catalogs()["aws"].modules)
    reversed_platforms = MappingProxyType({"scaleway": scaleway, "aws": aws})
    assert _text(reversed_platforms) == _text(load_catalogs())


def test_a_module_in_two_catalogues_is_an_error() -> None:
    aws = load_catalogs()["aws"]
    with pytest.raises(ValueError, match="the module aws/rds-postgres is listed by two"):
        policy_data(MappingProxyType({"aws": aws, "copy": aws}))


def test_no_catalogue_gives_the_stage_list_only() -> None:
    document = policy_data(MappingProxyType({}))
    assert document == {
        POLICY_DATA_KEY: {
            "apiVersion": "infra/v0",
            "stage": {"managed": [], "data": ["terraform_remote_state"], "ephemeral": []},
            "modules": {},
            "typesWithData": [],
        }
    }
