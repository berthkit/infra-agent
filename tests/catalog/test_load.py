"""The catalogues in the installed package (plan Z1.3.4, D1, D15; review r1, conditions 7, 13).

These tests run in the image too, on the installed wheel without ``src/`` (ci.yml, job
image), so they prove that the YAML files ship in the wheel.
"""

import io
from collections.abc import Callable
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from ruamel.yaml import YAML

from catalog.catalog_data import data, postgres_fields, text
from infra.adapters.catalog import (
    catalog_dir,
    catalog_file_names,
    catalog_from_text,
    load_catalogs,
)
from infra.domain.catalog.models import PLATFORMS, FieldValues, ModuleSupport

SRC_CATALOG = Path(__file__).resolve().parents[2] / "src" / "infra" / "catalog"


def _dump(value: object) -> str:
    out = io.StringIO()
    YAML(typ="safe", pure=True).dump(value, out)
    return out.getvalue()


def test_every_platform_has_its_catalogue() -> None:
    catalogs = load_catalogs()
    assert list(catalogs) == list(PLATFORMS) == ["aws", "scaleway"]
    assert all(catalogs[platform].platform == platform for platform in PLATFORMS)


def test_the_files_are_exactly_one_per_platform() -> None:
    """Condition 7: a missing or an extra file is an error of load_catalogs."""
    assert catalog_file_names() == sorted(f"{platform}.yaml" for platform in PLATFORMS)


def test_the_catalogue_directory_holds_no_code() -> None:
    """D1: data without __init__.py, so the layer contract does not see a module."""
    names = [entry.name for entry in catalog_dir().iterdir()]
    assert [name for name in names if name.endswith((".py", ".pyc"))] == []
    if SRC_CATALOG.is_dir():  # not in the image's test stage, which has no src/
        assert sorted(path.name for path in SRC_CATALOG.iterdir()) == catalog_file_names()


def test_the_result_is_loaded_once_and_read_only() -> None:
    catalogs = load_catalogs()
    assert load_catalogs() is catalogs
    assert isinstance(catalogs, MappingProxyType)
    with pytest.raises(TypeError):
        catalogs["gcp"] = catalogs["aws"]  # type: ignore[index]


def test_a_file_of_another_platform_is_an_error() -> None:
    with pytest.raises(ValueError, match="the file of scaleway holds the catalogue of aws"):
        catalog_from_text("scaleway", text("aws"))


def _drop_storage(value: Any) -> None:
    del postgres_fields(value)["storageGb"]
    del value["sources"]["rds-storage"]  # used by storageGb only


def _misspell_storage(value: Any) -> None:
    fields = postgres_fields(value)
    fields["storageGB"] = fields.pop("storageGb")


def _range_on_a_text(value: Any) -> None:
    fields = postgres_fields(value)
    fields["version"] = {
        "kind": "range",
        "min": 15,
        "max": 17,
        "unit": "days",
        "sources": ["rds-pg-calendar"],
        "note": None,
    }


def _egress_values(*values: str) -> Callable[[Any], None]:
    def edit(value: Any) -> None:
        fields = value["components"]["network"]["supported"]["fields"]
        fields["egress"] = {
            "kind": "values",
            "values": list(values),
            "sources": ["nat-pricing"],
            "note": None,
        }

    return edit


def _values_on_a_number(value: Any) -> None:
    postgres_fields(value)["storageGb"] = {
        "kind": "values",
        "values": ["20"],
        "sources": ["rds-storage"],
        "note": None,
    }


@pytest.mark.parametrize(
    ("edit", "problem"),
    [
        (_drop_storage, "aws postgres: no assessment of storageGb"),
        (_misspell_storage, "aws postgres: storageGB is not a field of the type"),
        (_range_on_a_text, "aws postgres version: a range assesses whole numbers only"),
        (
            _egress_values("none", "gateway"),
            "aws network egress: values of an enumeration must be values of the enumeration",
        ),
        (_values_on_a_number, "aws postgres storageGb: values assess texts and enumerations only"),
    ],
    ids=["no assessment", "misspelt", "range on a text", "values outside", "values on a number"],
)
def test_a_catalogue_that_does_not_match_the_spec_fails_the_load(
    edit: Callable[[Any], None], problem: str
) -> None:
    """D15, condition 13: catalog_problems runs on load; the message has infra's data only."""
    value = data()
    edit(value)
    with pytest.raises(ValueError, match=r"the catalogue does not match spec\.yaml") as caught:
        catalog_from_text("aws", _dump(value))
    assert problem in str(caught.value)


def test_the_packaged_text_loads_through_the_adapter() -> None:
    assert catalog_from_text("aws", _dump(data())).platform == "aws"


def test_values_within_the_enumeration_load() -> None:
    """The miss next to "values outside": a subset of the enumeration fits its field."""
    value = data()
    _egress_values("none")(value)
    loaded = catalog_from_text("aws", _dump(value))
    supported = loaded.components["network"].supported
    assert isinstance(supported, ModuleSupport)
    egress = supported.fields["egress"]
    assert isinstance(egress, FieldValues)
    assert egress.values == ("none",)
