"""The packaged blueprints, for tests (plan Z1.3.10e; the pattern of catalog_data.py).

Read through the adapter of the package (``infra.adapters.blueprints``, plan Z1.3.10c, D6): the
suite runs in the image on the wheel without ``src/`` too, so these reads prove the files ship
and the adapter finds them there (research F24, F27).
"""

import copy
from typing import Any

from ruamel.yaml import YAML

from infra.adapters.blueprints import blueprint_dir, load_blueprints
from infra.adapters.catalog import load_catalogs
from infra.domain.blueprints.models import Blueprint, ParamValue
from infra.domain.catalog.models import Catalogs


def _file(name: str, file: str) -> str:
    return blueprint_dir().joinpath(name, file).read_text(encoding="utf-8")


def text(name: str = "data") -> str:
    return _file(name, "blueprint.yaml")


def readme(name: str = "data") -> str:
    return _file(name, "README.md")


def commands(name: str) -> list[str]:
    """The commands a client copies from the README of a blueprint."""
    return [x for x in readme(name).splitlines() if x.startswith("infra ")]


_DATA = YAML(typ="safe", pure=True).load(text())
DATA = load_blueprints()["data"]
CATALOGS: Catalogs = load_catalogs()
# The required parameters of data with valid values on aws; cloud has no default (P3).
REQUIRED: dict[str, ParamValue] = {
    "cloud": "aws",
    "region": "eu-central-1",
    "owner": "team-data",
    "dataClass": "internal",
}


def data() -> Any:
    """A fresh copy of the parsed file of data, free to edit."""
    return copy.deepcopy(_DATA)


def with_field(name: str, *path: str | int, **more: object) -> Any:
    """data with one more parameter of the kind field, at a path in its stage of data."""
    value = data()
    value["parameters"].append({"name": name, "kind": "field", **more})
    node = value["stages"][1]["components"]
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = {"param": name}
    return value


def with_days() -> Any:
    """data with a required number of days after which previous versions are deleted."""
    return with_field("days", 1, "lifecycle", "noncurrentExpireAfterDays")


def blueprint(value: Any) -> Blueprint:
    return Blueprint.model_validate(value)


def values(**changes: ParamValue) -> dict[str, ParamValue]:
    return {**REQUIRED, **changes}
