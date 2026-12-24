"""Stages of the EU provider in spec.yaml (plan Z1.2.8c, D8, D9; review r1, condition 3).

- ``eu_tenancy``: the fixture ``valid/scaleway`` checked in memory, its environment ``eu``
  with a section ``aws`` added (both sections at once are valid, e.g. during a migration,
  docs/formats/project.md). The fixture on disk stays as it is.
- ``eu_catalog``: a trial catalogue of the EU provider with a module for every type, and
  the bucket, its list, regions, cost, tags, differences, equivalents and rules of names of
  ``scaleway.yaml`` (plan Z1.3.4b, D6; plan Z1.3.4c, D8), with trial kinds of names for
  postgres and the network. Data of the tests only, never of the package: postgres and the
  network, with their rules of names, come with Z5.9.1.
- ``eu_stage``: the text of a stage of shop.
"""

from collections.abc import Iterator
from functools import cache
from types import MappingProxyType
from typing import Any

from catalog.catalog_data import catalog, data
from infra.adapters.catalog import load_catalogs
from infra.domain.catalog.models import Catalog, Catalogs
from infra.domain.spec.environment import StageFile
from infra.domain.tenancy.check import (
    Tenancy,
    check_accounts,
    check_client,
    check_project,
    check_text,
    tenancy_of,
)
from infra.domain.tenancy.models import Client, Project
from spec.test_names import shown, stage_file, stage_text
from tenancy.tenancy_repo import CLIENT, PROJECT, VALID

ROOT = VALID / "scaleway"
CLIENT_TEXT = (ROOT / CLIENT).read_text(encoding="utf-8")
PROJECT_TEXT = (ROOT / PROJECT).read_text(encoding="utf-8")
EU_PROJECT = "0b000000-0000-4000-8000-000000000001"
EU_ORGANIZATION = "0a000000-0000-4000-8000-000000000001"
EU_ACCOUNT = "111122223333"  # the AWS account of eu, an example of the AWS documentation
_EU_HEAD = "  eu:\n    production: true\n"
BOTH_TEXT = PROJECT_TEXT.replace(
    _EU_HEAD, _EU_HEAD + f'    aws: {{account: "{EU_ACCOUNT}", region: "eu-central-1"}}\n', 1
)
assert BOTH_TEXT != PROJECT_TEXT


def tenancy_of_text(project_text: str = BOTH_TEXT) -> Tenancy:
    """Both files through every rule of tenancy, as ``load_tenancy`` does on a disk; raises
    ``Failed`` with any finding."""
    client = check_client(check_text(CLIENT_TEXT, CLIENT, Client))
    project = check_project(check_text(project_text, PROJECT, Project), "shop")
    return tenancy_of(client, check_accounts(project, {}, {}), "shop")


@cache
def eu_tenancy() -> Tenancy:
    return tenancy_of_text()


def eu_catalog() -> Catalog:
    return catalog(eu_catalog_data())


def eu_catalog_data() -> Any:
    """The data of the catalogue of aws as scaleway (postgres and the network with modules
    ``scaleway/…``) with the bucket, its list, the regions, sources, cost, tags, differences
    and equivalents of scaleway.yaml, and its naming with trial kinds of postgres and the network
    (plan Z1.3.4c, D8; their source is scw-regions, a trial only)."""
    value, eu = data("aws"), data("scaleway")
    value["platform"] = "scaleway"
    value["sources"] = {**value["sources"], **eu["sources"]}
    for key in ("cost", "regions", "tags", "differences", "equivalents", "switches"):
        value[key] = eu[key]
    value["components"]["bucket"] = eu["components"]["bucket"]
    del value["modules"]["aws/s3-bucket"]
    for kind in ("network", "postgres"):
        supported = value["components"][kind]["supported"]
        supported["module"] = supported["module"].replace("aws/", "scaleway/")
    value["modules"] = {
        **{m.replace("aws/", "scaleway/"): allowed for m, allowed in value["modules"].items()},
        "scaleway/bucket": eu["modules"]["scaleway/bucket"],
    }
    value["naming"] = eu["naming"]
    trial = {
        "maxLength": 63,
        "within": "account",
        "reservedPrefixes": [],
        "reservedSuffixes": [],
        "sources": ["scw-regions"],
        "note": None,
    }
    value["naming"]["kinds"].update(
        base=trial, database={**trial, "within": "account-region"}, role=trial
    )
    value["naming"]["components"].update(
        network=["base", "role"], postgres=["base", "database", "role"]
    )
    used = set(named_sources({k: v for k, v in value.items() if k != "sources"}))
    value["sources"] = {k: v for k, v in value["sources"].items() if k in used}
    return value


def named_sources(node: object) -> Iterator[str]:
    """Every source a list ``sources`` below ``node`` names: the catalogue keeps only the
    sources it uses."""
    if isinstance(node, dict):
        for key, child in node.items():
            if key == "sources" and isinstance(child, list):
                yield from child
            else:
                yield from named_sources(child)
    elif isinstance(node, list):
        for child in node:
            yield from named_sources(child)


@cache
def eu_catalogs() -> Catalogs:
    return MappingProxyType({"aws": load_catalogs()["aws"], "scaleway": eu_catalog()})


def eu_stage(stage: str, *components: str, env: str = "eu", region: str = "fr-par") -> str:
    return stage_text(stage, *components, env=env, region=region, cloud="scaleway")


def eu_file(stage: str, *components: str, env: str = "eu", region: str = "fr-par") -> StageFile:
    return stage_file(stage, *components, env=env, region=region, cloud="scaleway")


__all__ = [
    "BOTH_TEXT",
    "EU_ACCOUNT",
    "EU_ORGANIZATION",
    "EU_PROJECT",
    "eu_catalog",
    "eu_catalog_data",
    "eu_catalogs",
    "eu_file",
    "eu_stage",
    "eu_tenancy",
    "named_sources",
    "shown",
    "stage_file",
    "tenancy_of_text",
]
