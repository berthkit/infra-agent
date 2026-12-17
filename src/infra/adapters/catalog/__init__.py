"""The catalogues shipped in the package: ``src/infra/catalog/<platform>.yaml`` (plan Z1.3.4).

D1: the files are data of the package, in a directory without ``__init__.py`` (like the
planned ``src/infra/blueprints/``), read through ``importlib.resources`` so a wheel finds
them too. There is no flag, variable or path of a client repository that replaces them.
D15: a broken file (YAML, model, a file named after another platform, a catalogue that
does not match the models of spec.yaml) is a bug of infra: ``ValueError``, exit code 1,
never a finding in a client's spec. The packaged files are immutable, so the result is
loaded once.
"""

from functools import cache
from importlib import resources
from importlib.resources.abc import Traversable
from types import MappingProxyType

from infra.domain.catalog.models import PLATFORMS, Catalog, Catalogs
from infra.domain.catalog.parse import parse_catalog
from infra.domain.spec.platform import catalog_problems

CATALOG_DIR = "catalog"
SUFFIX = ".yaml"


def catalog_dir() -> Traversable:
    """The directory of the catalogue files in the installed package."""
    return resources.files("infra").joinpath(CATALOG_DIR)


def catalog_file_names() -> list[str]:
    """The names of the files in the directory, sorted: one ``<platform>.yaml`` each."""
    return sorted(entry.name for entry in catalog_dir().iterdir() if entry.is_file())


def catalog_from_text(platform: str, text: str) -> Catalog:
    """The catalogue of ``platform`` from its file's text; ``ValueError`` when it is broken."""
    catalog = parse_catalog(text)
    if catalog.platform != platform:
        msg = f"the file of {platform} holds the catalogue of {catalog.platform}"
        raise ValueError(msg)
    problems = catalog_problems(catalog)
    if problems:
        msg = "the catalogue does not match spec.yaml: " + "; ".join(problems)
        raise ValueError(msg)
    return catalog


@cache
def load_catalogs() -> Catalogs:
    """Every catalogue of the package by platform; ``ValueError`` for a broken or missing
    file and for a file of no platform (review r1 of the plan, condition 7)."""
    names = catalog_file_names()
    expected = sorted(platform + SUFFIX for platform in PLATFORMS)
    if names != expected:
        msg = f"the catalogue files must be exactly {', '.join(expected)}"
        raise ValueError(msg)
    directory = catalog_dir()
    return MappingProxyType(
        {
            platform: catalog_from_text(
                platform, directory.joinpath(platform + SUFFIX).read_text(encoding="utf-8")
            )
            for platform in PLATFORMS
        }
    )


__all__ = [
    "CATALOG_DIR",
    "catalog_dir",
    "catalog_file_names",
    "catalog_from_text",
    "load_catalogs",
]
