"""certifi is a runtime dependency used only by the Scaleway HTTPS client (plan Z1.2.5h, D3;
W-R9, W-V2).

The import-linter contract ``certifi-scaleway-http-only`` holds the boundary; this test checks
the same on grimp's graph of the whole package, and that the graph is not empty there: the
client itself imports certifi. ``import certifi`` would pass without the runtime dependency,
because ``requests`` of the dev group brings it (FA6), so the dependency is read from
``pyproject.toml``.
"""

import tomllib
from pathlib import Path

import grimp
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[1]
CLIENT = "infra.adapters.scaleway.http"


def test_only_the_scaleway_http_client_imports_certifi() -> None:
    graph = grimp.build_graph("infra", include_external_packages=True, cache_dir=None)
    importers = sorted(
        module
        for module in graph.find_modules_that_directly_import("certifi")
        if module == "infra" or module.startswith("infra.")
    )
    assert importers == [CLIENT]


def test_certifi_is_a_runtime_dependency() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    requirements = {Requirement(text).name: Requirement(text) for text in project["dependencies"]}
    certifi = requirements["certifi"]
    assert certifi.marker is None
    assert str(certifi.specifier) == ">=2026.11.20"
