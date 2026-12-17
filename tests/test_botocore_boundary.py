"""botocore only in the guard's subprocess, without a list of modules (plan Z1.2.4, D15; B43, W3).

The import-linter contract ``botocore-worker-only`` needs its source modules listed, so a new
package of infra would escape it. This test walks the whole import graph of ``infra`` with
grimp (a dependency of import-linter) and fails for every module outside
``infra.adapters.aws.worker`` with a chain of imports, direct or not, to an AWS SDK package.
grimp does not follow imports made inside external packages (plan-rv r8, W3), so every SDK
package is named: ``import boto3`` must fail too, although boto3 would reach botocore only
inside its own code.
"""

import sys
from pathlib import Path

import grimp
import pytest

FORBIDDEN = ("awscrt", "boto3", "botocore", "moto", "s3transfer")
WORKER = "infra.adapters.aws.worker"


def _inside(module: str, package: str) -> bool:
    return module == package or module.startswith(package + ".")


def sdk_chains(package: str, allowed: str) -> list[str]:
    """Every module of ``package`` outside ``allowed`` with a chain to an SDK package."""
    graph = grimp.build_graph(package, include_external_packages=True, cache_dir=None)
    found: list[str] = []
    for module in sorted(graph.modules):
        if not _inside(module, package) or _inside(module, allowed):
            continue
        for target in FORBIDDEN:
            if target not in graph.modules:
                continue
            chain = graph.find_shortest_chain(importer=module, imported=target)
            if chain is not None:
                found.append(" -> ".join(chain))
    return found


def test_infra_reaches_the_aws_sdks_only_in_the_worker() -> None:
    assert sdk_chains("infra", WORKER) == []


def test_the_worker_itself_imports_botocore() -> None:
    # The check above must not pass because the graph lost botocore.
    graph = grimp.build_graph("infra", include_external_packages=True, cache_dir=None)
    assert graph.find_shortest_chain(importer=f"{WORKER}.logic", imported="botocore")


FILES = {
    "__init__.py": "",
    "direct.py": "import botocore.session\n",
    "indirect.py": "from fakesdk import direct\n",
    "uses_boto3.py": "import boto3\n",
    "lazy.py": "def load() -> None:\n    import s3transfer\n",
    "clean.py": "import json\n",
    "worker/__init__.py": "",
    "worker/logic.py": "import botocore.session\nimport moto\n",
}


def test_a_package_with_sdk_imports_outside_the_worker_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "fakesdk"
    for name, text in FILES.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "fakesdk", raising=False)
    assert sdk_chains("fakesdk", "fakesdk.worker") == [
        "fakesdk.direct -> botocore",
        "fakesdk.indirect -> fakesdk.direct -> botocore",
        "fakesdk.lazy -> s3transfer",
        "fakesdk.uses_boto3 -> boto3",
    ]
