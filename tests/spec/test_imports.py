"""Each module of the shared file check imports first in a fresh interpreter.

``infra.domain.tenancy.check`` imports ``infra.domain.human_file``, which imports the
tenancy secrets scan: a cycle through ``infra.domain.tenancy/__init__`` would break
whichever module a process imports first (review r1 of plan Z1.3.1, condition 1).

Plan Z1.3.3 (review r1, condition 2): ``components`` imports ``Ref`` from ``refs``, which
must not import ``models``; the catalogue imports nothing of the spec.
"""

import subprocess
import sys

import pytest


def _run(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-c", code],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )


@pytest.mark.parametrize(
    "module",
    [
        # Plan Z1.8.3a, condition 1: the entry of the log imports the approval document.
        "infra.domain.approval",
        "infra.domain.approval.confirm",
        "infra.domain.approval.document",
        "infra.domain.digests",
        "infra.domain.log.codec",
        "infra.domain.log.entry",
        "infra.domain.blueprints",
        "infra.domain.blueprints.availability",
        "infra.domain.blueprints.expand",
        "infra.domain.blueprints.models",
        "infra.domain.blueprints.params",
        "infra.domain.blueprints.problems",
        "infra.domain.catalog",
        "infra.domain.catalog.outputs",
        "infra.domain.human_file",
        "infra.domain.naming",
        "infra.domain.naming.collisions",
        "infra.domain.naming.names",
        "infra.domain.naming.reserved",
        "infra.domain.naming.tags",
        "infra.domain.spec.base",
        "infra.domain.spec.check",
        "infra.domain.spec.canonical",
        "infra.domain.spec.components",
        "infra.domain.spec.environment",
        "infra.domain.spec.models",
        "infra.domain.spec.names",
        "infra.domain.spec.refs",
        "infra.domain.spec.rules",
        "infra.domain.tenancy",
        "infra.domain.tenancy.check",
        "infra.domain.tenancy.secrets",
    ],
)
def test_the_module_imports_first(module: str) -> None:
    done = _run(f"import {module}")
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize(
    ("module", "forbidden"),
    [
        ("infra.domain.catalog.outputs", "infra.domain.spec"),
        ("infra.domain.spec.refs", "infra.domain.spec.models"),
        # Plan Z1.3.6, D1: bootstrap names its resources without a spec.yaml.
        ("infra.domain.naming", "infra.domain.spec"),
        ("infra.domain.naming.tags", "infra.domain.spec"),
        # Plan Z1.3.6d, D4: the check of the tags lies in spec/platform.py, since naming
        # imports the models of the catalogue.
        ("infra.domain.catalog.models", "infra.domain.naming"),
        # Plan Z1.8.3a, condition 1: the document never imports the decision log.
        ("infra.domain.approval.document", "infra.domain.log"),
        ("infra.domain.approval.confirm", "infra.domain.log"),
    ],
)
def test_the_module_does_not_import(module: str, forbidden: str) -> None:
    probe = (
        f"import sys, {module}; "
        f"print(sorted(m for m in sys.modules if m == {forbidden!r} "
        f"or m.startswith({forbidden + '.'!r})))"
    )
    done = _run(probe)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == "[]"
