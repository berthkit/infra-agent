"""A client repository with a stage of buckets, rendered by ``render_stage`` (plan Z1.5.9a):
``valid/s3`` copied to a test directory, with the stage ``files`` of two buckets in dev and
the lock of the bootstrap; the lock of modules is the one of the tests, never the one shipped
with infra. For the tests of the use case, of ``infra render`` and for the show under ``tofu``
(T10)."""

import datetime as dt
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.discovery import discover
from infra.adapters.templates import load_templates
from infra.app.render import RenderedStage, RenderRequest, render_stage
from infra.cli import render as render_command
from infra.domain.context import ContextRequest
from infra.domain.naming import names_lock_bytes
from infra.domain.render import ModulePackage
from render.render_data import stage_text
from render.stack_data import LOCK, TWO
from render.state_data import lock

VALID = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid"
TODAY = dt.date(2026, 12, 4)
FILES = "projects/shop/envs/dev/stages/files"
BOOTSTRAP = "projects/shop/bootstrap/generated/names.lock.yaml"


def put(repo: Path, rel: str, data: bytes) -> None:
    (repo / rel).parent.mkdir(parents=True, exist_ok=True)
    (repo / rel).write_bytes(data)


def copied(tmp_path: Path) -> Path:
    """The repository in ``tmp_path / "repo"``."""
    root = tmp_path / "repo"
    shutil.copytree(VALID / "s3", root)
    shutil.rmtree(root / "projects/shop/envs/dev/stages/data")  # its bucket assets is ours
    put(root, f"{FILES}/spec.yaml", stage_text(*TWO).encode())
    put(root, BOOTSTRAP, names_lock_bytes(lock()))
    return root


def run(
    repo: Path,
    stage: str | None = "files",
    *,
    env: str | None = "dev",
    start: Path | None = None,
    templates: dict[str, str] | None = None,
    modules: Any = LOCK,
    today: dt.date = TODAY,
) -> RenderedStage:
    """``render_stage`` of ``stage`` in project ``shop``, run from ``start`` or the root."""
    found = discover(start or repo, None)
    return render_stage(
        RenderRequest(ContextRequest(project="shop", environment=env), stage),
        found,
        found.environments,
        found.environment_reader,
        found,
        found,
        load_catalogs(),
        templates or load_templates(),
        modules,
        today=today,
    )


def with_test_modules(
    monkeypatch: pytest.MonkeyPatch, modules: Mapping[str, ModulePackage] = LOCK
) -> None:
    """``infra render`` with ``modules``, by default the lock of the tests, until this test
    ends; ``{}`` is a release without modules. The only place in tests/ that replaces
    ``infra.cli.render.load_modules_lock``, so no other test depends on the shipped lock."""
    monkeypatch.setattr(render_command, "load_modules_lock", lambda: modules)
