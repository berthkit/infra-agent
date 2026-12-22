"""A client repository with a stage of buckets, rendered by ``render_stage`` (plan Z1.5.9a):
``valid/s3`` copied to a test directory, with the stage ``files`` of two buckets in dev and
the lock of the bootstrap; the lock of modules is the one of the tests until Z1.5.1. For the
tests of the use case, of ``infra render`` and for the show under ``tofu`` (T10)."""

import datetime as dt
import shutil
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
        load_catalogs(),
        templates or load_templates(),
        modules,
        today=today,
    )


def with_test_modules(monkeypatch: pytest.MonkeyPatch) -> None:
    """``infra render`` with the lock of modules of the tests until this test ends; without it
    the command ends with exit code 2 (``RENDER-SUPPORT-001``). The only place in tests/ that
    replaces ``infra.cli.render.NO_MODULES`` (plan Z1.5.9e, E2, A5), so the lock of modules of
    a release changes one function."""
    monkeypatch.setattr(render_command, "NO_MODULES", LOCK)
