"""Client repositories for the tenancy tests: a copy of a valid fixture, then edits."""

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from infra.domain.results import Failed, Finding

VALID = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid"
CLIENT = "client.yaml"
PROJECT = "projects/shop/project.yaml"

Repo = Callable[..., Path]


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    """``repo("s3", client=[(old, new)], project=[(old, new)])``: each ``old`` must occur."""

    made = iter(range(1000))

    def make(
        name: str = "s3",
        *,
        client: list[tuple[str, str]] | None = None,
        project: list[tuple[str, str]] | None = None,
    ) -> Path:
        root = tmp_path / f"{name}-{next(made)}"
        shutil.copytree(VALID / name, root)
        for rel, edits in ((CLIENT, client), (PROJECT, project)):
            path = root / rel
            text = path.read_text(encoding="utf-8")
            for old, new in edits or []:
                assert old in text, old
                text = text.replace(old, new, 1)
            path.write_text(text, encoding="utf-8", newline="\n")
        return root

    return make


def failures(root: Path, project_id: str = "shop") -> tuple[Finding, ...]:
    with pytest.raises(Failed) as caught:
        load_tenancy(RepoRoot.resolve(root), project_id)
    return caught.value.findings


def codes(root: Path, project_id: str = "shop") -> list[str]:
    return [f.code for f in failures(root, project_id)]
