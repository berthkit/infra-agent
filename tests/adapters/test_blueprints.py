"""The adapter of the packaged blueprints (plan Z1.3.10c, D6; O6).

Runs in the image on the wheel too (research F27): the package's directory, not ``src/``.
A broken directory is built in ``tmp_path`` and handed to the adapter in place of the package.
"""

import shutil
from pathlib import Path

import pytest

from blueprints.blueprint_data import text
from infra.adapters import blueprints as adapter
from infra.domain.blueprints import parse_blueprint


def test_the_package_has_the_blueprints() -> None:
    assert adapter.blueprint_names() == ("bucket", "bucket-scratch", "data")
    loaded = adapter.load_blueprints()
    assert dict(loaded) == {n: parse_blueprint(text(n)) for n in adapter.blueprint_names()}
    assert adapter.load_blueprints() is loaded  # read once (@cache)


def _package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A copy of the package's blueprints in tmp_path, read by the adapter instead."""
    root = tmp_path / "blueprints"
    shutil.copytree(Path(str(adapter.blueprint_dir())), root)
    monkeypatch.setattr(adapter, "blueprint_dir", lambda: root)
    return root


def _load() -> object:
    return adapter.load_blueprints.__wrapped__()  # bypass the cache of the package


def test_the_copy_loads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _package(tmp_path, monkeypatch)
    assert _load() == adapter.load_blueprints()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (
            lambda root: (root / "data" / "notes.txt").write_text("x\n", encoding="utf-8"),
            "exactly README.md",
        ),
        (lambda root: (root / "data" / "README.md").unlink(), "exactly README.md"),
        (
            lambda root: (root / "stray.yaml").write_text("x\n", encoding="utf-8"),
            "directories only",
        ),
        (lambda root: (root / "data").rename(root / "other"), "holds the blueprint data"),
        (
            lambda root: _edit(
                root,
                '  - name: "egress"',
                '  - name: "spare"\n    kind: "field"\n    default: 1\n  - name: "egress"',
            ),
            "spare is not used",
        ),
        (lambda root: _edit(root, 'kind: "Blueprint"', 'kind: "Other"'), "Blueprint"),
    ],
    ids=["extra-file", "no-readme", "stray-file", "renamed", "problem", "model"],
)
def test_a_broken_package_is_a_value_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: object, message: str
) -> None:
    root = _package(tmp_path, monkeypatch)
    assert callable(change)
    change(root)
    with pytest.raises(ValueError, match=message):
        _load()


def _edit(root: Path, old: str, new: str) -> None:
    path = root / "data" / "blueprint.yaml"
    content = path.read_text(encoding="utf-8")
    assert old in content
    path.write_text(content.replace(old, new, 1), encoding="utf-8", newline="\n")
