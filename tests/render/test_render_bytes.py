"""The bytes of ``generated/`` on disk after ``infra render``: equal to the golden files in this
process, in processes that differ in what must not matter, and for inputs with the line ends
or the mark of an editor on Windows. Through git: tests/cli/test_init_cli.py."""

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from infra.cli.main import main
from infra.domain.render import GENERATED_FILES
from render.render_repo import FILES, copied, put, with_test_modules

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "render"
# Every file of the stage by name: a new one without a golden file fails the first test.
GOLDEN_FILES = {
    ".terraform.lock.hcl": GOLDEN / "stack" / ".terraform.lock.hcl",
    "backend.tf": GOLDEN / "backend.tf",
    "encryption.tf": GOLDEN / "encryption.tf",
    "inputs.auto.tfvars.json": GOLDEN / "stack" / "inputs.auto.tfvars.json",
    "main.tf": GOLDEN / "stack" / "main.tf",
    "modules.yaml": GOLDEN / "stack" / "modules.yaml",
    "names.lock.yaml": GOLDEN / "stack" / "names.lock.yaml",
    "outputs.tf": GOLDEN / "stack" / "outputs.tf",
    "providers.tf": GOLDEN / "stack" / "providers.tf",
    "variables.tf": GOLDEN / "stack" / "variables.tf",
    "versions.tf": GOLDEN / "stack" / "versions.tf",
}
STAGE = ("files", "--project", "shop", "--env", "dev")
INPUTS = ("client.yaml", "projects/shop/project.yaml", f"{FILES}/spec.yaml")
CHILD = Path(__file__).with_name("render_child.py")


def golden() -> dict[str, bytes]:
    return {name: path.read_bytes() for name, path in GOLDEN_FILES.items()}


def written(repo: Path) -> dict[str, bytes]:
    """Everything in ``generated/`` of the stage, a file infra does not know too."""
    root = repo / FILES / "generated"
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def render_here(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``infra render`` of the stage in this process, with the lock of modules of the tests."""
    with_test_modules(monkeypatch)
    assert main(["render", *STAGE, "--repo", str(repo)]) == 0


def test_every_generated_file_has_its_own_golden_file() -> None:
    assert set(GOLDEN_FILES) == GENERATED_FILES
    assert all(path.name == name for name, path in GOLDEN_FILES.items())


def test_the_directory_on_disk_is_the_golden_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = copied(tmp_path)
    render_here(repo, monkeypatch)
    assert written(repo) == golden()
    put(repo, f"{FILES}/generated/extra.tf", b"")
    assert written(repo) != golden()  # one more file does not pass


def _in_a_process(cwd: Path, *args: str, **changed: str) -> list[str]:
    """``infra render`` in a new process; the order it gives a ``set`` of the components."""
    done = subprocess.run(  # noqa: S603
        [sys.executable, str(CHILD), *args],
        cwd=cwd,
        env={**os.environ, **changed},
        check=False,
        capture_output=True,
        timeout=120,
    )
    assert (done.returncode, done.stderr) == (0, b"")
    order: list[str] = json.loads(done.stdout.splitlines()[-1])
    return order


def test_every_process_writes_the_same_bytes(tmp_path: Path) -> None:
    # Another seed of the hashes, time zone, working directory and path of the repository.
    (tmp_path / "naïve café").mkdir()
    first, second = copied(tmp_path), copied(tmp_path / "naïve café")
    orders = [
        _in_a_process(first / FILES, PYTHONHASHSEED="1", TZ="UTC-14"),
        _in_a_process(tmp_path, *STAGE, "--repo", str(second), PYTHONHASHSEED="2", TZ="UTC+11"),
    ]
    # The control: with equal orders of a set the two processes would prove nothing.
    assert orders[0] != orders[1] and sorted(orders[0]) == sorted(orders[1])
    assert written(first) == golden()
    assert written(second) == golden()


@pytest.mark.parametrize(
    "saved",
    [lambda data: data.replace(b"\n", b"\r\n"), lambda data: b"\xef\xbb\xbf" + data],
    ids=["crlf", "bom"],
)
def test_the_editor_of_the_inputs_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, saved: Callable[[bytes], bytes]
) -> None:
    repo = copied(tmp_path)
    for name in INPUTS:
        before = (repo / name).read_bytes()
        assert b"\r" not in before and before[:1].isascii()
        put(repo, name, saved(before))
        assert (repo / name).read_bytes() != before
    render_here(repo, monkeypatch)
    assert written(repo) == golden()
