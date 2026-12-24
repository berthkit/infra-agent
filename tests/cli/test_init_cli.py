"""``infra init`` end to end (plan Z1.2.2, proofs 1-3)."""

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from fs_links import REQUIRED
from infra.cli.main import main
from render.render_repo import copied
from render.test_render_bytes import golden, render_here, written

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "init"
GITIGNORE = GOLDEN / "gitignore.golden"
WRITTEN = (".gitattributes", ".gitignore", "README.md")


def _json(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any]]:
    code = main(["--json", *argv])
    document: dict[str, Any] = json.loads(capsys.readouterr().out)
    return code, document


def _tree(root: Path) -> dict[str, tuple[bytes, int]]:
    return {
        p.relative_to(root).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns)
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_init_writes_the_golden_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, envelope = _json(["init", str(tmp_path)], capsys)
    assert code == 0
    assert envelope["data"] == {"created": list(WRITTEN), "skipped": [], "removed": []}
    assert [f["code"] for f in envelope["findings"]] == ["INIT-CLIENT-001"]
    for name in WRITTEN:
        assert (tmp_path / name).read_bytes() == (
            GOLDEN / f"{name.lstrip('.')}.golden"
        ).read_bytes()


def test_second_run_changes_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Proof 1: same bytes, same modification times, every file skipped.
    assert main(["init", str(tmp_path)]) == 0
    before = _tree(tmp_path)
    capsys.readouterr()
    code, envelope = _json(["init", str(tmp_path)], capsys)
    assert code == 0
    assert envelope["data"] == {"created": [], "skipped": list(WRITTEN), "removed": []}
    assert _tree(tmp_path) == before


def test_existing_files_are_not_overwritten(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Proof 2.
    (tmp_path / "README.md").write_bytes(b"# Ours\r\n")
    (tmp_path / ".gitattributes").write_bytes(b"*.png binary\n")
    code, envelope = _json(["init", str(tmp_path)], capsys)
    assert code == 0
    assert (tmp_path / "README.md").read_bytes() == b"# Ours\r\n"
    assert (tmp_path / ".gitattributes").read_bytes() == b"*.png binary\n"
    assert envelope["data"]["created"] == [".gitignore"]
    codes = [f["code"] for f in envelope["findings"]]
    assert "INIT-GITATTRIBUTES-001" in codes


def test_incomplete_gitignore_blocks(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / ".gitignore").write_bytes(b"*.tfstate\n")
    code, envelope = _json(["init", str(tmp_path)], capsys)
    assert code == 2
    assert envelope["status"] == "blocked"
    assert envelope["findings"][0]["code"] == "INIT-GITIGNORE-001"
    assert sorted(p.name for p in tmp_path.iterdir()) == [".gitignore"]


def test_missing_target(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, envelope = _json(["init", str(tmp_path / "missing")], capsys)
    assert code == 1
    assert [f["code"] for f in envelope["findings"]] == ["INIT-TARGET-001"]


def test_nested_client_repository(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "client.yaml").write_text("x\n", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    code, envelope = _json(["init", str(tmp_path / "sub")], capsys)
    assert code == 1
    assert [f["code"] for f in envelope["findings"]] == ["INIT-NESTED-001"]
    assert list((tmp_path / "sub").iterdir()) == []


def test_text_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["init", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert out == "created .gitignore\ncreated .gitattributes\ncreated README.md\n"


def test_default_path_is_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["init"]) == 0
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(WRITTEN)


def test_two_directories_get_the_same_bytes(tmp_path: Path) -> None:
    for name in ("a", "b"):
        (tmp_path / name).mkdir()
        assert main(["init", str(tmp_path / name)]) == 0
    assert {k: v[0] for k, v in _tree(tmp_path / "a").items()} == {
        k: v[0] for k, v in _tree(tmp_path / "b").items()
    }


# --- real git: ADR-020 with core.autocrlf=true and what .gitignore ignores (proof 3) ---

GIT = shutil.which("git")
IGNORED = (
    "terraform.tfstate",
    "terraform.tfstate.backup",
    ".terraform.tfstate.lock.info",
    "errored.tfstate",
    "projects/p/envs/e/stages/s/generated/.terraform/modules/x.tf",
    "plan.bin",
    "plan.json",
    "projects/p/x.tfplan",
)
KEPT = (".terraform.lock.hcl", ".infra/pending-log/x.json", "client.yaml")


@pytest.fixture
def git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    if GIT is None:
        if REQUIRED:
            pytest.fail("INFRA_REQUIRE_FS_LINKS=1 but git is not on PATH")
        pytest.skip("git is not on PATH")
    empty = tmp_path / "empty.gitconfig"
    empty.write_text("", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(empty))
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", str(empty))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    return Path(GIT)


def _git(git: Path, cwd: Path, *args: str) -> str:
    settings = [
        "-c", "user.name=test",
        "-c", "user.email=test@example.invalid",
        "-c", "core.autocrlf=true",  # explicit: git_env zeroes the global config (U4)
        "-c", "init.defaultBranch=main",
    ]  # fmt: skip
    done = subprocess.run(
        [str(git), *settings, *args],
        cwd=cwd,
        check=False,
        capture_output=True,
        timeout=60,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )
    assert done.returncode in {0, 1}, done.stderr
    return done.stdout.decode("utf-8")


def test_git_keeps_lf_and_ignores_state(tmp_path: Path, git: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    assert main(["init", str(repo)]) == 0
    (repo / "client.yaml").write_bytes(b"metadata:\r\n  id: acme\r\n")
    _git(git, repo, "init", "-q")
    _git(git, repo, "add", "--all")
    _git(git, repo, "commit", "-q", "-m", "init")
    clone = tmp_path / "clone"
    _git(git, tmp_path, "clone", "-q", str(repo), str(clone))
    for name in (*WRITTEN, "client.yaml"):
        assert b"\r" not in (clone / name).read_bytes(), name
    for name in IGNORED + KEPT:
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x\n")
    ignored = _git(git, repo, "check-ignore", "--no-index", *IGNORED, *KEPT).split()
    assert sorted(ignored) == sorted(IGNORED)


@pytest.mark.parametrize("attributes", [True, False], ids=["init", "no-gitattributes"])
def test_git_gives_back_the_files_of_a_stage(
    tmp_path: Path, git: Path, monkeypatch: pytest.MonkeyPatch, attributes: bool
) -> None:
    repo, clone = copied(tmp_path), tmp_path / "clone"
    assert main(["init", str(repo)]) == 0
    render_here(repo, monkeypatch)
    if not attributes:
        (repo / ".gitattributes").unlink()
    _git(git, repo, "init", "-q")
    _git(git, repo, "add", "--all")
    _git(git, repo, "commit", "-q", "-m", "render")
    _git(git, tmp_path, "clone", "-q", str(repo), str(clone))
    # Every file is there, none ignored. Without .gitattributes each one has CRLF, so
    # core.autocrlf is on in this test.
    kept = golden()
    crlf = {name: data.replace(b"\n", b"\r\n") for name, data in kept.items()}
    assert written(clone) == (kept if attributes else crlf)


def test_target_that_is_a_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "file").write_text("x", encoding="utf-8")
    code, envelope = _json(["init", str(tmp_path / "file")], capsys)
    assert code == 1
    assert [f["code"] for f in envelope["findings"]] == ["INIT-TARGET-001"]


@pytest.mark.parametrize(
    "readme", [b"# Caf\xe9\r\n", b"#" * (1 << 20) + b"x"], ids=["cp1250", "over-1-mib"]
)
def test_an_unreadable_readme_is_kept(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], readme: bytes
) -> None:
    # Implementation review W1.
    (tmp_path / "README.md").write_bytes(readme)
    code, envelope = _json(["init", str(tmp_path)], capsys)
    assert code == 0
    assert envelope["data"]["skipped"] == ["README.md"]
    assert (tmp_path / "README.md").read_bytes() == readme


def test_hostile_names_and_lines_never_break_the_envelope(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Plan Z1.2.2, N1: control and bidi characters in lines and names give warnings, not
    # CLI-INTERNAL-001.
    (tmp_path / ".gitignore").write_bytes(GITIGNORE.read_bytes() + b"!\x1b[2J\xe2\x80\xae\n")
    nested = tmp_path / "x\u202ey"
    nested.mkdir()
    (nested / ".gitignore").write_bytes(b"!\x07*.tfstate*\n")
    code, envelope = _json(["init", str(tmp_path)], capsys)
    assert code == 0
    codes = [f["code"] for f in envelope["findings"]]
    assert "CLI-INTERNAL-001" not in codes
    assert codes.count("INIT-GITIGNORE-002") == 2
