"""The changes job tells lockgen and ci-ok what a pull request changes (plan Z1.1.11, P2-P4)."""

import importlib.resources
import importlib.util
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType

import pytest

from infra.adapters import modules_lock
from infra.adapters.tools import checkov_env, lock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github" / "scripts" / "changes.py"
MERGE = b"m" * 40 + b" " + b"a" * 40 + b" " + b"b" * 40 + b"\n"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("changes", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["changes"] = module
    spec.loader.exec_module(module)
    return module


changes = _load()


class FakeGit:
    """rev-list prints the merge commit and its parents, diff prints the paths."""

    def __init__(self, diff: bytes, parents: bytes = MERGE, fail: str | None = None) -> None:
        self.diff, self.parents, self.fail = diff, parents, fail
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str]) -> bytes:
        self.calls.append(argv)
        if self.fail == argv[1]:
            raise changes.ChangesError(f"git {argv[1]} failed with exit code 128")
        return self.parents if argv[1] == "rev-list" else self.diff


def _z(*paths: str) -> bytes:
    return "".join(f"{path}\0" for path in paths).encode()


def _run(tmp_path: Path, git: object, event: str = "pull_request") -> tuple[int, str]:
    output = tmp_path / "github_output"
    code = changes.main({"EVENT_NAME": event, "GITHUB_OUTPUT": str(output)}, run=git)
    return code, output.read_text(encoding="utf-8") if output.exists() else ""


# --- classification ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "path", [*changes.LOCK_PATHS, "src/infra/adapters/tools/_lockgen/sources.py"]
)
def test_every_lock_path_is_a_lock_change(path: str) -> None:
    assert changes.classify([path])[0] is True


@pytest.mark.parametrize(
    "path",
    [
        "src/infra/adapters/tools/tools.lock.yaml",
        "src/infra/adapters/tools/checkov.requirements.txt",
        "src/infra/adapters/tools/checkov.overrides.txt",
        # The code that reads the locks (implementation review r1, D1): a new lock file
        # loaded by lock.py would otherwise pass without lockgen.
        "src/infra/adapters/tools/lock.py",
        "src/infra/adapters/tools/checkov_env.py",
        "src/infra/adapters/tools/_fetch.py",
        "src/infra/adapters/tools/new.lock.yaml",
    ],
)
def test_the_tools_package_is_a_lock_and_a_platform_change(path: str) -> None:
    assert changes.classify([path]) == (True, True)


@pytest.mark.parametrize(
    "path",
    [
        "src/infra/cli/main.py",
        "tests/tools/test_lock.py",
        "tests/cli/test_entrypoint.py",
        "src/infra/adapters/fs/paths.py",
        "src/infra/adapters/aws/files.py",
        "src/infra/adapters/aws/worker/logic.py",
        "src/infra/adapters/scaleway/__init__.py",  # plan Z1.2.5a, W-R11
        "src/infra/adapters/scaleway/files.py",
        "src/infra/app/init.py",
        "tests/adapters/test_paths.py",
        "tests/app/test_init.py",
        *changes.PLATFORM_PATHS,
    ],
)
def test_os_dependent_code_is_a_platform_change(path: str) -> None:
    assert changes.classify([path])[1] is True


@pytest.mark.parametrize(
    "path",
    [
        "src/infra/domain/serialization.py",
        "src/infra/domain/render/x.py",
        "src/infra/domain/render/mapping/aws.py",
    ],
)
def test_the_rendered_bytes_are_a_platform_change(path: str) -> None:
    # Plan Z1.5.0, D5: a render gives the same bytes on every system (Z1.5.5).
    assert changes.classify([path])[1] is True


@pytest.mark.parametrize(
    "path",
    [
        "docs/tools-lock.md",
        "docs/modules-lock.md",
        "src/infra/catalog/aws.yaml",  # beside the lock of modules, not read by it
        "README.md",
        "src/infra/domain/results.py",
        "src/infra/domain/spec.py",
        "tests/ci/test_ci_ok.py",
        ".github/workflows/weekly.yml",
        ".github/workflows/macos-weekly.yml",
        "docker/check-interrupt.sh",
    ],
)
def test_portable_code_and_documentation_are_no_platform_change(path: str) -> None:
    assert changes.classify([path]) == (False, False)


# What makes a file OS-dependent (plan Z1.1.15, F10; review r1 of the plan, U2). The
# socket calls behave differently on Windows (implementation review r1, W1).
OS_MARKER = re.compile(
    r"sys\.platform|os\.name\b|platform\.system\(|import signal|signal\.SIG|_winapi|msvcrt"
    r"|windll|socketpair|fromfd"
)


def os_dependent_files(root: Path) -> list[str]:
    return sorted(
        path.relative_to(root).as_posix()
        for top in ("src", "tests")
        for path in (root / top).rglob("*.py")
        if "__pycache__" not in path.parts and OS_MARKER.search(path.read_text(encoding="utf-8"))
    )


def test_os_dependent_files_count_as_platform() -> None:
    # This file names the markers in its own pattern, so it is left out.
    found = [p for p in os_dependent_files(ROOT) if p != "tests/ci/test_changes.py"]
    assert "src/infra/adapters/tools/runner.py" in found  # the search sees the repository
    assert [path for path in found if not changes.classify([path])[1]] == []


def test_a_new_os_dependent_file_outside_the_list_is_found(tmp_path: Path) -> None:
    for name in ("src/infra/render/paths.py", "tests/render/test_paths.py"):
        path = tmp_path / name
        path.parent.mkdir(parents=True)
        path.write_text("import sys\nWINDOWS = sys.platform == 'win32'\n", encoding="utf-8")
    found = os_dependent_files(tmp_path)
    assert [path for path in found if not changes.classify([path])[1]] == [
        "src/infra/render/paths.py",
        "tests/render/test_paths.py",
    ]


def test_no_changed_files_is_an_error() -> None:
    with pytest.raises(changes.ChangesError):
        changes.classify([])


# --- main --------------------------------------------------------------------------------


def test_a_lock_change_in_a_pull_request(tmp_path: Path) -> None:
    git = FakeGit(_z("docs/a.md", "src/infra/adapters/tools/tools.lock.yaml"))
    assert _run(tmp_path, git) == (0, "lock=true\nplatform=true\n")
    assert git.calls[1] == ["git", "diff", "-z", "--no-renames", "--name-only", "HEAD^1", "HEAD"]


def test_a_documentation_change_in_a_pull_request(tmp_path: Path) -> None:
    assert _run(tmp_path, FakeGit(_z("docs/a.md", "README.md"))) == (
        0,
        "lock=false\nplatform=false\n",
    )


def test_a_manual_run_checks_everything_without_git(tmp_path: Path) -> None:
    git = FakeGit(b"")
    assert _run(tmp_path, git, "workflow_dispatch") == (0, "lock=true\nplatform=true\n")
    assert git.calls == []


@pytest.mark.parametrize("event", ["", "pull_request_target", "schedule", "push", "push\n"])
def test_an_unknown_event_fails(tmp_path: Path, event: str) -> None:
    assert _run(tmp_path, FakeGit(_z("docs/a.md")), event) == (1, "")  # review r2, D3


@pytest.mark.parametrize(
    ("diff", "parents", "fail"),
    [
        (_z("docs/a.md"), b"m" * 40 + b" " + b"a" * 40 + b"\n", None),  # one parent
        (_z("docs/a.md"), b"m" * 40 + b"\n", None),  # a root commit
        (b"", MERGE, None),  # no files
        (b"docs/a.md", MERGE, None),  # no final NUL
        (b"\xff\xfe\0", MERGE, None),  # not UTF-8 (review r2, D1)
        (b'"src/infra/adapters/tools/_lockgen/x.py"\0', MERGE, None),  # quoted
        (b"/etc/passwd\0", MERGE, None),  # absolute
        (b"a\0\0b\0", MERGE, None),  # an empty path
        (_z("docs/a.md"), b"\xff", None),  # rev-list not ASCII
        (_z("docs/a.md"), MERGE, "rev-list"),
        (_z("docs/a.md"), MERGE, "diff"),
    ],
)
def test_anything_unclear_fails_and_writes_no_output(
    tmp_path: Path, diff: bytes, parents: bytes, fail: str | None
) -> None:
    code, output = _run(tmp_path, FakeGit(diff, parents, fail))
    assert (code, output) == (1, "")


def test_a_failure_is_annotated(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _run(tmp_path, FakeGit(b"", MERGE))
    assert "::error title=changes::the pull request changes no files" in capsys.readouterr().out


def test_without_github_output_it_fails() -> None:
    assert changes.main({"EVENT_NAME": "workflow_dispatch"}, run=FakeGit(b"")) == 1


# --- real git (review r1, W1; review r2, D2) ----------------------------------------------

GIT = shutil.which("git")


@pytest.fixture
def git_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """No global or system git config: CI runners have no identity, hosts have hooks."""
    empty = tmp_path / "empty.gitconfig"
    empty.write_text("", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(empty))
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", str(empty))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    return tmp_path


def _git(cwd: Path, *args: str) -> None:
    identity = ["-c", "user.name=test", "-c", "user.email=test@example.invalid"]
    settings = ["-c", "core.autocrlf=false", "-c", "init.defaultBranch=main"]
    subprocess.run(
        ["git", *identity, *settings, *args], cwd=cwd, check=True, capture_output=True, timeout=60
    )


def _merge_of(root: Path, change: Sequence[tuple[str, ...]]) -> Path:
    """A repository whose HEAD merges a branch with ``change`` into main, as GitHub does."""
    repo = root / "repo"
    lock = repo / "src" / "infra" / "adapters" / "tools" / "tools.lock.yaml"
    lock.parent.mkdir(parents=True)
    lock.write_text("lock\n", encoding="utf-8")
    (repo / "README.md").write_text("readme\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    _git(repo, "checkout", "-q", "-b", "pr")
    for step in change:
        if step[0] == "write":
            path = repo / step[1]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x\n", encoding="utf-8")
            _git(repo, "add", step[1])
        else:
            _git(repo, *step)
    _git(repo, "commit", "-q", "-m", "change")
    _git(repo, "checkout", "-q", "main")
    (repo / "other.txt").write_text("main moved on\n", encoding="utf-8")
    _git(repo, "add", "other.txt")
    _git(repo, "commit", "-q", "-m", "main moves on")
    _git(repo, "merge", "-q", "--no-ff", "-m", "merge", "pr")
    return repo


@pytest.mark.skipif(GIT is None, reason="git is not on PATH")
@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ([("write", "src/infra/adapters/tools/_lockgen/zażółć.py")], "lock=true\nplatform=true\n"),
        (
            [("mv", "src/infra/adapters/tools/tools.lock.yaml", "moved.yaml")],
            "lock=true\nplatform=true\n",
        ),
        ([("write", "docs/only.md")], "lock=false\nplatform=false\n"),
    ],
    ids=["non-ascii-anchor", "moved-lock", "docs-only"],
)
def test_real_git_on_a_merge_commit(
    git_env: Path, monkeypatch: pytest.MonkeyPatch, change: list[tuple[str, ...]], expected: str
) -> None:
    repo = _merge_of(git_env, change)
    monkeypatch.chdir(repo)
    assert _run(git_env, changes._git) == (0, expected)  # other.txt from main is not in it


@pytest.mark.skipif(GIT is None, reason="git is not on PATH")
def test_a_clone_of_depth_two_has_both_parents(
    git_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # actions/checkout with fetch-depth 2 fetches the merge commit this way (research F11).
    repo = _merge_of(git_env, [("write", "src/infra/adapters/tools/_lockgen/new.py")])
    clone = git_env / "clone"
    _git(git_env, "clone", "-q", "--depth", "2", repo.as_uri(), str(clone))
    monkeypatch.chdir(clone)
    assert _run(git_env, changes._git) == (0, "lock=true\nplatform=true\n")


def test_the_script_never_reads_the_users_git_config() -> None:
    # The job runs git as it is; only the tests isolate it. A guard against drift.
    assert "GIT_CONFIG" not in SCRIPT.read_text(encoding="utf-8")


def test_contributing_names_every_watched_path() -> None:
    # One list in changes.py, and the rules people read must name the same paths (Q6).
    contributing = (SCRIPT.parents[2] / "CONTRIBUTING.md").read_text(encoding="utf-8")
    for path in (*changes.LOCK_PATHS, *changes.LOCK_PREFIXES):
        assert f"`{path}`" in contributing, path


def _shipped_dir(package: str) -> str:
    """Where a package's files live in the repository: POSIX, from its root, with '/'."""
    path = Path(str(importlib.resources.files(package))).resolve()
    return path.relative_to(ROOT).as_posix() + "/"


@pytest.mark.parametrize(
    ("package", "name"),
    [
        ("infra.adapters.tools", lock.LOCK_FILE),
        ("infra.adapters.tools", checkov_env.LOCK_NAME),
        ("infra.adapters.tools", "checkov.overrides.txt"),
        ("infra.adapters.tools._lockgen", "sources.py"),
        ("infra.adapters.tools._lockgen", "keys"),
        ("infra", modules_lock.LOCK_FILE),
        ("infra.adapters", "modules_lock.py"),
        ("infra.adapters.tools._lockgen", "modules.py"),
    ],
)
def test_locks_and_trust_anchors_are_under_the_lock_prefixes(package: str, name: str) -> None:
    # Plan Z1.1b.1, D9: moving the locks without LOCK_PREFIXES would skip lockgen quietly.
    path = _shipped_dir(package) + name
    assert (ROOT / path).exists(), path
    assert changes.is_lock(path), path


@pytest.mark.parametrize("prefixes", [("src/infra/tools/",), ("src/infra/adapters/fs/",), ()])
def test_locks_outside_the_lock_prefixes_are_caught(
    prefixes: tuple[str, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    # The miss case of the check above, on the production code: with prefixes that do not
    # cover the lock (as after a move that forgot changes.py), is_lock says no.
    monkeypatch.setattr(changes, "LOCK_PREFIXES", prefixes)
    assert not changes.is_lock(_shipped_dir("infra.adapters.tools") + lock.LOCK_FILE)
