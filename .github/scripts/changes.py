"""changes: what a pull request changes, for the jobs that depend on it (plan Z1.1.11, P2-P4;
plan Z1.1.15, P1, P2).

Writes two outputs to GITHUB_OUTPUT:

- lock=true when anything in src/infra/adapters/tools/ changed (the locks, the generator's trust
  anchors and the code that reads the locks), docker/Dockerfile, or the lock of modules or its
  reader (LOCK_PATHS, LOCK_PREFIXES): the lockgen job then rebuilds every lock from the
  publishers and verifies every package of a module;
- platform=true when OS-dependent code or its tests changed (PLATFORM_PREFIXES,
  PLATFORM_PATHS: processes, signals, paths, the tool install, the network guard, the
  rendered bytes, the Python and dependency pins, ci.yml). Since plan Z1.5.0 every pull
  request runs macOS in the test matrix, so no job depends on it: ci-ok only checks that
  it is true or false.

On workflow_dispatch both are true, without git; ci.yml does not run on push. On
pull_request the checkout is the merge commit of the PR (fetch-depth 2), so the diff with
its first parent is the whole pull request against its base. git prints NUL-separated
paths (-z), because it would quote a path with non-ASCII bytes, and --no-renames, because
a moved lock would otherwise show only its new path.

Fails closed: an unknown event, a commit without two parents, a git error, an empty or
unreadable list of paths all exit 1, and lockgen and ci-ok then fail. Standard library
only: it runs on the runner's system python3 (3.12).
"""

import os
import re
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

# The whole tools package, not only the lock files: the code that decides which lock is
# read (lock.py, checkov_env.py) and how it is used (_fetch.py, install.py) can redirect
# a check as surely as an edited lock (implementation review r1, D1).
LOCK_PATHS = (
    "docker/Dockerfile",
    # The lock of modules and the code that decides which file is read (plan Z1.5.1a, D3).
    "src/infra/modules.lock.yaml",
    "src/infra/adapters/modules_lock.py",
)
LOCK_PREFIXES = ("src/infra/adapters/tools/",)
# Code that behaves differently per OS, and what pins Python and the dependencies (plan
# Z1.1.15, P1; research F10). tests/ci/test_changes.py fails when a file with an OS
# marker lies outside this list.
PLATFORM_PREFIXES = (
    "src/infra/adapters/tools/",
    "src/infra/adapters/fs/",  # the path guard: links and junctions differ per OS (Z1.2.2)
    # The AWS guard: file types, owner-only directories, process trees (Z1.2.4, U16).
    "src/infra/adapters/aws/",
    # The EU provider's guard: its profile file is read as a regular file only, like the
    # AWS guard's (plan Z1.2.5a, W-R11; Z1.2.5j).
    "src/infra/adapters/scaleway/",
    "src/infra/app/",
    "src/infra/cli/",
    "src/infra/domain/render/",  # the same bytes on every system (plan Z1.5.0, D5; Z1.5.5)
    "tests/tools/",
    "tests/cli/",
    "tests/adapters/",
    "tests/app/",
    "tests/sandbox/",  # the guard's manual probe on a sandbox (Z1.2.4c), not run in CI
    "tests/manual/",  # the approval probe: real terminals per OS (Z1.8.3a)
)
PLATFORM_PATHS = (
    "src/infra/adapters/terminal.py",  # isatty and GetConsoleMode per OS (Z1.8.3a, D7)
    "src/infra/domain/serialization.py",  # line ends and bytes of every file (Z1.5.0, D5)
    "tests/fs_links.py",
    "tests/conftest.py",
    "tests/network_guard.py",
    "tests/test_network_guard.py",
    "pyproject.toml",
    "uv.lock",
    ".python-version",
    ".github/workflows/ci.yml",
)
EVENTS = frozenset({"pull_request", "workflow_dispatch"})  # ci.yml has no push (P2)
TIMEOUT = 60.0
_UNSAFE = re.compile(r"[^A-Za-z0-9._/-]")

Run = Callable[[list[str]], bytes]


class ChangesError(Exception):
    """The changed files are unknown; the job fails."""


def is_lock(path: str) -> bool:
    return path in LOCK_PATHS or path.startswith(LOCK_PREFIXES)


def is_platform(path: str) -> bool:
    return path in PLATFORM_PATHS or path.startswith(PLATFORM_PREFIXES)


def classify(paths: Sequence[str]) -> tuple[bool, bool]:
    """(lock, platform) for the paths a pull request changes."""
    if not paths:
        msg = "the pull request changes no files"
        raise ChangesError(msg)
    return any(is_lock(path) for path in paths), any(is_platform(path) for path in paths)


def parse(output: bytes) -> list[str]:
    """The paths of ``git diff -z --name-only``: NUL-terminated, UTF-8, never quoted."""
    try:
        text = output.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        msg = "git printed a path that is not UTF-8"
        raise ChangesError(msg) from None
    if not text:
        return []
    if not text.endswith("\0"):
        msg = "git printed paths without a final NUL"
        raise ChangesError(msg)
    paths = text[:-1].split("\0")
    for path in paths:
        if not path or path.startswith(("/", '"')):
            msg = f"git printed an unexpected path: {_safe(path)!r}"
            raise ChangesError(msg)
    return paths


def changed_files(run: Run) -> list[str]:
    """The paths the merge commit HEAD changes against its first parent."""
    try:
        parents = run(["git", "rev-list", "--parents", "-n", "1", "HEAD"]).decode("ascii").split()
    except UnicodeDecodeError:
        msg = "git rev-list printed something that is not a commit list"
        raise ChangesError(msg) from None
    if len(parents) != 3:
        msg = f"HEAD has {len(parents) - 1} parents; a pull request checks out its merge commit"
        raise ChangesError(msg)
    return parse(run(["git", "diff", "-z", "--no-renames", "--name-only", "HEAD^1", "HEAD"]))


def _git(argv: list[str]) -> bytes:
    try:
        result = subprocess.run(argv, capture_output=True, timeout=TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        msg = f"{argv[1]} could not run: {type(exc).__name__}"
        raise ChangesError(msg) from None
    if result.returncode != 0:
        msg = f"git {argv[1]} failed with exit code {result.returncode}"
        raise ChangesError(msg)
    return result.stdout


def _safe(text: str) -> str:
    return _UNSAFE.sub("?", text)


def main(env: Mapping[str, str] = os.environ, run: Run = _git) -> int:
    try:
        event_name = env.get("EVENT_NAME", "")
        if event_name not in EVENTS:
            msg = f"EVENT_NAME must be one of {', '.join(sorted(EVENTS))}"
            raise ChangesError(msg)
        output = env.get("GITHUB_OUTPUT", "")
        if not output:
            msg = "GITHUB_OUTPUT is not set"
            raise ChangesError(msg)
        paths: list[str] = []
        if event_name == "pull_request":
            paths = changed_files(run)
            lock, platform = classify(paths)
        else:
            lock = platform = True
        with Path(output).open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(f"lock={str(lock).lower()}\nplatform={str(platform).lower()}\n")
    except ChangesError as exc:
        print(f"FAIL changes: {exc}")
        print(f"::error title=changes::{exc}")
        return 1
    print(f"lock={str(lock).lower()} platform={str(platform).lower()} ({event_name})")
    for path in sorted(path for path in paths if is_lock(path)):
        print(f"lock file changed: {_safe(path)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
