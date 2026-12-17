"""Links for the path guard tests (plan Z1.2.2, D11).

Creating a symbolic link can need developer mode or admin rights on Windows. Locally a
test then skips; in CI ``INFRA_REQUIRE_FS_LINKS=1`` turns the skip into a failure, so a
green ci-ok always means the guard was tested with real links (plan review U4).
"""

import os
import sys
from pathlib import Path

import pytest

REQUIRED = os.environ.get("INFRA_REQUIRE_FS_LINKS") == "1"


def unavailable(reason: str) -> None:
    if REQUIRED:
        pytest.fail(f"INFRA_REQUIRE_FS_LINKS=1 but {reason}")
    pytest.skip(reason)


def symlink(link: Path, target: Path, *, directory: bool = False) -> None:
    try:
        Path(link).symlink_to(target, target_is_directory=directory)
    except OSError as exc:
        unavailable(f"symbolic links cannot be created here ({type(exc).__name__})")


def hardlink(link: Path, target: Path) -> None:
    try:
        os.link(target, link)
    except OSError as exc:
        unavailable(f"hard links cannot be created here ({type(exc).__name__})")


def junction(link: Path, target: Path) -> None:
    """A directory junction; Windows only, and it needs no special rights there."""
    if sys.platform != "win32":
        pytest.skip("junctions exist only on Windows")
    else:
        import _winapi

        _winapi.CreateJunction(str(target), str(link))


def tree(root: Path) -> dict[str, bytes | str]:
    """Every entry below ``root``: the bytes of a file, "dir" or "link"."""
    found: dict[str, bytes | str] = {}
    for top, dirs, names in os.walk(root):
        for name in [*dirs, *names]:
            path = Path(top) / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink() or path.is_junction():
                found[rel] = "link"
            else:
                found[rel] = "dir" if path.is_dir() else path.read_bytes()
    return found
