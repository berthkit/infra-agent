"""``RepoFiles`` on the local file system (plan Z1.2.2, D5 and D6).

Writing never overwrites: the content goes to a temporary file in the same directory,
which is then hard-linked to the target name. ``link`` fails when the name exists, also
as a dangling link, so a file that appears meanwhile is kept. Where the file system has
no hard links (exFAT, some network shares, host directories in a container), an
exclusive create is the fallback; the handle is checked before any content is written.
"""

import errno
import os
import re
import secrets
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from infra.adapters.fs.files import open_regular, read_text
from infra.adapters.fs.paths import (
    RepoRoot,
    check_opened,
    client_level_above,
    inside,
    is_link,
    path_failure,
)
from infra.domain.client_repo import (
    FILES,
    SKIPPED_DIRECTORIES,
    IgnoreScan,
    NestedIgnore,
)
from infra.domain.repo_paths import segment_problem
from infra.domain.results import Failed, Finding, Location
from infra.domain.tenancy.check import CLIENT_FILE
from infra.domain.yaml_input import MAX_BYTES

WRITE_CODE: Final = "INIT-WRITE-001"
GITIGNORE_NAME: Final = ".gitignore"
# Design limits of the scan (plan Z1.2.2, N2): past them the scan reports itself as
# incomplete instead of walking a home directory or a monorepo to the end.
MAX_SCAN_ENTRIES: Final = 10_000
MAX_SCAN_DEPTH: Final = 16
# Temporary files of a run still in progress are younger than this (plan Z1.2.2, N3).
STALE_AFTER_SECONDS: Final = 3600
TEMP_SUFFIX: Final = ".infra-tmp-"
_TEMP_NAME = re.compile(
    "|".join(re.escape(f".{rel.name}{TEMP_SUFFIX}") + "[0-9a-f]{16}" for rel, _ in FILES)
)
# link() errors that mean "this file system has no hard links" (plan Z1.2.2, D6, N4).
# Windows reports ERROR_INVALID_FUNCTION and ERROR_NOT_SUPPORTED as EINVAL, so it is
# matched by winerror. Access denied is ambiguous; the fallback then fails on its own.
_NO_LINK_ERRNOS = frozenset(
    {errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV, errno.EMLINK, errno.EACCES}
)
_NO_LINK_WINERRORS = frozenset({1, 5, 17, 50})


def _write_failure(rel: PurePosixPath, exc: OSError) -> Failed:
    return Failed(
        Finding(
            source="init",
            severity="error",
            code=WRITE_CODE,
            message=(
                f"The file could not be written ({type(exc).__name__}); it was not created."
                " Check the permissions and the free space, then run infra init again."
            ),
            location=Location(path=rel.as_posix()),
        )
    )


def no_hard_links(exc: OSError) -> bool:
    """Whether ``exc`` from ``os.link`` means the file system has no hard links."""
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        return winerror in _NO_LINK_WINERRORS
    return exc.errno in _NO_LINK_ERRNOS


def _remove(path: Path, created: Created | None) -> None:
    """Remove a file this write created; it stays on ``created`` when it cannot be removed."""
    try:
        path.unlink(missing_ok=True)
    except OSError:
        return
    if created is not None:
        created[:] = [made for made in created if made.path != path]


def identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


UNKNOWN: Final = (-1, -1)  # the identity of an entry not yet taken: never removed


@dataclass(eq=False)
class Made:
    """One entry a write created, or is about to create, and has not removed (plan
    Z1.3.10c, D2, D13, R3). It is on the list before the call that creates it, so an
    interruption right after that call still finds it (impl-rv r1, 2); ``identity`` is
    ``UNKNOWN`` until taken from the handle or ``lstat``; ``data`` is the bytes of a file,
    None for a directory."""

    rel: PurePosixPath
    path: Path
    data: bytes | None
    identity: tuple[int, int] = UNKNOWN


type Created = list[Made]
WriteFailure = Callable[[PurePosixPath, OSError], Failed]


def track(created: Created | None, made: Made) -> Made:
    if created is not None:
        created.append(made)
    return made


def forget(created: Created | None, made: Made) -> None:
    """The call that was to create ``made`` failed: nothing of this write is at its name."""
    if created is not None and made in created:
        created.remove(made)


def create_new(
    root: RepoRoot,
    rel: PurePosixPath,
    data: bytes,
    failure: WriteFailure,
    created: Created | None = None,
) -> bool:
    """Create the file ``rel`` with ``data``, never over an existing name; False (and no
    change) when the name exists. ``failure`` gives the caller's error of a write (D13);
    ``created`` collects the files this call left on disk, the temporary file included
    when it could not be removed, each before the call that creates it."""
    target = inside(root, rel)
    temp_rel = rel.parent / f".{rel.name}{TEMP_SUFFIX}{secrets.token_hex(8)}"
    temp = inside(root, temp_rel)
    own_temp = track(created, Made(temp_rel, temp, data))
    try:
        handle = temp.open("xb")
    except OSError as exc:
        forget(created, own_temp)
        raise failure(rel, exc) from None
    try:
        with handle:
            own_temp.identity = identity(os.fstat(handle.fileno()))
            check_opened(root, temp_rel, temp, handle.fileno(), single_link=True)
            try:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            except OSError as exc:
                raise failure(rel, exc) from None
        inside(root, rel)
        own = track(created, Made(rel, target, data, own_temp.identity))
        try:
            os.link(temp, target)
        except FileExistsError:
            forget(created, own)
            inside(root, rel)  # a link at the target is INPUT-PATH-001 (U8)
            return False
        except OSError as exc:
            forget(created, own)
            if no_hard_links(exc):
                return _create_exclusive(root, rel, target, data, failure, created)
            raise failure(rel, exc) from None
        _check_linked(root, rel, target, temp, failure)
        return True
    finally:
        _remove(temp, created)


def _check_linked(
    root: RepoRoot, rel: PurePosixPath, target: Path, temp: Path, failure: WriteFailure
) -> None:
    try:
        linked = target.lstat()
        written = temp.lstat()
    except OSError as exc:
        raise failure(rel, exc) from None
    if identity(linked) != identity(written):
        raise path_failure(
            "The file changed while it was being written: the file at this name was not"
            " written by infra; inspect it.",
            rel,
        )
    inside(root, rel)


def _create_exclusive(
    root: RepoRoot,
    rel: PurePosixPath,
    target: Path,
    data: bytes,
    failure: WriteFailure,
    created: Created | None,
) -> bool:
    own = track(created, Made(rel, target, data))
    try:
        handle = target.open("xb")
    except FileExistsError:
        forget(created, own)
        inside(root, rel)
        return False
    except OSError as exc:
        forget(created, own)
        raise failure(rel, exc) from None
    done = False
    try:
        with handle:
            own.identity = identity(os.fstat(handle.fileno()))
            # Before any content: a swapped link gets no data (plan Z1.2.2, N5).
            check_opened(root, rel, target, handle.fileno(), single_link=True)
            try:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            except OSError as exc:
                raise failure(rel, exc) from None
        done = True
    finally:
        if not done:
            _remove(target, created)
    return True


def make_dir(root: RepoRoot, rel: PurePosixPath, created: Created | None) -> None:
    """Create one directory and take its identity (plan Z1.3.10c, R2): a link or another
    entry at the name right after ``mkdir`` is not this call's, so it is listed, never
    removed. The entry is on ``created`` before ``mkdir`` (impl-rv Z1.3.10c r1, 2). Raises
    ``OSError`` from ``mkdir`` and ``Failed`` (``INPUT-PATH-001``) for a changed entry."""
    path = inside(root, rel)
    made = track(created, Made(rel, path, None))
    try:
        path.mkdir()
    except OSError:
        forget(created, made)
        raise
    try:
        info: os.stat_result | None = path.lstat()
    except OSError:
        info = None
    ours = info is not None and not is_link(info) and stat.S_ISDIR(info.st_mode)
    if info is not None and ours:
        made.identity = identity(info)
    if not ours:
        raise path_failure("The directory changed while it was being created.", rel)
    inside(root, rel)


class LocalRepoFiles:
    """The client repository at ``root``."""

    def __init__(self, root: RepoRoot) -> None:
        self._root = root

    def read_existing(self, rel: PurePosixPath) -> str | None:
        path = inside(self._root, rel)
        try:
            path.lstat()
        except FileNotFoundError:
            return None
        except OSError:
            pass  # read_text reports it
        return read_text(self._root, rel)

    def exists(self, rel: PurePosixPath) -> bool:
        return os.path.lexists(inside(self._root, rel))

    def create_new(self, rel: PurePosixPath, data: bytes) -> bool:
        return create_new(self._root, rel, data, _write_failure)

    def scan_nested_gitignores(self) -> IgnoreScan:
        found: list[NestedIgnore] = []
        visited = 0
        complete = True
        # (directory, its path relative to the root or None once a name breaks the rules)
        stack: list[tuple[Path, PurePosixPath | None, int]] = [
            (self._root.path, PurePosixPath(), 0)
        ]
        while stack:
            directory, rel, depth = stack.pop()
            try:
                entries = os.scandir(directory)
            except OSError:
                complete = False  # fail-visible: an unlisted directory (review D3)
                continue
            with entries:
                for entry in entries:
                    visited += 1
                    if visited > MAX_SCAN_ENTRIES:
                        found.sort(key=lambda item: (item.path is None, str(item.path)))
                        return IgnoreScan(files=tuple(found), complete=False)
                    if not self._scan_entry(entry, rel, depth, stack, found):
                        complete = False
        found.sort(key=lambda item: (item.path is None, str(item.path)))
        return IgnoreScan(files=tuple(found), complete=complete)

    def _scan_entry(
        self,
        entry: os.DirEntry[str],
        rel: PurePosixPath | None,
        depth: int,
        stack: list[tuple[Path, PurePosixPath | None, int]],
        found: list[NestedIgnore],
    ) -> bool:
        """Look at one entry; False when it could not be checked (scan incomplete)."""
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError:
            return False
        if is_link(info):
            return True
        child = (
            rel / entry.name if rel is not None and segment_problem(entry.name) is None else None
        )
        if stat.S_ISDIR(info.st_mode):
            if entry.name in SKIPPED_DIRECTORIES:
                return True
            if depth + 1 > MAX_SCAN_DEPTH:
                return False
            stack.append((Path(entry.path), child, depth + 1))
        elif entry.name == GITIGNORE_NAME and depth > 0:
            # A pipe or device named .gitignore is reported as unreadable, never opened.
            text = self._read_nested(child, entry) if stat.S_ISREG(info.st_mode) else None
            found.append(NestedIgnore(path=child, text=text))
        return True

    def _read_nested(self, rel: PurePosixPath | None, entry: os.DirEntry[str]) -> str | None:
        if rel is not None:
            try:
                return read_text(self._root, rel)
            except Failed:
                return None
        # A name that cannot be shown: read the regular file directly, with the same
        # limits and the same check that the handle is the file the name points to.
        path = Path(entry.path)
        try:
            with open_regular(path) as handle:
                opened = os.fstat(handle.fileno())
                named = path.lstat()
                same = (opened.st_dev, opened.st_ino) == (named.st_dev, named.st_ino)
                if not same or is_link(named) or opened.st_nlink > 1:
                    return None
                raw = handle.read(MAX_BYTES + 1)
        except OSError:
            return None
        if len(raw) > MAX_BYTES:
            return None
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def has_client_file(self) -> bool:
        path = inside(self._root, CLIENT_FILE)
        return os.path.lexists(path)

    def parent_client_level(self) -> int | None:
        return client_level_above(self._root.path)

    def remove_stale_temp_files(self) -> list[PurePosixPath]:
        removed: list[PurePosixPath] = []
        cutoff = time.time() - STALE_AFTER_SECONDS
        try:
            with os.scandir(self._root.path) as entries:
                names = sorted(entry.name for entry in entries if _TEMP_NAME.fullmatch(entry.name))
        except OSError:
            return removed
        for name in names:
            # The name matched a fixed pattern and lies directly in the root, so the only
            # component to check is the entry itself: a link is skipped, not followed.
            rel = PurePosixPath(name)
            path = self._root.path / name
            try:
                info = path.lstat()
            except OSError:
                continue
            if is_link(info) or not path.is_file() or info.st_nlink != 1:
                continue
            if info.st_mtime >= cutoff:
                continue
            try:
                path.unlink()
            except OSError:
                continue
            removed.append(rel)
        return removed
