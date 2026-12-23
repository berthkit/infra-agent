"""``GeneratedFiles`` on the local file system: the write of ``infra render`` (plan Z1.5.9c,
D2, D3, D4, D8).

One write, in this order: (1) every name belongs to ``GENERATED_FILES`` and the directory
is exactly ``projects/<p>/envs/<e>/stages/<s>/generated``, each level spelled as on disk;
(2) ``generated`` is made when it is missing, below the existing directory of the stage, and
no level is a link or a junction; (3) every file goes to its own temporary file
``.<name>.infra-tmp-<hex>`` in ``generated/`` (an exclusive create, 64 random bits, the
handle checked, ``fsync``), all of them before the first replacement; (4) every target is
missing or a regular file, and on Windows not read-only; (5) ``names.lock.yaml`` is read
again and must still be the lock the render read; (6) ``os.replace`` puts the lock first, then the
other files by name and ``modules.yaml`` last (plan Z1.5.1b, D4), each target checked right
before and its identity and path right after;
(7) only the temporary files of this call are removed, and the ``generated`` it made when
nothing was replaced, never recursively; a temporary file counts as gone only below the same
``generated`` as in (2) (plan Z1.5.9e, E5).

Without ``RENDER-WRITE-001`` among the findings the repository is as it was before the call;
with it at most the files of this ``generated/`` changed. A failure, an interruption or an
unexpected error from the first attempt to replace a file to the return, the final clean-up
included, carries it: an interruption or another error comes as ``LeftBehind`` (E4). Bounds:
a run killed without a result, an interruption after the return, and one during the clean-up
after an error or after an earlier interruption. And one, on every system, for a process that may
write in the directory of the stage: the replacement goes by path, so a window stays between the
last check and ``os.replace``; swapping ``generated`` for a link or a junction in that window
can move one file of the closed set of names outside the repository before the check after
the replacement reports it (``INPUT-PATH-001`` with ``RENDER-WRITE-001``; ``dir_fd`` later).
A finding names the kind of an error and a path of the closed set, never ``str(exc)`` or a
temporary name.
"""

import os
import re
import secrets
import stat
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Final

from infra.adapters.fs.environment import levels
from infra.adapters.fs.files import read_bytes
from infra.adapters.fs.paths import RepoRoot, check_opened, inside, is_link, path_failure
from infra.adapters.fs.repo_files import TEMP_SUFFIX, UNKNOWN, Made, identity, make_dir
from infra.domain.render.generated import GENERATED_FILES, LOCK_FILE
from infra.domain.render.modules import MODULES_FILE
from infra.domain.repo_paths import parts_problem, segment_problem
from infra.domain.results import Failed, Finding, LeftBehind, Location
from infra.domain.yaml_input import MAX_BYTES

WRITE: Final = "RENDER-WRITE-001"
SOURCE: Final = "render"
_SHAPE: Final = ("projects", None, "envs", None, "stages", None, "generated")
# A closed pattern on top of the closed set: no separator, no "..", no upper case.
_NAME: Final = re.compile(r"\.?[a-z0-9_]+(?:[.-][a-z0-9_]+)*")
_NOT_OURS: Final = (
    "The write of generated/ got a name or a directory that is not one of the files of infra;"
    " nothing was written. Reinstall infra from a release."
)
_SPELLED: Final = (
    "A directory on the way to generated/ is spelled on disk in other letter case than infra "
    "writes it. Rename it as in location.path."
)
_ADVICE: Final = (
    " Close a program that holds the file (Windows), check the permissions, the read-only"
    " attribute and the free space, then run infra render again; do not run tofu before it"
    " succeeds."
)
_NOTHING: Final = " Nothing was replaced."
_PARTLY: Final = (
    " The files before it were replaced, so generated/ is partly new; a later successful"
    " render writes all of them."
)
_LOCK_CHANGED: Final = (
    "names.lock.yaml changed since infra render read it, so it was not replaced."
    " Run infra render again."
)
_NOT_REGULAR: Final = "The entry at the name of this file is a directory or not a regular file."
_READ_ONLY: Final = "The file is read-only."
_NOT_WRITTEN: Final = (
    "The file changed while it was being written: the file at this name was not written by"
    " infra; inspect it."
)
_TEMP_LEFT: Final = (
    "A temporary file .<name>.infra-tmp-<hex> of this file could not be removed after an"
    " error; remove it and do not commit it."
)
_THROUGH_LINK: Final = (
    "The temporary file of this file was opened through a link; on Windows an empty file may"
    " have been made at its target: inspect and remove it."
)
_STOPPED: Final = (
    "Writing generated/ stopped at this file; it and the files before it may be replaced, so"
    " generated/ may be partly new."
)
_STOPPED_LAST: Final = "Writing generated/ stopped while cleaning up after every file was replaced."
_DIR_LEFT: Final = (
    "The directory generated/ this run made could not be removed after an error; remove it"
    " when it is empty."
)


def temp_name(name: str) -> str:
    """The temporary name of ``name``: 64 random bits from ``secrets`` (D8)."""
    return f".{name}{TEMP_SUFFIX}{secrets.token_hex(8)}"


def _ordered(directory: PurePosixPath, files: Mapping[str, bytes]) -> list[str]:
    """Phase 1: the names in the order of the write, the lock first and the
    manifest of modules last; ``Failed`` otherwise."""
    parts, names = directory.parts, list(files)
    shaped = len(parts) == len(_SHAPE) and all(
        fixed is None or part == fixed for part, fixed in zip(parts, _SHAPE, strict=True)
    )
    usable = all(
        type(name) is str
        and name in GENERATED_FILES
        and _NAME.fullmatch(name) is not None
        and segment_problem(name) is None
        and type(files[name]) is bytes
        for name in names
    )
    if not shaped or parts_problem(directory) is not None or not usable:
        raise path_failure(_NOT_OURS, None, "")
    if len(set(names)) != len(names) or not {LOCK_FILE, MODULES_FILE} <= set(names):
        raise path_failure(_NOT_OURS, None, "")
    rest = sorted(set(names) - {LOCK_FILE, MODULES_FILE})
    return [LOCK_FILE, *rest, MODULES_FILE]


class _Write:
    """The state of one write: its temporary files, in the order of the replacement, how
    many files may be replaced and the identity of ``generated``."""

    def __init__(self, root: RepoRoot, directory: PurePosixPath) -> None:
        self.root = root
        self.directory = directory
        self.temps: list[Made] = []  # rel: the target; path: the temporary file
        self.replaced = 0  # counted before os.replace, taken back on its OSError (E4)
        self.home = UNKNOWN  # the identity of generated from phase 2 (E5)

    def failure(self, rel: PurePosixPath, message: str) -> Finding:
        tail = _NOTHING if self.replaced == 0 else _PARTLY
        return Finding(
            source=SOURCE,
            severity="error",
            code=WRITE,
            message=message + tail + _ADVICE,
            location=Location(path=rel.as_posix()),
        )

    def stopped(self) -> Finding:
        """E4: an interruption or an unexpected error after the first attempt to replace."""
        rel, message = (
            (self.temps[0].rel, _STOPPED) if self.temps else (self.directory, _STOPPED_LAST)
        )
        location = Location(path=rel.as_posix())
        return Finding(
            source=SOURCE,
            severity="error",
            code=WRITE,
            message=message + _ADVICE,
            location=location,
        )

    def os_failure(self, rel: PurePosixPath, verb: str, exc: OSError) -> Failed:
        kind = type(exc).__name__
        return Failed(self.failure(rel, f"The entry at this path could not be {verb} ({kind})."))

    def made_directory(self) -> Made | None:
        """Phase 2: ``generated`` as it is, or made now (its entry, for the clean-up)."""
        path = inside(self.root, self.directory)
        found = levels(self.root, self.directory, _SPELLED)
        if isinstance(found, Finding):
            raise Failed(found)
        if found not in ((), (self.directory,)):
            raise path_failure(
                "The directory of the stage is missing; nothing was written.",
                self.directory.parent,
                " Restore the stage, then render it again.",
            )
        if not found:
            try:
                info = path.lstat()
            except OSError as exc:
                raise self.os_failure(self.directory, "checked", exc) from None
            if is_link(info):  # a junction is a directory to S_ISDIR (Security 4)
                raise path_failure("The path goes through a link or a junction.", self.directory)
            if not stat.S_ISDIR(info.st_mode):
                raise Failed(self.failure(self.directory, "generated is not a directory."))
            self.home = identity(info)
            return None
        made: list[Made] = []
        try:
            make_dir(self.root, self.directory, made)
        except OSError as exc:
            raise self.os_failure(self.directory, "made", exc) from None
        except Failed as exc:  # after mkdir: remove it, or report what may be left
            if made and not _removed(made[0]):
                raise Failed(*exc.findings, self.failure(self.directory, _DIR_LEFT)) from None
            raise
        self.home = made[0].identity
        return made[0]

    def prepare(self, name: str, data: bytes) -> None:
        """Phase 3: ``data`` in a new temporary file of ``name``; no target changes."""
        rel = self.directory / name
        temp_rel = self.directory / temp_name(name)
        path = self.root.path.joinpath(*temp_rel.parts)
        own = Made(rel, path, data)
        self.temps.append(own)
        try:
            handle = path.open("xb")
        except OSError as exc:
            self.temps.remove(own)
            raise self.os_failure(rel, "written", exc) from None
        try:  # an OSError of fstat or of closing the handle too (impl-rv r1, Security 2)
            with handle:
                own.identity = identity(os.fstat(handle.fileno()))
                try:
                    check_opened(self.root, temp_rel, path, handle.fileno(), single_link=True)
                except Failed:  # the finding of check_opened names the temporary file
                    changed = path_failure(
                        "The temporary file of this file changed while it was being opened;"
                        " nothing was written to it.",
                        rel,
                    )
                    raise Failed(*changed.findings, self.failure(rel, _THROUGH_LINK)) from None
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise self.os_failure(rel, "written", exc) from None

    def same_lock(self, lock_before: bytes | None) -> None:
        """Phase 5 (D4): the lock on disk is still the one the render read."""
        rel = self.directory / LOCK_FILE

        def unreadable(_rel: PurePosixPath, message: str) -> Failed:
            return Failed(self.failure(rel, message))

        if read_bytes(self.root, rel, MAX_BYTES, unreadable) != lock_before:
            raise Failed(self.failure(rel, _LOCK_CHANGED))

    def target(self, rel: PurePosixPath) -> Path:
        """Phase 4: the target is missing or a regular file, and not read-only (Windows)."""
        path = inside(self.root, rel)
        try:
            info = path.lstat()
        except FileNotFoundError:
            return path
        except OSError as exc:
            raise self.os_failure(rel, "checked", exc) from None
        if not stat.S_ISREG(info.st_mode):
            raise Failed(self.failure(rel, _NOT_REGULAR))
        if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_READONLY:
            raise Failed(self.failure(rel, _READ_ONLY))
        return path

    def replace_all(self) -> None:
        """Phase 6: every failure after the first replacement carries ``RENDER-WRITE-001``."""
        for own in list(self.temps):
            try:
                self._replace(own)
            except Failed as exc:
                if self.replaced and all(f.code != WRITE for f in exc.findings):
                    stop = self.failure(own.rel, "Writing generated/ stopped at this file.")
                    raise Failed(*exc.findings, stop) from None
                raise

    def _replace(self, own: Made) -> None:
        target = self.target(own.rel)
        self.replaced += 1  # before the call: an interruption may come after the replacement
        try:
            own.path.replace(target)
        except OSError as exc:
            self.replaced -= 1
            raise self.os_failure(own.rel, "replaced", exc) from None
        self.temps.remove(own)
        try:
            info: os.stat_result | None = target.lstat()
        except OSError:
            info = None
        if info is None or is_link(info) or identity(info) != own.identity:
            raise path_failure(_NOT_WRITTEN, own.rel)
        inside(self.root, own.rel)

    def clean(self, made: Made | None) -> list[Finding]:
        """Phase 7: remove the temporary files of this call, and ``made`` when nothing was
        replaced; only at the same identity, never a link or its target. The findings of
        what stayed."""
        found = [
            self.failure(own.rel, _TEMP_LEFT) for own in self.temps if not _removed(own, self.home)
        ]
        if made is not None and self.replaced == 0 and not _removed(made):
            found.append(self.failure(self.directory, _DIR_LEFT))
        return found


def _removed(own: Made, home: tuple[int, int] | None = None) -> bool:
    """Whether ``own`` (a file, or a directory without ``data``) is gone: removed now, missing
    or not this call's entry any more; a directory only by ``rmdir``. Missing counts only
    below a real directory, and with ``home`` (``generated`` for a temporary file) only
    below that one: an unknown identity is never the same (plan Z1.5.9e, E5)."""
    try:
        info = own.path.lstat()
    except FileNotFoundError:
        try:
            above = own.path.parent.lstat()
        except OSError:
            return False
        real = stat.S_ISDIR(above.st_mode) and not is_link(above)
        return real and (home is None or (home != UNKNOWN and identity(above) == home))
    except OSError:
        return False
    if own.identity == UNKNOWN:
        return False  # made by this call, but its identity is unknown: never removed
    if is_link(info) or identity(info) != own.identity:
        return True  # not this call's entry: never touched
    try:
        if own.data is None:
            own.path.rmdir()
        else:
            own.path.unlink()
    except OSError:
        return False
    return True


def replace_generated(
    root: RepoRoot, directory: PurePosixPath, files: Mapping[str, bytes], lock_before: bytes | None
) -> None:
    """The port ``GeneratedFiles`` (D2); raises ``Failed``, and ``LeftBehind`` when an
    interruption or an unexpected error came after the first attempt to replace or left
    something behind (E4)."""
    names = _ordered(directory, files)
    write = _Write(root, directory)
    made = write.made_directory()
    try:
        for name in names:
            write.prepare(name, files[name])
        for own in write.temps:
            write.target(own.rel)
        write.same_lock(lock_before)  # right before the replacements (impl-rv r1, Security 7)
        write.replace_all()
        left = write.clean(made)  # in the try too: an interruption here (Security 2)
    except Failed as exc:
        raise Failed(*exc.findings, *write.clean(made)) from None
    except BaseException as exc:
        found = write.clean(made)
        if write.replaced:
            found.insert(0, write.stopped())
        if not found:
            raise
        raise LeftBehind(exc, *found) from exc
    if left:  # unreachable today: after all replacements no temporary file is left
        raise Failed(*left)
