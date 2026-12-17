"""``DecisionLog`` on the client repository: the queue before bootstrap (ADR-017; plan
Z1.11.7d, D1-D5, D12; conditions 1, 2, 4, 6-8, 10).

One file per entry, ``.infra/pending-log/<project>/_bootstrap/<NNNNNNNN>.json``, with the
entry's bytes; only the chain of the stage ``bootstrap`` (another chain is a ValueError, a
bug in the caller). ``create`` goes through ``create_new``: a temporary file and ``link``,
never over a name. The outcome follows D3: ``False`` is ``EXISTS``; a failure after which
the target name is still this write's (an error after ``link``, a partial file of the
fallback that could not be removed) is ``UNKNOWN``, which ``append_entry`` settles by
reading; any other failure is ``Failed`` with nothing at the name.

The listing reads names without following links: a canonical name of a regular file is an
entry, a temporary file of a write (strict pattern, regular file) is skipped, and any other
name is foreign (``GUARD-LOG-001`` in the chain's checks; fail-closed, no list of allowed
system files). ``create`` removes only its own temporary files: those
with one link older than ``STALE_AFTER_SECONDS``, and those whose write was interrupted
after ``link``, still a second link of their entry (same ``st_dev`` and ``st_ino``,
condition 2). Reading accepts that second link, so a read never ends with the generic
hard-link error for this state (condition 10). Listing and reading write nothing.

``remove`` deletes the copy of an entry that is already in the log bucket (plan Z1.11.7f,
D5): only a regular file under the entry's own name, with the caller's bytes and, once this
tool's temporary file of the entry is gone, one link. Anything else is ``LOG-FILE-001`` and
the file stays; a foreign name, a directory and an attribute of a file are never touched.

A regular file where the queue needs a directory is ``LOG-FILE-001`` on every system
(condition 1): Windows reports it as a missing path, so the directories are checked one by
one before any deeper path is used. A link or a junction on the way is ``INPUT-PATH-001``,
and a level listed in other letter case is ``CONTEXT-PATH-001`` (decision of 2026-12-02).
"""

import os
import stat
import time
from functools import partial
from pathlib import PurePosixPath
from typing import Final

from infra.adapters.fs.files import read_bytes
from infra.adapters.fs.paths import RepoRoot, inside, is_link, path_failure
from infra.adapters.fs.repo_files import (
    STALE_AFTER_SECONDS,
    Created,
    create_new,
    identity,
    make_dir,
)
from infra.domain.bootstrap.spec import BOOTSTRAP
from infra.domain.log.chain import Listed, Listing
from infra.domain.log.codec import MAX_ENTRY_BYTES, SOURCE
from infra.domain.log.keys import BOOTSTRAP_SEGMENT, ChainRef, check_seq
from infra.domain.log.local import (
    QUEUE_DIR,
    queue_chain_dir,
    queue_entry_seq,
    queue_path,
    queue_project_dir,
    queue_temp_seq,
)
from infra.domain.results import Failed, Finding, Location, sanitize_text
from infra.ports.decision_log import CreateOutcome

LOG_FILE: Final = "LOG-FILE-001"
SPELLING: Final = "CONTEXT-PATH-001"  # the code of stages.LocalEnvironmentFiles for the same
_SPELLED = (
    "A directory of the decision log queue is spelled on disk in other letter case than the "
    "tool writes it. Rename it as in location.path, then run the command again."
)
# Names in one directory of the queue; past it the listing fails instead of reading on.
MAX_QUEUE_NAMES: Final = 10_000
_TWO_LINKS: Final = 2  # an entry and its temporary file
_ADVICE = (
    " Remove the cause (permissions, free space, a file where the queue needs a directory),"
    " then run the command again."
)


_KEPT: Final = (
    " The file stays, and its entry is in the log bucket. Close the program that holds or"
    " changes the file, clear its read-only attribute or the other link, then run the command"
    " again."
)


def file_failure(rel: PurePosixPath, message: str, advice: str = _ADVICE) -> Failed:
    """``LOG-FILE-001`` at ``rel``."""
    return Failed(
        Finding(
            source=SOURCE,
            severity="error",
            code=LOG_FILE,
            message=message + advice,
            location=Location(path=rel.as_posix()),
        )
    )


def _spelling_failure(level: PurePosixPath) -> Failed:
    """``CONTEXT-PATH-001`` at ``level``, spelled as the tool writes it."""
    return Failed(
        Finding(
            source="context",
            severity="error",
            code=SPELLING,
            message=_SPELLED,
            location=Location(path=level.as_posix()),
        )
    )


def _other_case(part: str, names: list[str]) -> bool:
    """Whether ``part`` is missing from ``names`` but listed there in other letter case."""
    return part not in names and any(name.casefold() == part.casefold() for name in names)


def _write_failure(rel: PurePosixPath, exc: OSError) -> Failed:
    return file_failure(rel, f"The queue file could not be written ({type(exc).__name__}).")


def _regular(info: os.stat_result | None) -> bool:
    return info is not None and stat.S_ISREG(info.st_mode) and not is_link(info)


def _twins(first: os.stat_result, second: os.stat_result | None) -> bool:
    """Two names of one regular file that has exactly these two links."""
    return (
        _regular(first)
        and second is not None
        and _regular(second)
        and first.st_nlink == second.st_nlink == _TWO_LINKS
        and identity(first) == identity(second)
    )


class LocalDecisionQueue:
    """The queue of one project in the client repository at ``root``."""

    def __init__(self, root: RepoRoot, client: str, project: str) -> None:
        self._root = root
        self._chain = ChainRef(client, project, None, BOOTSTRAP)
        self._project_dir = queue_project_dir(project)
        self._chain_dir = queue_chain_dir(self._chain)

    @property
    def local_queue(self) -> bool:
        return True

    def _check(self, chain: ChainRef) -> None:
        if (chain.client, chain.project) != (self._chain.client, self._chain.project):
            msg = "the chain belongs to another project"
            raise ValueError(msg)
        if chain != self._chain:
            msg = "the local queue holds only the chain of the stage bootstrap"
            raise ValueError(msg)

    # --- reading the directories ----------------------------------------------------

    def _directory(self, rel: PurePosixPath) -> bool:
        """Whether the directory ``rel`` exists; each level is checked before the next and
        must be listed under exactly its name, the same on every system: ``_Bootstrap`` on a
        file system without letter case is never read as the queue."""
        current = self._root.path
        for index, part in enumerate(rel.parts, 1):
            level = PurePosixPath(*rel.parts[:index])
            try:
                names = [path.name for path in current.iterdir()]
            except FileNotFoundError:
                return False
            except OSError as exc:
                message = f"The queue directory cannot be checked ({type(exc).__name__})."
                raise file_failure(level, message) from None
            if part not in names:
                if _other_case(part, names):
                    raise _spelling_failure(level)
                return False
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                return False
            except OSError as exc:
                message = f"The queue directory cannot be checked ({type(exc).__name__})."
                raise file_failure(level, message) from None
            if is_link(info):
                raise path_failure("The path goes through a link or a junction.", level)
            if not stat.S_ISDIR(info.st_mode):
                raise file_failure(level, "A file is where the queue needs a directory.")
        return True

    def _names(self, rel: PurePosixPath) -> list[str]:
        names: list[str] = []
        try:
            with os.scandir(inside(self._root, rel)) as entries:
                for entry in entries:
                    if len(names) == MAX_QUEUE_NAMES:
                        message = f"The queue directory has more than {MAX_QUEUE_NAMES} names."
                        raise file_failure(rel, message)
                    names.append(entry.name)
        except FileNotFoundError:
            return []  # removed after the check: an empty queue
        except OSError as exc:
            message = f"The queue directory cannot be listed ({type(exc).__name__})."
            raise file_failure(rel, message) from None
        return sorted(names)

    def _lstat(self, rel: PurePosixPath, name: str) -> os.stat_result | None:
        try:
            return (self._root.path.joinpath(*rel.parts) / name).lstat()
        except FileNotFoundError:
            return None  # removed after the listing
        except OSError as exc:
            message = f"A name in the queue cannot be checked ({type(exc).__name__})."
            raise file_failure(rel, message) from None

    def _chain_names(self) -> tuple[list[int], list[str]]:
        """The numbers of the entries and the foreign names below the chain's directory."""
        seqs: list[int] = []
        foreign: list[str] = []
        if not self._directory(self._chain_dir):
            return seqs, foreign
        for name in self._names(self._chain_dir):
            info = self._lstat(self._chain_dir, name)
            if info is None:
                continue
            regular = _regular(info)
            seq = queue_entry_seq(name)
            if regular and seq is not None:
                seqs.append(seq)
            elif not (regular and queue_temp_seq(name) is not None):
                foreign.append(f"{BOOTSTRAP_SEGMENT}/{name}")
        return seqs, foreign

    def _listing(self, seqs: list[int], foreign: list[str]) -> Listing:
        entries = tuple(Listed(self._chain, seq, 1, False, None) for seq in sorted(seqs))
        return Listing(entries, tuple(sanitize_text(name) for name in sorted(foreign)))

    def list_chain(self, chain: ChainRef) -> Listing:
        """Foreign names only below ``_bootstrap/``, the chain's prefix (condition 4)."""
        self._check(chain)
        return self._listing(*self._chain_names())

    def list_project(self) -> Listing:
        """Foreign names below ``.infra/pending-log/<project>/``, e.g. a directory of
        another stage (condition 4). Names are relative to that directory. The chain's
        directory in other letter case (``_Bootstrap``) holds a real queue: it is
        ``CONTEXT-PATH-001`` with the advice to rename it, as with ``STAGE``, never a foreign
        name to remove (decision of 2026-12-02 after impl-rv r1)."""
        if not self._directory(self._project_dir):
            return Listing((), ())
        seqs: list[int] = []
        foreign: list[str] = []
        names = self._names(self._project_dir)
        if _other_case(BOOTSTRAP_SEGMENT, names):
            raise _spelling_failure(self._chain_dir)
        for name in names:
            if name == BOOTSTRAP_SEGMENT:
                seqs, below = self._chain_names()
                foreign.extend(below)
            elif self._lstat(self._project_dir, name) is not None:
                foreign.append(name)
        return self._listing(seqs, foreign)

    def _own_temps(self, seq: int, opened: os.stat_result) -> list[str]:
        """The second link of entry ``seq`` when it is this tool's temporary file of it,
        left by a write interrupted after ``link`` (condition 10)."""
        return [
            name
            for name in self._names(self._chain_dir)
            if queue_temp_seq(name) == seq and _twins(opened, self._lstat(self._chain_dir, name))
        ]

    def _own_temp(self, seq: int, opened: os.stat_result) -> bool:
        return bool(self._own_temps(seq, opened))

    def read(self, chain: ChainRef, seq: int) -> bytes | None:
        self._check(chain)
        check_seq(seq)
        if not self._directory(self._chain_dir):
            return None
        return read_bytes(
            self._root,
            queue_path(chain, seq),
            MAX_ENTRY_BYTES,
            file_failure,
            links_ok=partial(self._own_temp, seq),
        )

    # --- writing ------------------------------------------------------------------------

    def _make_dirs(self) -> None:
        for rel in (QUEUE_DIR.parent, QUEUE_DIR, self._project_dir, self._chain_dir):
            if self._directory(rel):
                continue
            try:
                make_dir(self._root, rel, None)
            except FileExistsError:
                if not self._directory(rel):  # another writer made it; a file is checked
                    raise file_failure(rel, "The queue directory could not be created.") from None
            except OSError as exc:
                message = f"The queue directory could not be created ({type(exc).__name__})."
                raise file_failure(rel, message) from None

    def _sweep(self) -> None:
        """Remove this tool's temporary files that no write uses (D4, condition 2)."""
        cutoff = time.time() - STALE_AFTER_SECONDS
        for name in self._names(self._chain_dir):
            seq = queue_temp_seq(name)
            info = None if seq is None else self._lstat(self._chain_dir, name)
            if seq is None or info is None or not _regular(info):
                continue  # a foreign name is reported, never removed
            if info.st_nlink == 1:
                if info.st_mtime >= cutoff:
                    continue  # a write may still be using it
            elif not _twins(info, self._lstat(self._chain_dir, f"{seq:08d}.json")):
                continue
            try:
                inside(self._root, self._chain_dir / name).unlink()
            except OSError:
                continue

    def create(self, chain: ChainRef, seq: int, data: bytes) -> CreateOutcome:
        self._check(chain)
        rel = queue_path(chain, seq)
        self._make_dirs()
        self._sweep()
        created: Created = []
        try:
            done = create_new(self._root, rel, data, _write_failure, created)
        except (Failed, OSError) as exc:
            if any(made.rel == rel for made in created):
                return CreateOutcome.UNKNOWN  # the name may be this write's: read it (D3)
            if isinstance(exc, Failed):
                raise
            raise _write_failure(rel, exc) from None
        return CreateOutcome.CREATED if done else CreateOutcome.EXISTS

    # --- removing a sent copy (plan Z1.11.7f, D5) -------------------------------------------

    def _sent_file(self, rel: PurePosixPath, seq: int) -> os.stat_result | None:
        """The entry's file when only this tool's names lead to it; None when it is gone."""
        info = self._lstat(rel.parent, rel.name)
        if info is None:
            return None
        if not _regular(info):
            raise file_failure(rel, "The sent entry's name is not a regular file.", _KEPT)
        if info.st_nlink > 1 and not self._own_temps(seq, info):
            raise file_failure(rel, "The sent entry's file has another hard link.", _KEPT)
        return info

    def remove(self, chain: ChainRef, seq: int, data: bytes) -> None:
        self._check(chain)
        rel = queue_path(chain, seq)
        if not self._directory(self._chain_dir):
            return
        before = self._sent_file(rel, seq)
        found = None if before is None else self.read(chain, seq)
        if before is None or found is None:
            return
        if found != data:
            raise file_failure(rel, "The sent entry's file holds other bytes now.", _KEPT)
        try:
            for name in self._own_temps(seq, before):
                inside(self._root, self._chain_dir / name).unlink(missing_ok=True)
            now = self._sent_file(rel, seq)
            if now is None:
                return
            same = (identity(now), now.st_size, now.st_mtime_ns) == (
                identity(before),
                before.st_size,
                before.st_mtime_ns,
            )
            # st_nlink repeats the check of _sent_file, where one more link of this write's own
            # temporary files is allowed: they are gone by now, so any other link is foreign.
            if not same or now.st_nlink != 1:
                raise file_failure(rel, "The sent entry's file changed just now.", _KEPT)
            inside(self._root, rel).unlink(missing_ok=True)
        except OSError as exc:
            message = f"The sent entry's file could not be removed ({type(exc).__name__})."
            raise file_failure(rel, message, _KEPT) from None
