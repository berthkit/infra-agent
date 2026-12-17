"""Reading human-edited YAML files from the client repository (Z1.1b.1, ADR-028).

The file system side of ``infra.domain.yaml_input``: the size limit, encoding and BOM
rules for reading live here, and parsing stays in the domain. Every read goes through
the path guard (plan Z1.2.2, D5): no links, junctions or hard links below the root.
"""

import errno
import os
import stat
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from infra.adapters.fs.paths import (
    HARD_LINK_ADVICE,
    RepoRoot,
    check_opened,
    inside,
    path_failure,
)
from infra.domain.results import Failed, Finding
from infra.domain.yaml_input import MAX_BYTES, READ, Parsed, finding, parse

# O_NONBLOCK: opening a named pipe (FIFO) for reading returns at once instead of waiting
# for a writer, so a FIFO swapped in after the checks cannot hang a command; for a regular
# file the flag changes nothing (implementation review Z1.2.2, D1). O_NOFOLLOW (POSIX)
# refuses a link swapped in as the last component with ELOOP, and O_NOCTTY keeps a
# terminal device from becoming the controlling terminal (review r2, P2). Windows has
# neither flag; check_opened covers it after the open.
_READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NOCTTY", 0)
    | getattr(os, "O_BINARY", 0)
)


def open_regular(path: Path) -> BinaryIO:
    """Open ``path`` for reading; raises ``NotRegularFileError`` for anything but a file."""
    fd = os.open(path, _READ_FLAGS)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise NotRegularFileError(str(path))
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


class NotRegularFileError(OSError):
    """The path names a directory, a pipe, a device or a socket, not a regular file."""


def read_text(root: RepoRoot, rel: PurePosixPath) -> str:
    """The file as text: UTF-8, at most 1 MiB, without a leading BOM. Raises ``Failed``."""
    path = inside(root, rel)
    shown = rel.as_posix()
    try:
        with open_regular(path) as handle:
            check_opened(root, rel, path, handle.fileno(), single_link=True)
            raw = handle.read(MAX_BYTES + 1)
    except FileNotFoundError:
        raise Failed(finding(READ, "The file does not exist.", shown)) from None
    except NotRegularFileError:
        raise Failed(finding(READ, "The path is not a regular file.", shown)) from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:  # O_NOFOLLOW met a link that appeared after inside()
            raise path_failure("The path goes through a link or a junction.", rel) from None
        message = f"The file cannot be read ({type(exc).__name__})."
        raise Failed(finding(READ, message, shown)) from None
    if len(raw) > MAX_BYTES:
        raise Failed(finding(READ, "The file is larger than 1 MiB.", shown))
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Failed(finding(READ, "The file is not UTF-8.", shown)) from None
    return text.removeprefix("﻿")


ReadFailure = Callable[[PurePosixPath, str], Failed]


def read_bytes(
    root: RepoRoot,
    rel: PurePosixPath,
    limit: int,
    failure: ReadFailure,
    links_ok: Callable[[os.stat_result], bool] | None = None,
) -> bytes | None:
    """The raw bytes of the file ``rel``, at most ``limit``; None when it does not exist.

    Nothing is decoded or normalized (plan Z1.11.7d, D6). ``failure(rel, message)`` gives
    the caller's error; a link, a junction or a hard link is ``INPUT-PATH-001``, unless
    ``links_ok`` accepts the opened file with more than one link (the queue's own temporary
    file, plan Z1.11.7d, condition 10).
    """
    path = inside(root, rel)
    try:
        with open_regular(path) as handle:
            check_opened(root, rel, path, handle.fileno(), single_link=links_ok is None)
            opened = os.fstat(handle.fileno())
            if links_ok is not None and opened.st_nlink > 1 and not links_ok(opened):
                raise path_failure("The file is a hard link.", rel, HARD_LINK_ADVICE)
            raw = handle.read(limit + 1)
    except FileNotFoundError:
        return None
    except NotRegularFileError:
        raise failure(rel, "The path is not a regular file.") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:  # O_NOFOLLOW met a link that appeared after inside()
            raise path_failure("The path goes through a link or a junction.", rel) from None
        raise failure(rel, f"The file cannot be read ({type(exc).__name__}).") from None
    if len(raw) > limit:
        raise failure(rel, f"The file is larger than {limit} bytes.")
    return raw


def load_human_yaml(root: RepoRoot, rel: PurePosixPath) -> Parsed:
    """Read and parse a human's file; raises ``Failed`` on any problem."""
    parsed = parse(read_text(root, rel), rel.as_posix())
    if parsed.findings:
        raise Failed(*sorted(parsed.findings, key=Finding.sort_key))
    return parsed
