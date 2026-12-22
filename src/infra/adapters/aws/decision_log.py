"""The decision log in S3 with Object Lock behind ``DecisionLog`` (plan Z1.11.7g, D1-D7, D12).

Every operation is one or more runs of the log mode of the AWS subprocess (Z1.11.7b) with
the guard's ``WorkerAccess``, so each run repeats the guard's identity check and the chain of
roles. A run has its own directory inside the generated one (``log-*``, D1): the request and
``body.bin`` are created there with ``O_EXCL``, the subprocess writes its result files next
to them, and the directory is removed once they are read (plan-rv r1, note 6). Only the
start of the process belongs to ``LogRunner``; the files, the decoding and the checks below
run in the tests with moto too (condition 13).

The answer and the files are untrusted data (invariant 9, D2): the answer through
``decode_log_answer`` with a result of the operation's own type, a file only under the name
of the model, as a regular file opened without following a link, at most its limit.

- ``list_chain``, ``list_project``: list runs with S3's markers until a run ends without
  them, at most ``LIST_MAX_RUNS`` (``LOG-LIST-001``, D6); versions grouped by key over the
  runs (D7); a (key, version) given twice is a bad answer (condition 17).
- ``read``: by the ``VersionId`` of the last listing when the key had exactly one version
  and no delete marker; a miss of the memory reads this number and up to ``READ_BATCH - 1``
  lower ones of its chain in one run and keeps only that batch (D4). Any other key is read
  fresh, without a version, and never kept. ``read_locked`` is the same with the entry's
  retention; both share the memory (plan Z1.11.7h, D3).
- ``create``: ``Failed`` only when no process started, or when the answer is an error of a
  step before the write or a refusal of the closed list of the write; any other failure is
  ``UNKNOWN`` (D5), which ``append_entry`` settles by reading.

``AwsLogBackendAdapter`` is the port ``AwsLogBackend`` with one runner for the probe and the
logs it opens; only ``aws_log_backend`` in ``cli/cloud.py`` gives it ``WorkerLogRunner``.
"""

import os
import shutil
import stat
import sys
import tempfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Final, Protocol

from pydantic import ValidationError

from infra.adapters.aws.env import AWS_STAGE_ENV, aws_set_env
from infra.adapters.aws.files import write_new
from infra.adapters.aws.identity import (
    MODULE,
    OUTPUT_LIMIT,
    REQUEST_FILE,
    TIMEOUT,
    runner_failure,
)
from infra.adapters.aws.protocol import decode_log_answer, encode_log_request
from infra.adapters.tools.runner import run_tool
from infra.domain.guard.aws_errors import WorkerFailure, worker_failure_finding
from infra.domain.guard.aws_log_errors import (
    entry_too_large_finding,
    list_limit_finding,
    log_error_finding,
)
from infra.domain.guard.aws_log_lock import EntryLock
from infra.domain.guard.aws_log_protocol import (
    BODY_FILE,
    LISTING,
    LISTING_MAX_BYTES,
    READ_BATCH,
    BucketOp,
    BucketResult,
    CreateOp,
    CreateResult,
    ListingEntry,
    ListOp,
    ListResult,
    LockOp,
    LockResult,
    LogAnswer,
    LogRequest,
    LogTarget,
    ReadItem,
    ReadOp,
    ReadResult,
)
from infra.domain.log.chain import Listed, Listing
from infra.domain.log.codec import MAX_ENTRY_BYTES
from infra.domain.log.keys import ChainRef, check_seq, object_key, parse_object_key, project_prefix
from infra.domain.results import Failed, sanitize_text
from infra.ports.aws_identity import WorkerAccess
from infra.ports.aws_log import LockedEntry, LockedLog
from infra.ports.decision_log import CreateOutcome, DecisionLog

# Runs of one listing (D6): a run is one start of the subprocess with STS and up to five
# pages, a few seconds; 20 runs are 100 000 versions in about a minute. A stage's chain
# grows by an entry per human operation, so a prefix past that holds foreign objects or a
# flood of versions, and the command stops instead of listing on.
LIST_MAX_RUNS: Final = 20
RUN_PREFIX: Final = "log-"
_READ_FLAGS: Final = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_BINARY", 0)
)
_CHUNK: Final = 1 << 16
# Steps before PutObject: their error means nothing was written (D5).
_BEFORE_WRITE: Final = frozenset({"credentials", "caller", "gate", "chain", "bucket"})
# Kinds of the write step after which S3 certainly stored nothing: the values of the
# subprocess's closed list of refusals (D10' of Z1.11.7b) and the write's rows of the error
# table. Any other pair of the write step is "unknown" (D5, condition 12).
WRITE_REFUSALS: Final = frozenset({"access-denied", "credentials-expired", "service-error"})
_OUTCOMES: Final = {
    "created": CreateOutcome.CREATED,
    "exists": CreateOutcome.EXISTS,
    "unknown": CreateOutcome.UNKNOWN,
}


class LogRunner(Protocol):
    def run(self, access: WorkerAccess, request_file: Path) -> bytes | WorkerFailure:
        """Start the subprocess on ``request_file``: its stdout, or why there is none."""
        ...


class WorkerLogRunner:
    """``LogRunner`` with the real subprocess, started like the guard's (D12)."""

    def __init__(self, timeout: float = TIMEOUT, python: Path | None = None) -> None:
        self._timeout = timeout
        self._python = python or Path(sys.executable)

    def run(self, access: WorkerAccess, request_file: Path) -> bytes | WorkerFailure:
        try:
            run = run_tool(
                self._python,
                ["-I", "-m", MODULE, str(request_file)],
                cwd=access.paths.directory,
                timeout=self._timeout,
                base_env=AWS_STAGE_ENV,
                set_env=aws_set_env(access.paths),
                stdout_limit=OUTPUT_LIMIT,
            )
        except Failed as exc:
            return runner_failure(exc.findings[0].code)
        if run.returncode != 0:
            return "exit-code"
        return run.stdout


class _NotStarted(Exception):
    """The run's directory or files could not be written, so no process started (D5)."""


def read_result(directory: Path, name: str, limit: int) -> bytes | None:
    """A result file named by the model; ``None`` unless it is a regular file of the run's
    directory with at most ``limit`` bytes, opened without following a link (condition 14)."""
    if Path(name).name != name or name in ("", ".", ".."):
        return None
    path = directory / name
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            return None
        fd = os.open(path, _READ_FLAGS)
    except OSError:
        return None
    chunks: list[bytes] = []
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
            before.st_dev,
            before.st_ino,
        ):
            return None
        size = 0
        while size <= limit and (chunk := os.read(fd, _CHUNK)):
            chunks.append(chunk)
            size += len(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    data = b"".join(chunks)
    return None if len(data) > limit else data


Answer = LogAnswer | WorkerFailure


@contextmanager
def _run(
    runner: LogRunner,
    access: WorkerAccess,
    target: LogTarget,
    operation: BucketOp | ListOp | ReadOp | LockOp | CreateOp,
    body: bytes | None = None,
) -> Iterator[tuple[Answer, Path]]:
    """One run in a directory of its own, removed after the block (D1)."""
    request = LogRequest(
        kind="log",
        identity=access.request,
        expected_role_id=access.role_id,
        target=target,
        operation=operation,
        max_entry_bytes=MAX_ENTRY_BYTES,
    )
    try:
        directory = Path(tempfile.mkdtemp(prefix=RUN_PREFIX, dir=access.paths.directory))
    except OSError:
        raise _NotStarted from None
    try:
        try:
            if body is not None:
                write_new(directory / BODY_FILE, body)
            write_new(directory / REQUEST_FILE, encode_log_request(request))
        except OSError:
            raise _NotStarted from None
        out = runner.run(access, directory / REQUEST_FILE)
        yield (out if isinstance(out, str) else decode_log_answer(out)), directory
    finally:
        # Kilobytes as a rule, up to the listing's limit: never kept to the command's end.
        shutil.rmtree(directory, ignore_errors=True)


@contextmanager
def _checked_run(
    runner: LogRunner,
    access: WorkerAccess,
    target: LogTarget,
    operation: BucketOp | ListOp | ReadOp | LockOp,
) -> Iterator[tuple[Answer, Path]]:
    try:
        with _run(runner, access, target, operation) as done:
            yield done
    except _NotStarted:
        raise Failed(worker_failure_finding("request-write")) from None


def _result[R](answer: Answer, kind: type[R]) -> R:
    """The result of the operation's own type; ``Failed`` with the finding of anything else."""
    if isinstance(answer, str):
        raise Failed(worker_failure_finding(answer))
    if answer.error_step is not None and answer.error is not None:
        found = log_error_finding(answer.error_step, answer.error)
        raise Failed(found or worker_failure_finding("unknown-pair"))
    if not isinstance(answer.result, kind):
        raise Failed(worker_failure_finding("bad-response"))
    return answer.result


def _bad() -> Failed:
    return Failed(worker_failure_finding("bad-response"))


def create_outcome(answer: Answer) -> CreateOutcome:
    """D5: ``Failed`` only for an error certainly before ``PutObject`` or a refusal from the
    closed list of the write; any other failure or answer is ``UNKNOWN``."""
    if answer == "request-write":
        raise Failed(worker_failure_finding(answer))
    if isinstance(answer, str):
        return CreateOutcome.UNKNOWN
    step, kind = answer.error_step, answer.error
    if step is not None and kind is not None:
        found = log_error_finding(step, kind)
        refused = step in _BEFORE_WRITE or (step == "write" and kind in WRITE_REFUSALS)
        if found is not None and refused:
            raise Failed(found)
        # Outside the tables, a write that may have reached S3, or a step of another operation.
        return CreateOutcome.UNKNOWN
    if isinstance(answer.result, CreateResult):
        return _OUTCOMES[answer.result.outcome]
    return CreateOutcome.UNKNOWN


def probe_bucket(runner: LogRunner, access: WorkerAccess, target: LogTarget) -> bool:
    """The bootstrap's probe: ``False`` only for a valid ``BucketResult(exists=False)``."""
    with _checked_run(runner, access, target, BucketOp(op="bucket")) as (answer, _):
        return _result(answer, BucketResult).exists


def bucket_lock(runner: LogRunner, access: WorkerAccess, target: LogTarget) -> LockResult:
    """The facts of the bucket's Object Lock configuration."""
    with _checked_run(runner, access, target, LockOp(op="lock")) as (answer, _):
        return _result(answer, LockResult)


class S3DecisionLog:
    """``DecisionLog`` and ``LockedLog`` of one project on the log bucket of ``target``."""

    def __init__(
        self,
        access: WorkerAccess,
        target: LogTarget,
        client: str,
        project: str,
        runner: LogRunner,
    ) -> None:
        self._access, self._target, self._runner = access, target, runner
        self._client, self._project = client, project
        self._versions: dict[str, str] = {}  # key -> its only version, from the last listing
        self._memory: dict[tuple[str, str], LockedEntry] = {}  # the last batch, by (key, version)

    @property
    def local_queue(self) -> bool:
        return False

    def _check(self, chain: ChainRef) -> None:
        if (chain.client, chain.project) != (self._client, self._project):
            msg = "the chain belongs to another project"
            raise ValueError(msg)

    # --- listing (D6, D7) ---------------------------------------------------------------

    def _list(self, prefix: str) -> Listing:
        entries: list[ListingEntry] = []
        seen: set[tuple[str, str]] = set()
        markers: tuple[str, str] | None = None
        used: set[tuple[str, str]] = set()
        for _ in range(LIST_MAX_RUNS):
            key_marker, version_marker = markers or (None, None)
            op = ListOp(
                op="list", prefix=prefix, key_marker=key_marker, version_id_marker=version_marker
            )
            with _checked_run(self._runner, self._access, self._target, op) as (answer, where):
                result = _result(answer, ListResult)
                data = read_result(where, result.file, LISTING_MAX_BYTES)
            try:
                part = LISTING.validate_json(data) if data is not None else None
            except ValidationError:
                part = None
            if part is None or len(part) != result.versions:
                raise _bad()
            for entry in part:
                pair = (entry.key, entry.version_id)
                if not entry.key.startswith(prefix) or pair in seen:
                    raise _bad()  # condition 17: never counted twice, never skipped
                seen.add(pair)
            entries += part
            if result.next_key_marker is None or result.next_version_id_marker is None:
                return self._listing(entries)
            markers = (result.next_key_marker, result.next_version_id_marker)
            if markers in used:
                raise Failed(list_limit_finding(prefix))  # the markers do not move on
            used.add(markers)
        raise Failed(list_limit_finding(prefix))

    def _listing(self, entries: Sequence[ListingEntry]) -> Listing:
        by_key: dict[str, list[ListingEntry]] = {}
        for entry in entries:
            by_key.setdefault(entry.key, []).append(entry)
        listed: list[Listed] = []
        foreign: list[str] = []
        versions: dict[str, str] = {}
        for key, group in by_key.items():
            parsed = parse_object_key(self._client, self._project, key)
            if parsed is None:
                foreign.append(sanitize_text(key))
                continue
            kept = [entry for entry in group if not entry.delete_marker]
            stored = max((entry.last_modified for entry in kept), default=None)
            deleted = len(kept) < len(group)
            listed.append(Listed(parsed[0], parsed[1], len(group), deleted, stored))
            if len(group) == 1 and not deleted:
                versions[key] = group[0].version_id
        listed.sort(key=lambda item: (item.chain.sort_key(), item.seq))
        self._versions = versions
        return Listing(tuple(listed), tuple(sorted(foreign)))

    def list_chain(self, chain: ChainRef) -> Listing:
        self._check(chain)
        return self._list(chain.prefix())

    def list_project(self) -> Listing:
        return self._list(project_prefix(self._client, self._project))

    # --- reading (D4, D13) -----------------------------------------------------------

    def _batch(self, chain: ChainRef, seq: int, version: str) -> tuple[ReadItem, ...]:
        """``seq`` and up to ``READ_BATCH - 1`` lower numbers of the chain in the listing."""
        items = [ReadItem(key=object_key(chain, seq), version_id=version)]
        for lower in range(seq - 1, max(seq - READ_BATCH, 0), -1):
            key = object_key(chain, lower)
            if key in self._versions:
                items.append(ReadItem(key=key, version_id=self._versions[key]))
        return tuple(items)

    def read(self, chain: ChainRef, seq: int) -> bytes | None:
        found = self.read_locked(chain, seq)
        return None if found is None else found.data

    def read_locked(self, chain: ChainRef, seq: int) -> LockedEntry | None:
        self._check(chain)
        check_seq(seq)
        key = object_key(chain, seq)
        version = self._versions.get(key)
        if version is not None and (key, version) in self._memory:
            return self._memory[(key, version)]
        items = (ReadItem(key=key),) if version is None else self._batch(chain, seq, version)
        self._memory = {}
        op = ReadOp(op="read", items=items)
        with _checked_run(self._runner, self._access, self._target, op) as (answer, where):
            result = _result(answer, ReadResult)
            if len(result.items) != len(items):
                raise _bad()
            data: list[LockedEntry | None] = []
            for item in result.items:
                if item.file is None:
                    data.append(None)
                    continue
                found = read_result(where, item.file, MAX_ENTRY_BYTES)
                if found is None:
                    raise _bad()
                lock = EntryLock(item.lock_mode, item.retain_until, item.event_hold)
                data.append(LockedEntry(found, lock))
        if version is not None:  # a fresh read is never kept (P10)
            self._memory = {
                (asked.key, asked.version_id): value
                for asked, value in zip(items, data, strict=True)
                if asked.version_id is not None and value is not None
            }
        if result.items[0].status == "too-large":
            raise Failed(entry_too_large_finding(key))
        return data[0]  # "missing" and "deleted" are None: no object

    # --- writing (D5) ------------------------------------------------------------------

    def create(self, chain: ChainRef, seq: int, data: bytes) -> CreateOutcome:
        self._check(chain)
        key = object_key(chain, seq)
        if len(data) > MAX_ENTRY_BYTES:
            msg = "the entry is larger than MAX_ENTRY_BYTES"
            raise ValueError(msg)
        try:
            with _run(
                self._runner, self._access, self._target, CreateOp(op="create", key=key), data
            ) as (answer, _):
                return create_outcome(answer)
        except _NotStarted:
            raise Failed(worker_failure_finding("request-write")) from None


class _Counted:
    """``LogRunner`` that counts the runs it passes on (plan Z1.11.7i, D6)."""

    def __init__(self, runner: LogRunner) -> None:
        self._runner = runner
        self.runs = 0

    def run(self, access: WorkerAccess, request_file: Path) -> bytes | WorkerFailure:
        self.runs += 1
        return self._runner.run(access, request_file)


class _LockedReader:
    """``LockedLog``: the reading half of ``S3DecisionLog``. No ``create`` and no public way
    to the object that has it: the role ``infra-log-writer`` may write, and the subprocess
    runs every request it gets (plan Z1.11.7i, D6, S5)."""

    def __init__(self, log: S3DecisionLog, counted: _Counted) -> None:
        self._log, self._counted = log, counted

    @property
    def local_queue(self) -> bool:
        return False

    @property
    def runs(self) -> int:
        return self._counted.runs

    def list_chain(self, chain: ChainRef) -> Listing:
        return self._log.list_chain(chain)

    def list_project(self) -> Listing:
        return self._log.list_project()

    def read(self, chain: ChainRef, seq: int) -> bytes | None:
        return self._log.read(chain, seq)

    def read_locked(self, chain: ChainRef, seq: int) -> LockedEntry | None:
        return self._log.read_locked(chain, seq)


class AwsLogBackendAdapter:
    """``AwsLogBackend`` with ``runner`` (D8, D12): the probe and ``S3DecisionLog``. One
    counter of runs for everything it starts (plan Z1.11.7i, D6)."""

    def __init__(self, runner: LogRunner) -> None:
        self._runner = runner
        self._counted = _Counted(runner)

    def probe_bucket(self, access: WorkerAccess, target: LogTarget) -> bool:
        return probe_bucket(self._counted, access, target)

    def bucket_lock(self, access: WorkerAccess, target: LogTarget) -> LockResult:
        return bucket_lock(self._counted, access, target)

    def open_log(
        self, access: WorkerAccess, target: LogTarget, client: str, project: str
    ) -> DecisionLog:
        return S3DecisionLog(access, target, client, project, self._counted)

    def open_locked(
        self, access: WorkerAccess, target: LogTarget, client: str, project: str
    ) -> LockedLog:
        log = S3DecisionLog(access, target, client, project, self._counted)
        return _LockedReader(log, self._counted)
