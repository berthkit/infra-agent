"""Shared parts of the tests of the S3 decision log adapter (plan Z1.11.7g).

``FakeRunner`` stands in for the start of the subprocess: each run reads the request the
adapter wrote and answers with the next handler, which may write result files into the run's
directory like the subprocess does. Everything else (directories, request files, decoding,
the checks of the result files) is the adapter's own code. ``InProcessRunner`` runs the
subprocess's logic in this process instead, against moto.
"""

import io
import json
import re
import subprocess
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import pytest
from log_worker import FAKE_KEYS, create_role, role_profile

from aws_guard_fixtures import valid_tenancy
from infra.adapters.aws.decision_log import AwsLogBackendAdapter
from infra.adapters.aws.env import aws_set_env
from infra.adapters.aws.protocol import encode_log_answer
from infra.adapters.aws.worker import logic
from infra.adapters.fs.decision_queue import LocalDecisionQueue
from infra.adapters.fs.paths import RepoRoot
from infra.app.log_backend import log_target, open_log_for_read, open_log_for_write
from infra.domain.guard.aws_errors import WorkerFailure
from infra.domain.guard.aws_log_protocol import (
    LISTING,
    LISTING_FILE,
    BucketResult,
    CreateResult,
    ListingEntry,
    ListResult,
    LockResult,
    LogAnswer,
    LogRequest,
    LogTarget,
    ReadResult,
    ReadResultItem,
    read_file,
)
from infra.domain.guard.aws_protocol import IdentityRequest
from infra.domain.log.chain import Anchor
from infra.domain.tenancy.check import Tenancy
from infra.ports.aws_identity import IsolatedPaths, WorkerAccess
from infra.ports.decision_log import DecisionLog, DecisionLogReader
from log_fakes import BOOT

STAGE = "123456789012"  # moto's default account
BACKEND = "444455556666"
REGION = "eu-west-1"
BUCKET = "acme-shop-log"
OP_ID = "0123456789abcdef"
ROLE_ID = "AROAEXAMPLEPLAN00001"
T0 = datetime(2026, 12, 3, 10, 0, tzinfo=UTC)

Handler = Callable[[LogRequest, Path], bytes | WorkerFailure]
Gone = Literal["missing", "deleted", "too-large"]
Mode = Literal["plan", "human-bootstrap"]
# Never in an answer, a result file or a finding (invariant 8; the session name, ADR-017).
SECRETS = (
    b"SecretAccessKey",
    b"SessionToken",
    b"fake-secret-for-tests",
    b"fake-token-for-tests",
    *(value.encode() for value in FAKE_KEYS.values()),
    f"infra-{OP_ID}".encode(),
)
# Any access key id, so the keys moto makes in AssumeRole count too (impl-rv Z1.11.7g r1, 4).
KEY_ID = re.compile(rb"(ASIA|AKIA)[A-Z0-9]{16}")


def identity(mode: Literal["plan", "human-bootstrap"] = "plan") -> IdentityRequest:
    return IdentityRequest(
        region=REGION,
        stage_account=STAGE,
        stage_partition="aws",
        mode=mode,
        bootstrap_role_names=("infra-bootstrap",) if mode == "human-bootstrap" else (),
        expected_sections={"profiles": {}, "sso_sessions": {}},
    )


def access_in(directory: Path, request: IdentityRequest, role_id: str = ROLE_ID) -> WorkerAccess:
    directory.mkdir(exist_ok=True)
    paths = IsolatedPaths(directory, directory / "config", directory / "credentials")
    return WorkerAccess(paths, request, role_id)


def target(shape: Literal["writer", "plan-writer"] = "writer", **changes: str) -> LogTarget:
    return LogTarget.model_validate(
        {
            "bucket": BUCKET,
            "backend_account": BACKEND,
            "backend_region": REGION,
            "partition": "aws",
            "shape": shape,
            "plan_account": BACKEND if shape == "plan-writer" else None,
            "op_id": OP_ID,
            **changes,
        }
    )


class FakeRunner:
    """``LogRunner`` that answers each run with the next handler; keeps the requests."""

    def __init__(self, *handlers: Handler) -> None:
        self.handlers = list(handlers)
        self.requests: list[LogRequest] = []
        self.directories: list[Path] = []

    def run(self, access: WorkerAccess, request_file: Path) -> bytes | WorkerFailure:
        request = LogRequest.model_validate_json(request_file.read_bytes())
        self.requests.append(request)
        self.directories.append(request_file.parent)
        return self.handlers.pop(0)(request, request_file.parent)


def answered(answer: LogAnswer) -> Handler:
    return lambda request, directory: encode_log_answer(answer)


def result(value: BucketResult | ListResult | ReadResult | LockResult | CreateResult) -> Handler:
    return answered(LogAnswer(result=value))


def error(step: str, kind: str) -> Handler:
    return answered(LogAnswer.model_validate({"error_step": step, "error": kind}))


def failure(reason: WorkerFailure) -> Handler:
    return lambda request, directory: reason


def raw(data: bytes) -> Handler:
    return lambda request, directory: data


def entry(
    key: str, version: str = "v1", *, marker: bool = False, age: int = 0, latest: bool = True
) -> ListingEntry:
    """A version (or delete marker) written ``age`` minutes after ``T0``."""
    return ListingEntry(
        key=key,
        version_id=version,
        is_latest=latest,
        delete_marker=marker,
        last_modified=T0 + timedelta(minutes=age),
    )


def listed(
    *entries: ListingEntry, markers: tuple[str, str] | None = None, versions: int | None = None
) -> Handler:
    """One list run: ``listing.json`` with ``entries`` and the answer with ``markers``."""

    def handle(request: LogRequest, directory: Path) -> bytes:
        (directory / LISTING_FILE).write_bytes(LISTING.dump_json(entries))
        key, version = markers or (None, None)
        return encode_log_answer(
            LogAnswer(
                result=ListResult(
                    file=LISTING_FILE,
                    versions=len(entries) if versions is None else versions,
                    next_key_marker=key,
                    next_version_id_marker=version,
                )
            )
        )

    return handle


def reads(*items: bytes | Gone, locks: Sequence[dict[str, Any]] = ()) -> Handler:
    """One read run: bytes are files of items read, a status otherwise; ``locks`` has the
    retention of the items by position."""

    def handle(request: LogRequest, directory: Path) -> bytes:
        out: list[ReadResultItem] = []
        for index, item in enumerate(items):
            if isinstance(item, bytes):
                (directory / read_file(index)).write_bytes(item)
                lock = locks[index] if locks else {}
                out.append(ReadResultItem(status="ok", file=read_file(index), **lock))
            else:
                out.append(ReadResultItem(status=item))
        return encode_log_answer(LogAnswer(result=ReadResult(items=tuple(out))))

    return handle


def stored(objects: dict[str, bytes]) -> Handler:
    """A read run that answers every item from ``objects`` (``missing`` for others)."""

    def handle(request: LogRequest, directory: Path) -> bytes | WorkerFailure:
        operation = request.operation
        assert operation.op == "read"
        found: list[bytes | Gone] = [objects.get(item.key, "missing") for item in operation.items]
        return reads(*found)(request, directory)

    return handle


# --- the subprocess's logic in this process, against moto (condition 13) -----------------------


class _Helper:
    """A finished credential_process helper with fake keys (no process is started)."""

    returncode = 0

    def __init__(self) -> None:
        keys = {
            "Version": 1,
            "AccessKeyId": "ASIAEXAMPLEEXAMPLE00",
            "SecretAccessKey": "fake-secret-for-tests",
            "SessionToken": "fake-token-for-tests",
        }
        self.stdout = io.BytesIO(json.dumps(keys).encode())

    def wait(self, timeout: float | None = None) -> int:
        return 0

    def kill(self) -> None:
        pass


def _no_process(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
    return _Helper()  # type: ignore[return-value]


class InProcessRunner:
    """``LogRunner`` that runs ``logic.main`` here, with the run's environment: only the
    start of the process differs from ``WorkerLogRunner`` (condition 13)."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._monkeypatch = monkeypatch
        self.runs = 0

        class NoProcess(logic.GuardedPopen):
            def __init__(self, timeout: float, clock: Any = logic.utc_now, popen: Any = None):
                super().__init__(timeout, clock, _no_process)

        monkeypatch.setattr(logic, "GuardedPopen", NoProcess)

    def run(self, access: WorkerAccess, request_file: Path) -> bytes | WorkerFailure:
        self.runs += 1
        for name, value in aws_set_env(access.paths).items():
            self._monkeypatch.setenv(name, value)
        out = io.BytesIO()
        try:
            code = logic.main([str(request_file)], out)
        except Exception:  # __main__._entry: exit code 1, nothing on stdout
            return "exit-code"
        return out.getvalue() if code == 0 else "exit-code"


def moto_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, role: str = "infra-plan"
) -> WorkerAccess:
    """The generated profile of ``role`` in the stage account, as ``guard_aws`` gives it:
    its directory, its request and the role's ``RoleId``."""
    mode: Literal["plan", "human-bootstrap"] = "plan" if role == "infra-plan" else "human-bootstrap"
    role_id = create_role(role)
    config = role_profile(f"arn:aws:iam::{STAGE}:role/{role}")
    access = access_in(tmp_path / "generated", identity(mode), role_id)
    access.paths.config_file.write_text(config.config_text, encoding="ascii", newline="\n")
    access.paths.credentials_file.write_text("", encoding="ascii")
    sections = {k: dict(v) for k, v in config.expected_sections.items()}
    request = access.request.model_copy(update={"expected_sections": sections})
    return WorkerAccess(access.paths, request, role_id)


class Recording(InProcessRunner):
    """``InProcessRunner`` that keeps each run's operation, its answer and the files it left;
    the ``fail_at``-th ``create`` ends like a subprocess that died before ``PutObject``."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        super().__init__(monkeypatch)
        self.seen: list[bytes] = []
        self.operations: list[str] = []
        self.fail_at = 0

    def run(self, access: WorkerAccess, request_file: Path) -> bytes | WorkerFailure:
        request = LogRequest.model_validate_json(request_file.read_bytes())
        self.operations.append(request.operation.op)
        if self.operations[-1] == "create" and self.operations.count("create") == self.fail_at:
            return "exit-code"
        out = super().run(access, request_file)
        self.seen.append(out.encode() if isinstance(out, str) else out)
        files = sorted(p for p in request_file.parent.iterdir() if p.name != request_file.name)
        self.seen += [p.read_bytes() for p in files]
        return out


class Scene:
    """The application on the real adapter and the real queue of a client repository, with the
    log bucket of ``valid_tenancy`` in moto."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: Mode) -> None:
        role = "infra-bootstrap" if mode == "human-bootstrap" else "infra-plan"
        self.access = moto_access(tmp_path, monkeypatch, role)
        self.runner = Recording(monkeypatch)
        repo = tmp_path / "repo"
        repo.mkdir()
        self.repo = RepoRoot.resolve(repo)
        tenancy = valid_tenancy()
        backend = tenancy.project.backend.model_copy(update={"account": BACKEND, "region": REGION})
        project = tenancy.project.model_copy(update={"backend": backend})
        tenancy = Tenancy(tenancy.client, project, tenancy.project_dir)
        self.target = log_target(tenancy, self.access, BUCKET, OP_ID)

    def queue(self, client: str, project: str) -> LocalDecisionQueue:
        return LocalDecisionQueue(self.repo, client, project)

    def open(self, anchor: Anchor | None = None) -> tuple[DecisionLog, int]:
        """The log of ``bootstrap`` for writing and the number of removed files."""
        backend = AwsLogBackendAdapter(self.runner)
        found = open_log_for_write(
            self.access, self.target, BOOT, backend, self.queue, anchor=anchor
        )
        return found.log, found.removed

    def open_for_read(self) -> DecisionLogReader:
        backend = AwsLogBackendAdapter(self.runner)
        return open_log_for_read(self.access, self.target, BOOT, backend, self.queue)

    def assert_clean(self, *extra: bytes) -> None:
        assert self.runner.seen
        for data in (*self.runner.seen, *extra):
            assert [s for s in SECRETS if s in data] == []
            assert KEY_ID.search(data) is None
