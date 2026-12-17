"""The name of the decision log's bucket (ADR-017 and ADR-013, changes of 2026-12-14;
ADR-021; plan Z1.11.7h, D6): for every caller of ``log_target``.

The only source is the entry ``project`` / ``log`` / ``bucket`` of
``generated/names.lock.yaml`` of the stage ``bootstrap``, the name the bucket got at the
bootstrap. Without the file or the entry the operation stops (``NAMES-LOCK-004``): a name
computed by today's rules could be another bucket. No option gives the name either.

The lock is a file of the client's repository, so untrusted. The name is checked for its
form, the client and project of the lock, and the account and region of the backend; a
bucket of another account stops at ``ExpectedBucketOwner``. Nothing here can tell that it is
the bucket of the log: an entry changed by hand can name another bucket of the same account
(any one with ``namespace: global``). The policy of ``infra-log-writer`` (Z1.4.2) and the
check of Object Lock stand behind that.
"""

from pathlib import PurePosixPath
from typing import Final

from pydantic import TypeAdapter, ValidationError

from infra.domain.bootstrap.spec import BOOTSTRAP
from infra.domain.catalog.models import Catalog, NameKind
from infra.domain.guard.aws_log_protocol import BucketName
from infra.domain.naming import (
    LOCK_PATH,
    LOCK_PLACE,
    PROJECT_LEVEL,
    LockProblem,
    LogicalName,
    NameProblem,
    Placement,
    frozen_names,
    lock_finding,
    lock_missing_finding,
    read_names_lock,
    resource_name,
)
from infra.domain.naming.names import RESTORE_LOCK
from infra.domain.results import Blocked, Failed
from infra.domain.tenancy.check import Tenancy
from infra.ports.names_lock import NamesLockFiles

LOG: Final = "log"  # the component, one of BOOTSTRAP_COMPONENTS
_ENTRY: Final[tuple[str, str, NameKind]] = (PROJECT_LEVEL, LOG, "bucket")
_BUCKET: Final = TypeAdapter(BucketName)
_NOT_A_BUCKET: Final = LockProblem(
    LOCK_PLACE,
    "The name of the log bucket in generated/names.lock.yaml is no name of an S3 bucket."
    + RESTORE_LOCK,
)


def log_bucket(tenancy: Tenancy, files: NamesLockFiles, catalog: Catalog) -> str:
    """The frozen name of the project's log bucket; ``catalog`` is the one of AWS.

    Raises ``Blocked`` for a lock that is missing, lacks the entry or does not belong to its
    place (``NAMES-LOCK-00x``), ``Failed`` for one that cannot be read (``INPUT-*``).
    """
    stage = PurePosixPath(tenancy.project_dir, BOOTSTRAP)
    path = (stage / LOCK_PATH).as_posix()
    data = files.names_lock(stage)
    if data is None:
        raise Blocked(lock_missing_finding(path))
    lock, found = read_names_lock(data, path)
    if lock is None:
        raise Failed(*found) if any(f.severity == "error" for f in found) else Blocked(*found)
    client, project = tenancy.client.metadata.id, tenancy.project.metadata.id
    frozen = frozen_names(
        lock, client=client, project=project, environment=PROJECT_LEVEL, component=LOG
    )
    if isinstance(frozen, LockProblem):
        raise Blocked(lock_finding(frozen, path))
    bucket = frozen.get("bucket")
    if bucket is None:  # before resource_name, which would compute a name
        raise Blocked(lock_missing_finding(path, _ENTRY))
    backend = tenancy.project.backend
    named = resource_name(
        LogicalName(client, project, PROJECT_LEVEL, LOG),
        "bucket",
        Placement("aws", backend.account, backend.region),
        catalog,
        frozen=bucket,
    )
    if isinstance(named, NameProblem):
        msg = "the catalogue has no rules of names"
        raise ValueError(msg)
    if isinstance(named, LockProblem):
        raise Blocked(lock_finding(named, path, entry=_ENTRY))
    try:
        return _BUCKET.validate_python(named.name)
    except ValidationError:  # e.g. two characters, which the catalogue's rules let through
        raise Blocked(lock_finding(_NOT_A_BUCKET, path, entry=_ENTRY)) from None
