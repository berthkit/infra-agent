"""Names of the project's level from ``generated/names.lock.yaml`` of the stage ``bootstrap``
(ADR-021, change of 2026-11-27; plan Z1.11.7h, D6; plan Z1.5.3c, D5).

Every stage uses resources the bootstrap made: the bucket of the state, the keys, the bucket
of the log. Their names come only from that lock. Without the file or the entry the
operation stops (``NAMES-LOCK-004``): a name computed by today's rules could be another
resource. One reading for every caller (``log_bucket``, ``state_backend``).

The lock is a file of the client's repository, so untrusted: each name is checked for its
form, the client and project of the lock, and the account and region of the backend.
"""

from dataclasses import dataclass
from pathlib import PurePosixPath

from infra.domain.bootstrap.spec import BOOTSTRAP
from infra.domain.catalog.models import Catalog, NameKind
from infra.domain.naming import (
    LOCK_PATH,
    LockProblem,
    LogicalName,
    NameProblem,
    NamesLock,
    Placement,
    ResourceName,
    frozen_names,
    lock_finding,
    lock_missing_finding,
    read_names_lock,
    resource_name,
)
from infra.domain.results import Blocked, Failed
from infra.domain.tenancy.check import Tenancy
from infra.ports.names_lock import NamesLockFiles

__all__ = ["BootstrapNames", "bootstrap_names"]


@dataclass(frozen=True)
class BootstrapNames:
    """The lock of the stage ``bootstrap``, read and of this client and project."""

    tenancy: Tenancy
    catalog: Catalog  # of AWS
    lock: NamesLock
    path: str  # relative to the root of the repository

    def blocked(self, problem: LockProblem, entry: tuple[str, str, NameKind]) -> Blocked:
        return Blocked(lock_finding(problem, self.path, entry=entry))

    def name(self, environment: str, component: str, kind: NameKind) -> ResourceName:
        """The frozen name of one entry; ``Blocked`` when it is missing or does not fit."""
        client, project = self.tenancy.client.metadata.id, self.tenancy.project.metadata.id
        entry = (environment, component, kind)
        frozen = frozen_names(
            self.lock, client=client, project=project, environment=environment, component=component
        )
        if isinstance(frozen, LockProblem):
            raise Blocked(lock_finding(frozen, self.path))
        found = frozen.get(kind)
        if found is None:  # before resource_name, which would compute a name
            raise Blocked(lock_missing_finding(self.path, entry))
        backend = self.tenancy.project.backend
        named = resource_name(
            LogicalName(client, project, environment, component),
            kind,
            Placement("aws", backend.account, backend.region),
            self.catalog,
            frozen=found,
        )
        if isinstance(named, NameProblem):
            msg = "the catalogue has no rules of names"
            raise ValueError(msg)
        if isinstance(named, LockProblem):
            raise self.blocked(named, entry)
        return named


def bootstrap_names(tenancy: Tenancy, files: NamesLockFiles, catalog: Catalog) -> BootstrapNames:
    """The lock of the project's bootstrap; ``catalog`` is the one of AWS.

    Raises ``Blocked`` for a lock that is missing or not as infra writes it
    (``NAMES-LOCK-00x``), ``Failed`` for one that cannot be read (``INPUT-*``)."""
    stage = PurePosixPath(tenancy.project_dir, BOOTSTRAP)
    path = (stage / LOCK_PATH).as_posix()
    data = files.names_lock(stage)
    if data is None:
        raise Blocked(lock_missing_finding(path))
    lock, found = read_names_lock(data, path)
    if lock is None:
        raise Failed(*found) if any(f.severity == "error" for f in found) else Blocked(*found)
    return BootstrapNames(tenancy, catalog, lock, path)
