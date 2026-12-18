"""Where the state of a stage of an environment lies (ADR-001, ADR-021, ADR-040; plan Z1.5.3c,
D5, D6, D11).

The lock of the stage ``bootstrap`` decides the bucket of the state and the alias of the
environment's key, and it is untrusted. So beside the checks of ``bootstrap_names``, the
bucket must be in the account-regional namespace, which no other account can take, and have
a name without dots; and neither name may be the name of another entry of the same kind,
frozen in the lock or computed today for another place (the key of another environment or
of the project, the buckets of the log and the trail). Comparing with the computed names
too finds two entries that were swapped. Otherwise the state of one environment would be
encrypted with the key of another one, or go to the bucket of the log.

Known limit: a name of the right form that no entry has and no rule gives today (a bucket
or an alias of another project, any name, a former frozen name, the name of a component)
passes. The deferral has the owner Z1.7.2, the guard of the state: before the first state
outside a sandbox, it confirms both names with a source outside the client's repository
before the first run of ``tofu`` with the backend. Until then the review of every change of
``names.lock.yaml`` stands behind.
"""

from collections.abc import Iterator
from typing import Final

from infra.app.bootstrap_names import BootstrapNames, bootstrap_names
from infra.domain.catalog.models import Catalog, NameKind
from infra.domain.naming import (
    BOOTSTRAP_COMPONENTS,
    LOCK_PLACE,
    PROJECT_LEVEL,
    LockProblem,
    LogicalName,
    Placement,
    ResourceName,
    resource_name,
)
from infra.domain.naming.names import RESTORE_LOCK
from infra.domain.render.state import STATE_BUCKET, StateBackend
from infra.domain.stage import state_key
from infra.domain.tenancy.check import Tenancy
from infra.ports.names_lock import NamesLockFiles

__all__ = ["state_backend"]

STATE: Final = "state"  # the component, one of BOOTSTRAP_COMPONENTS
_NOT_REGIONAL: Final = LockProblem(
    LOCK_PLACE,
    "The bucket of the state in generated/names.lock.yaml is outside the account-regional "
    "namespace, so it could belong to another account, or its name has dots, which the "
    "backend cannot reach over HTTPS." + RESTORE_LOCK,
)
_OF_ANOTHER: Final = LockProblem(
    LOCK_PLACE,
    "The bucket or the key of the state in generated/names.lock.yaml has the name of another "
    "entry of the bootstrap or of another environment, so the state would go to the wrong "
    "place or be encrypted with the wrong key." + RESTORE_LOCK,
)


def _others(names: BootstrapNames, own: tuple[str, str, NameKind]) -> Iterator[str]:
    """The names of every other entry of the same kind: frozen in the lock, and computed by
    the rules of today, because two entries that were swapped still differ from each other."""
    environment, component, kind = own
    for env, components in names.lock.names.items():
        for comp, kinds in components.items():
            if (env, comp) != (environment, component) and kind in kinds:
                yield kinds[kind].name
    client, project = names.tenancy.client.metadata.id, names.tenancy.project
    places = {(PROJECT_LEVEL, comp) for comp in BOOTSTRAP_COMPONENTS}
    if kind == "base":
        places |= {(env, STATE) for env in project.environments}
    placement = Placement("aws", project.backend.account, project.backend.region)
    for env, comp in sorted(places - {(environment, component)}):
        logical = LogicalName(client, project.metadata.id, env, comp)
        found = resource_name(logical, kind, placement, names.catalog)
        if isinstance(found, ResourceName):
            yield found.name


def _own(names: BootstrapNames, environment: str, kind: NameKind) -> ResourceName:
    entry = (environment, STATE, kind)
    named = names.name(*entry)
    if named.name in set(_others(names, entry)):
        raise names.blocked(_OF_ANOTHER, entry)
    return named


def state_backend(
    tenancy: Tenancy,
    files: NamesLockFiles,
    catalog: Catalog,
    *,
    environment: str,
    stage: str,
    credentials_account: str,
) -> StateBackend:
    """The bucket, the key of the object and the KMS key of the state of ``stage``.

    ``credentials_account`` is the account of the credentials that run ``tofu``: the one of
    the environment for a stage on AWS, the one of the backend for another platform (ADR-001,
    ADR-016). Raises ``Blocked`` and ``Failed`` as ``bootstrap_names``, and ``NAMES-LOCK-001``
    for a name of the wrong place; ``ValueError`` (a bug of the caller) for an environment,
    an account or a stage that is not the project's.
    """
    project, backend = tenancy.project, tenancy.project.backend
    place = project.environments.get(environment)
    accounts = {backend.account} | ({place.aws.account} if place and place.aws else set())
    if place is None or credentials_account not in accounts:
        msg = "the environment or the account of the credentials is not the project's"
        raise ValueError(msg)
    key = state_key(project.metadata.id, environment, stage)
    names = bootstrap_names(tenancy, files, catalog)
    bucket = _own(names, PROJECT_LEVEL, "bucket")
    if bucket.namespace != "account-regional" or not STATE_BUCKET.fullmatch(bucket.name):
        raise names.blocked(_NOT_REGIONAL, (PROJECT_LEVEL, STATE, "bucket"))
    alias = _own(names, environment, "base")
    return StateBackend(
        bucket=bucket.name,
        key=key,
        key_alias=alias.name,
        account=backend.account,
        region=backend.region,
        credentials_account=credentials_account,
    )
