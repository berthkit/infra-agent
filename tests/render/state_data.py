"""The place of the state of acme/shop/dev/files and of the stage bootstrap, and the lock of the
bootstrap behind them (``valid_tenancy``: backend 012345678901 in eu-central-1, dev
123456789012)."""

from infra.adapters.catalog import load_catalogs
from infra.domain.catalog.models import NameKind
from infra.domain.naming import LogicalName, NamesLock, Placement, ResourceName, merged_lock
from infra.domain.naming import resource_name as computed
from infra.domain.render.state import StateBackend

AWS = load_catalogs()["aws"]
BACKEND = Placement("aws", "012345678901", "eu-central-1")
BUCKET = "acme-shop-project-state-012345678901-eu-central-1-an"
DEV = StateBackend(
    bucket=BUCKET,
    key="shop/dev/files.tfstate",
    key_alias="acme-shop-dev-state",
    account="012345678901",
    region="eu-central-1",
    credentials_account="123456789012",
)
# The state of the stage bootstrap of acme/shop: the key of the project, the credentials of
# the backend (plan Z1.5.3b, D2).
BOOTSTRAP = StateBackend(
    bucket=BUCKET,
    key="shop/_bootstrap.tfstate",
    key_alias="acme-shop-project-state",
    account="012345678901",
    region="eu-central-1",
    credentials_account="012345678901",
    key_of="project",
)


def named(
    environment: str, component: str, kind: NameKind = "base", project: str = "shop"
) -> ResourceName:
    """The name the rules of today give; ``project`` other than shop for another project."""
    found = computed(LogicalName("acme", project, environment, component), kind, BACKEND, AWS)
    assert isinstance(found, ResourceName)
    return found


def entries() -> list[tuple[str, str, ResourceName]]:
    """What the bootstrap of acme/shop gives: the bucket and the key of the project's state,
    a key of the state per environment and the bucket of the log."""
    return [
        ("project", "state", named("project", "state", "bucket")),
        ("project", "state", named("project", "state")),
        ("project", "log", named("project", "log", "bucket")),
        ("dev", "state", named("dev", "state")),
        ("prod", "state", named("prod", "state")),
    ]


def lock(*changed: tuple[str, str, ResourceName], without: str | None = None) -> NamesLock:
    """The lock of the bootstrap, with ``changed`` in place of the entries of the same place
    and kind and without the entries of the environment ``without``."""
    keys = {(env, comp, name.kind) for env, comp, name in changed}
    kept = [
        item
        for item in entries()
        if (item[0], item[1], item[2].kind) not in keys and item[0] != without
    ]
    return merged_lock(None, "acme", "shop", [*kept, *changed])
