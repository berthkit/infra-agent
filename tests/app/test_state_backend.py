"""The place of the state from the lock of the bootstrap (plan Z1.5.3c, D5, D6, D11, T5),
with the real adapter of files.

``resource_name`` is watched: in ``bootstrap_names`` it may only check a frozen name, and in
``state_backend`` it may compute names of other places only, never the one it reads.
"""

from pathlib import Path
from typing import Any

import pytest

from aws_guard_fixtures import valid_tenancy
from infra.adapters.fs.discovery import discover
from infra.app import bootstrap_names, state_backend
from infra.domain.naming import (
    FrozenName,
    LogicalName,
    NamesLock,
    ResourceName,
    names_lock_bytes,
    resource_name,
)
from infra.domain.render.state import StateBackend
from infra.domain.results import Blocked, Failed
from render.state_data import AWS, BUCKET, lock, named

REL = "projects/shop/bootstrap/generated/names.lock.yaml"
BUCKET_FIELD, KEY_FIELD = "names.project.state.bucket", "names.dev.state.base"


@pytest.fixture
def computed(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str, str]]:
    """The places whose names were computed by the rules of today, in order."""

    def frozen_only(*args: Any, frozen: FrozenName | None = None) -> Any:
        assert frozen is not None, "a name of the lock was computed"
        return resource_name(*args, frozen=frozen)

    def others(logical: LogicalName, kind: Any, *args: Any) -> Any:
        found.append((logical.environment, logical.component, kind))
        return resource_name(logical, kind, *args)

    found: list[tuple[str, str, str]] = []
    monkeypatch.setattr(bootstrap_names, "resource_name", frozen_only)
    monkeypatch.setattr(state_backend, "resource_name", others)
    return found


def place(tmp_path: Path, content: NamesLock | bytes | None, **kw: str) -> StateBackend:
    (tmp_path / "client.yaml").write_bytes(b"x")
    if content is not None:
        (tmp_path / REL).parent.mkdir(parents=True, exist_ok=True)
        data = content if isinstance(content, bytes) else names_lock_bytes(content)
        (tmp_path / REL).write_bytes(data)
    args = {"environment": "dev", "stage": "files", "credentials_account": "123456789012"} | kw
    return state_backend.state_backend(valid_tenancy(), discover(tmp_path, None), AWS, **args)


def blocked(tmp_path: Path, content: NamesLock | None) -> tuple[str, str | None]:
    with pytest.raises(Blocked) as raised:
        place(tmp_path, content)
    (finding,) = raised.value.findings
    assert finding.location is not None and finding.location.path == REL
    return finding.code, finding.location.field


@pytest.mark.parametrize(
    ("stage", "key"),
    [("files", "shop/dev/files.tfstate"), ("bootstrap-dev", "shop/dev/bootstrap-dev.tfstate")],
)
def test_the_names_of_the_lock(
    tmp_path: Path, computed: list[tuple[str, str, str]], stage: str, key: str
) -> None:
    assert place(tmp_path, lock(), stage=stage) == StateBackend(
        bucket=BUCKET,
        key=key,
        key_alias="acme-shop-dev-state",
        account="012345678901",
        region="eu-central-1",
        credentials_account="123456789012",
    )
    assert ("dev", "state", "base") not in computed


def test_a_frozen_name_wins_over_the_rules_of_today(tmp_path: Path) -> None:
    old = ResourceName("base", "acme-shop-dev-state-old", False, None, named("dev", "state").scope)
    assert place(tmp_path, lock(("dev", "state", old))).key_alias == old.name


@pytest.mark.parametrize(
    ("content", "field"),
    [
        (None, None),
        (lock().model_copy(update={"names": {"prod": lock().names["prod"]}}), BUCKET_FIELD),
        (lock(without="dev"), KEY_FIELD),
    ],
    ids=["no-file", "no-bucket", "no-key"],
)
def test_without_the_entry_no_name_is_computed(
    tmp_path: Path,
    computed: list[tuple[str, str, str]],
    content: NamesLock | None,
    field: str | None,
) -> None:
    assert blocked(tmp_path, content) == ("NAMES-LOCK-004", field)
    assert ("dev", "state", "base") not in computed
    assert ("project", "state", "bucket") not in computed


def test_a_lock_that_cannot_be_read(tmp_path: Path) -> None:
    with pytest.raises(Failed) as raised:
        place(tmp_path, b"\x00")
    assert all(f.code.startswith("INPUT-") for f in raised.value.findings)


def _as(entry: tuple[str, str, str], name: str, namespace: str | None = None) -> NamesLock:
    env, comp, kind = entry
    return lock((env, comp, ResourceName(kind, name, False, namespace, ())))  # type: ignore[arg-type]


STATE_BUCKET, DEV_KEY = ("project", "state", "bucket"), ("dev", "state", "base")
REGIONAL = "account-regional"


@pytest.mark.parametrize(
    ("content", "field"),
    [
        (_as(STATE_BUCKET, "acme-shop-state", "global"), BUCKET_FIELD),
        (_as(STATE_BUCKET, named("project", "log", "bucket").name, REGIONAL), BUCKET_FIELD),
        (_as(STATE_BUCKET, named("project", "trail", "bucket").name, REGIONAL), BUCKET_FIELD),
        (_as(STATE_BUCKET, "a.b.c-012345678901-eu-central-1-an", REGIONAL), BUCKET_FIELD),
        (_as(DEV_KEY, named("prod", "state").name), KEY_FIELD),
        (_as(DEV_KEY, named("project", "state").name), KEY_FIELD),
        (_as(DEV_KEY, named("project", "log").name), KEY_FIELD),
        (
            lock(
                ("dev", "state", named("prod", "state")), ("prod", "state", named("dev", "state"))
            ),
            KEY_FIELD,
        ),
        (lock(("dev", "state", named("prod", "state")), without="prod"), KEY_FIELD),
    ],
    ids=[
        *("global", "the-log", "computed-trail", "dots"),
        *("key-of-prod", "key-of-project", "computed-log", "swapped", "computed-of-prod"),
    ],
)
def test_a_name_of_another_resource(tmp_path: Path, content: NamesLock, field: str) -> None:
    with pytest.raises(Blocked) as raised:
        place(tmp_path, content)
    (finding,) = raised.value.findings
    assert finding.location is not None
    assert (finding.code, finding.location.path, finding.location.field) == (
        "NAMES-LOCK-001",
        REL,
        field,
    )
    entries = content.names.get(field.split(".")[1], {}).get("state", {}).values()
    assert all(entry.name not in finding.message for entry in entries)


# The known limit (plan Z1.5.3c, W1; plan-rv-security r1, A1-A9): a name of the right form
# that no entry of the lock and no name of the rules of today has passes. The deferral has
# the owner Z1.7.2, the guard of the state: before the first state outside a sandbox it
# confirms the bucket and the alias with a source outside the client's repository. When it
# does, this docstring points at the test of the guard; the cases stay as the record.
@pytest.mark.parametrize(
    "content",
    [
        _as(STATE_BUCKET, named("project", "state", "bucket", project="web").name, REGIONAL),
        _as(DEV_KEY, named("dev", "state", project="web").name),
        _as(DEV_KEY, "attacker-key"),
        _as(DEV_KEY, "acme-shop-prod-state-old"),
        _as(DEV_KEY, named("prod", "files").name),
    ],
    ids=["A1-state-of-another-project", "A3-key-of-another-project", "A4-any", "A5-old", "A7"],
)
def test_the_known_limit_names_outside_every_entry_pass(tmp_path: Path, content: NamesLock) -> None:
    assert isinstance(place(tmp_path, content), StateBackend)


@pytest.mark.parametrize(
    "kw",
    [
        {"credentials_account": "111122223333"},  # prod's, for dev
        {"credentials_account": "999999999999"},
        {"environment": "staging"},
        {"stage": "bootstrap-prod"},
        {"stage": "bootstrapx"},
    ],
)
def test_a_caller_outside_the_project(tmp_path: Path, kw: dict[str, str]) -> None:
    with pytest.raises(ValueError, match=r"not the project's|belongs|bootstrap"):
        place(tmp_path, lock(), **kw)


def test_the_account_of_the_backend_runs_a_stage_of_another_platform(tmp_path: Path) -> None:
    found = place(tmp_path, lock(), credentials_account="012345678901")
    assert found.credentials_account == found.account == "012345678901"
