"""The name of the log bucket from ``names.lock.yaml`` of the stage ``bootstrap`` (plan
Z1.11.7h, D6; conditions 3, 6, 10, 19, 20), with the real adapter of files.

``resource_name`` is watched in every test: called without a frozen name it would compute
one, and the test fails.
"""

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from test_log_backend import OP_ID, access

from aws_guard_fixtures import valid_tenancy
from fs_links import hardlink
from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.discovery import discover
from infra.app import bootstrap_names as module
from infra.app.log_backend import log_target
from infra.app.log_bucket import log_bucket
from infra.cli.exit_codes import exit_code_for
from infra.domain.naming import (
    FrozenName,
    LogicalName,
    NamesLock,
    Placement,
    ResourceName,
    merged_lock,
    names_lock_bytes,
    resource_name,
)
from infra.domain.results import Blocked, Failed, Finding
from infra.domain.yaml_input import MAX_BYTES

AWS = load_catalogs()["aws"]
ACCOUNT, REGION = "012345678901", "eu-central-1"  # the backend of valid_tenancy
REL = "projects/shop/bootstrap/generated/names.lock.yaml"
FIELD = "names.project.log.bucket"
NAME = f"acme-shop-project-log-{ACCOUNT}-{REGION}-an"


def named(component: str = "log", account: str = ACCOUNT, region: str = REGION) -> ResourceName:
    """The name a render of the bootstrap gives, before there is a lock."""
    logical = LogicalName("acme", "shop", "project", component)
    found = resource_name(logical, "bucket", Placement("aws", account, region), AWS)
    assert isinstance(found, ResourceName)
    return found


def frozen(name: str, namespace: Any = "global") -> ResourceName:
    """An entry of the log's bucket with any name."""
    return ResourceName("bucket", name, False, namespace, named().scope)


def lock(
    *entries: tuple[str, str, ResourceName], client: str = "acme", project: str = "shop"
) -> NamesLock:
    return merged_lock(None, client, project, entries)


LOG = ("project", "log", named())


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The frozen names ``resource_name`` got, in order."""

    def watched(*args: Any, frozen: FrozenName | None = None) -> Any:
        assert frozen is not None, "a name of the log bucket was computed"
        found.append(frozen.name)
        return resource_name(*args, frozen=frozen)

    found: list[str] = []
    monkeypatch.setattr(module, "resource_name", watched)
    return found


@pytest.fixture
def repo(tmp_path: Path, calls: list[str]) -> Path:
    (tmp_path / "client.yaml").write_bytes(b"x")
    (tmp_path / REL).parent.mkdir(parents=True)
    return tmp_path


def read(repo: Path) -> str:
    return log_bucket(valid_tenancy(), discover(repo, None), AWS)


def stops(repo: Path) -> Finding:
    with pytest.raises((Blocked, Failed)) as raised:
        read(repo)
    assert isinstance(raised.value, Blocked | Failed)
    (finding,) = raised.value.findings
    assert exit_code_for([finding]) == (2 if isinstance(raised.value, Blocked) else 1)
    return finding


def test_the_name_the_bootstrap_froze(repo: Path, calls: list[str]) -> None:
    # Condition 20: the bytes are the tool's own.
    (repo / REL).write_bytes(names_lock_bytes(lock(LOG, ("project", "state", named("state")))))
    assert (read(repo), calls) == (NAME, [NAME])
    assert log_target(valid_tenancy(), access("plan"), read(repo), OP_ID).bucket == NAME


@pytest.mark.parametrize(
    ("content", "field"),
    [
        (None, None),
        (lock(("dev", "log", named())), FIELD),
        (lock(("project", "state", named("state"))), FIELD),
        (lock(("project", "log", ResourceName("base", "x-y", False, None, ()))), FIELD),
    ],
    ids=["no-file", "no-project", "no-log", "no-bucket"],
)
def test_eval_scenario_without_the_entry_no_name_is_computed(
    repo: Path, calls: list[str], content: NamesLock | None, field: str | None
) -> None:
    # Z1.12.3: NAMES-LOCK-004, never a computed name.
    if content is not None:
        (repo / REL).write_bytes(names_lock_bytes(content))
    finding = stops(repo)
    assert (finding.code, calls) == ("NAMES-LOCK-004", [])
    assert finding.location is not None
    assert (finding.location.path, finding.location.field) == (REL, field)
    assert "from the history of the repository" in finding.message
    assert "start with infra bootstrap" in finding.message


@pytest.mark.parametrize(
    "content",
    [
        lock(LOG, project="other"),
        lock(LOG, client="other"),
        lock(("project", "log", named(account="123456789012"))),
        lock(("project", "log", named(region="eu-west-1"))),
        lock(("project", "log", frozen("ab"))),
        lock(("project", "log", frozen("a" * 64))),
    ],
    ids=["project", "client", "account", "region", "two-characters", "too-long"],
)
def test_a_name_that_does_not_fit_its_place(repo: Path, content: NamesLock) -> None:
    # Condition 10: what log_target would refuse with ValueError is a finding here.
    (repo / REL).write_bytes(names_lock_bytes(content))
    finding = stops(repo)
    assert finding.code == "NAMES-LOCK-001"
    for names in content.names.values():
        for kinds in names.values():
            assert kinds["bucket"].name not in finding.model_dump_json()


@pytest.mark.parametrize("name", [named("state").name, "some-other-bucket"])
def test_the_lock_can_name_another_bucket_of_the_backend(repo: Path, name: str) -> None:
    # Condition 19: a known limit, held by the policy of infra-log-writer and by Object Lock.
    namespace = "account-regional" if name.endswith("-an") else "global"
    (repo / REL).write_bytes(names_lock_bytes(lock(("project", "log", frozen(name, namespace)))))
    assert read(repo) == name


def _crlf(path: Path) -> None:
    path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))


def _garbage(path: Path) -> None:
    path.write_bytes(b"names: [\n")


def _large(path: Path) -> None:
    path.write_bytes(b"#" * (MAX_BYTES + 1))


def _directory(path: Path) -> None:
    path.unlink()
    path.mkdir()


def _link(path: Path) -> None:
    hardlink(path.with_name("other.yaml"), path)


def _spelled(path: Path) -> None:
    path.parent.rename(path.parent.with_name("Generated"))


@pytest.mark.parametrize(
    ("change", "code"),
    [
        (_crlf, "NAMES-LOCK-002"),
        (_garbage, "INPUT-YAML-001"),
        (_large, "INPUT-READ-001"),
        (_directory, "INPUT-READ-001"),
        (_link, "INPUT-PATH-001"),
        (_spelled, "CONTEXT-PATH-001"),
    ],
)
def test_a_file_that_cannot_be_trusted(
    repo: Path, change: Callable[[Path], None], code: str
) -> None:
    # The same on every system: other letter case is no missing file on Linux either.
    (repo / REL).write_bytes(names_lock_bytes(lock(LOG)))
    change(repo / REL)
    assert stops(repo).code == code
