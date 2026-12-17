"""``guard_aws`` with an offline phase run by its caller (plan Z1.2.5j, J1, J12; W-P2, W-Q1,
W-Q2, W-J2).

``backend`` and ``offline`` come together; a result of another stage, one without a tenancy
or one passed without the other is ``GUARD-ENFORCE-001``, and a stopping finding in it, or
no isolated configuration, ends with its own findings. Nothing starts in any of these
cases: no ``materialize``, no ``probe``, no ``tool_env``. A result of the backend account
gives what ``guard_aws`` gives without it, without reading the files again.
"""

from dataclasses import replace

import pytest

from aws_guard_fixtures import Files, Source, Store, context, valid_tenancy
from infra.app.guard import GuardedAws, guard_aws, offline_aws_check
from infra.domain.context import Context
from infra.domain.guard.aws_env import AwsStage
from infra.domain.guard.aws_isolation import OfflineCheck
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from scw_guard_fixtures import BACKEND, backend_facts, backend_files

HOME = {"HOME": "/home/user"}
# The bootstrap stage of tests/fixtures/tenancy/valid/s3 is the backend account.
STAGE = AwsStage(BACKEND, "eu-central-1", "aws")


def bootstrap() -> Context:
    return context(environment=None, stage="bootstrap")


def clean_offline() -> OfflineCheck:
    offline = offline_aws_check(bootstrap(), valid_tenancy(), HOME, backend_files(), False)
    assert (offline.findings, offline.stage) == ((), STAGE)
    assert offline.isolated is not None
    return offline


def run(
    offline: OfflineCheck | None,
    backend: AwsStage | None,
    tenancy: Tenancy | None,
    files: Files | None = None,
) -> tuple[GuardedAws, Store, Source]:
    store, source = Store(), Source(backend_facts())
    with guard_aws(
        bootstrap(),
        tenancy,
        HOME,
        files or backend_files(),
        store,
        source,
        windows=False,
        backend=backend,
        offline=offline,
    ) as guarded:
        return guarded, store, source


def nothing_started(guarded: GuardedAws, store: Store, source: Source) -> None:
    assert (guarded.tool_env, guarded.worker, guarded.cleanup_findings) == (None, None, ())
    assert (store.materialized, source.requests, store.handed_out) == ([], [], 0)


OTHER = AwsStage("111122223333", "eu-central-1", "aws")


@pytest.mark.parametrize(
    ("offline", "backend"),
    [
        pytest.param("clean", None, id="offline-without-backend"),
        pytest.param(None, STAGE, id="backend-without-offline"),
        pytest.param("clean", OTHER, id="another-stage"),
        pytest.param("no-stage", STAGE, id="offline-without-a-stage"),
    ],
)
def test_an_assembly_error_is_enforce_and_starts_nothing(
    offline: str | None, backend: AwsStage | None
) -> None:
    given = None
    if offline == "clean":
        given = clean_offline()
    elif offline == "no-stage":
        given = replace(clean_offline(), stage=None)
    guarded, store, source = run(given, backend, valid_tenancy())
    assert [(f.code, f.severity) for f in guarded.result.findings] == [
        ("GUARD-ENFORCE-001", "error")
    ]
    nothing_started(guarded, store, source)


def test_a_missing_tenancy_is_enforce_and_starts_nothing() -> None:
    guarded, store, source = run(clean_offline(), STAGE, None)
    assert [f.code for f in guarded.result.findings] == ["GUARD-ENFORCE-001"]
    nothing_started(guarded, store, source)


BLOCKED = Finding(source="guard", severity="blocked", code="GUARD-ENV-001", message="m.")
APPROVAL = Finding(source="guard", severity="approval_required", code="GUARD-TLS-002", message="m.")
WARNING = Finding(source="guard", severity="warning", code="GUARD-REGION-002", message="m.")


@pytest.mark.parametrize("finding", [BLOCKED, APPROVAL], ids=["blocked", "approval"])
def test_a_stopping_finding_starts_nothing_even_with_a_configuration(finding: Finding) -> None:
    # W-P2: the configuration of a result with a stopping finding is never used.
    given = replace(clean_offline(), findings=(WARNING, finding))
    assert given.isolated is not None
    guarded, store, source = run(given, STAGE, valid_tenancy())
    assert set(guarded.result.findings) == {WARNING, finding}
    nothing_started(guarded, store, source)


def test_no_configuration_without_a_stopping_finding_starts_nothing() -> None:
    # W-Q2: the branch of B18c, isolated is None whatever the findings say.
    given = replace(clean_offline(), findings=(WARNING,), isolated=None)
    guarded, store, source = run(given, STAGE, valid_tenancy())
    assert [f.code for f in guarded.result.findings] == ["GUARD-REGION-002"]
    nothing_started(guarded, store, source)


def test_the_backends_result_gives_the_same_without_a_second_read() -> None:
    # W-J2: the result handed in is used as it is; the files are not read again.
    files = backend_files()
    given, store, source = run(clean_offline(), STAGE, valid_tenancy(), files)
    assert files.reads == 0
    own_store, own_source = Store(), Source(backend_facts())
    with guard_aws(
        bootstrap(), valid_tenancy(), HOME, backend_files(), own_store, own_source, windows=False
    ) as own:
        pass
    assert given.result == own.result
    assert (given.tool_env, given.worker) == (own.tool_env, own.worker)
    assert given.tool_env is not None
    assert source.requests == own_source.requests
    assert len(store.materialized) == store.handed_out == 1
