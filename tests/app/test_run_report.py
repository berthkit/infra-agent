"""The report of a run end to end on the real ``HomeRunStore`` in a temporary directory:
a run with a plan and a blocked run are written and read back with the golden bytes."""

from pathlib import Path

import pytest

from infra.adapters.fs.runs import HomeRunStore
from infra.app.run_report import begin_run, load_report, save_report
from infra.domain.approval.resource import RequiredApproval
from infra.domain.results import Failed
from infra.domain.run.report import REPORT_FILE, RUN_REPORT, RunReport, report_bytes, run_report

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "run"
SPEC, PLAN = "5" * 64, "a" * 64


def _need(address: str, code: str) -> RequiredApproval:
    return RequiredApproval(
        kind="resource-action", address=address, action="forget", policy_codes=(code,)
    )


def _report(run_id: str, kind: str) -> RunReport:
    needs = [
        _need("module.assets.aws_s3_bucket.this[0]", "POLICY-STATEFUL-001"),
        _need("aws_db_instance.main", "POLICY-STATEFUL-002"),
    ]
    planned = kind == "plan"
    return run_report(
        run_id=run_id,
        kind="plan" if planned else "blocked",
        client="shop",
        project="web",
        environment="prod",
        stage="data",
        spec_hash=SPEC,
        plan_hash=PLAN if planned else None,
        requirements=needs if planned else (),
    )


@pytest.fixture
def store(tmp_path: Path) -> HomeRunStore:
    return HomeRunStore(tmp_path / ".infra" / "runs")


@pytest.mark.parametrize("kind", ["plan", "blocked"])
def test_a_report_is_saved_and_loaded(store: HomeRunStore, kind: str) -> None:
    run = begin_run(store)
    report = _report(run.run_id, kind)
    save_report(store, report)
    assert load_report(store, run.run_id) == report
    golden = (GOLDEN / f"report-{kind}.json").read_bytes()
    assert (run.path / REPORT_FILE).read_bytes() == golden.replace(
        b"3f9a0c1d2e4b5a69", run.run_id.encode()
    )


def test_no_run_is_none(store: HomeRunStore) -> None:
    assert load_report(store, "0123456789abcdef") is None
    assert load_report(store, begin_run(store).run_id) is None


def test_the_report_of_another_run_is_refused(store: HomeRunStore) -> None:
    first, second = begin_run(store), begin_run(store)
    data = report_bytes(_report(first.run_id, "plan"))
    (second.path / REPORT_FILE).write_bytes(data)
    with pytest.raises(Failed) as raised:
        load_report(store, second.run_id)
    [found] = raised.value.findings
    assert (found.code, found.severity) == (RUN_REPORT, "error")
    assert found.location is not None and second.run_id in str(found.location.field)
    assert first.run_id not in found.model_dump_json()


def test_a_damaged_report_is_refused_with_the_place_of_its_run(store: HomeRunStore) -> None:
    run = begin_run(store)
    (run.path / REPORT_FILE).write_bytes(b"{}")
    with pytest.raises(Failed) as raised:
        load_report(store, run.run_id)
    [found] = raised.value.findings
    assert found.code == RUN_REPORT and found.location is not None
    assert found.location.field == f"~/.infra/runs/{run.run_id}/{REPORT_FILE}"


def test_a_report_goes_only_to_the_directory_of_its_run(store: HomeRunStore) -> None:
    first, second = begin_run(store), begin_run(store)
    save_report(store, _report(second.run_id, "blocked"))
    assert not (first.path / REPORT_FILE).exists()
    assert (second.path / REPORT_FILE).is_file()
