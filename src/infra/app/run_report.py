"""Start a run and keep its report (``~/.infra/runs/<run_id>/report.json``).

Every error is ``Failed`` with one ``error`` finding (``RUN-*``). A report read back is
untrusted data: only the canonical bytes of a valid report of the same run pass.
"""

from infra.domain.results import Failed, Finding
from infra.domain.run.report import RunReport, parse_report, report_bytes, report_finding
from infra.ports.runs import RunDir, RunStore


def begin_run(store: RunStore) -> RunDir:
    """A new run with its own directory; the one place where a run starts."""
    return store.create_run()


def save_report(store: RunStore, report: RunReport) -> None:
    """Write the report once, into the directory of ``report.run_id``."""
    store.write_report(report.run_id, report_bytes(report))


def load_report(store: RunStore, run_id: str) -> RunReport | None:
    """The report of the run ``run_id``. None means "no such run or report": for a consumer
    that needs the report this is an error, never an empty list of requirements."""
    data = store.read_report(run_id)
    if data is None:
        return None
    report = parse_report(data)
    if isinstance(report, Finding):
        raise Failed(report_finding(report.message, run_id))
    if report.run_id != run_id:
        message = "The report in the directory of this run belongs to another run."
        raise Failed(report_finding(message + " Start the run again.", run_id))
    return report
