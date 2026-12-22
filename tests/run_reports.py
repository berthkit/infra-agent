"""Run reports for the tests of approvals from a report (plan Z1.8.3e): client ``shop``,
project ``web``, environment ``prod``, stage ``data``; the hashes of ``approval_fakes``."""

from typing import Any

from approval_fakes import BUCKET, PLAN, SPEC, required
from infra.domain.run.report import RunReport, run_report

DB = "aws_db_instance.main"
need = required
__all__ = ["BUCKET", "DB", "PLAN", "need", "report"]


def report(**changes: Any) -> RunReport:
    """A plan with two requirements, sorted: ``DB`` forget, then ``BUCKET`` forget."""
    fields: dict[str, Any] = {
        "run_id": "3f9a0c1d2e4b5a69",
        "kind": "plan",
        "client": "shop",
        "project": "web",
        "environment": "prod",
        "stage": "data",
        "spec_hash": SPEC,
        "plan_hash": PLAN,
        "requirements": [need(BUCKET), need(DB)],
    }
    return run_report(**(fields | changes))
