"""The report of a run, format ``infra.run/v0`` (docs/formats/run.md).

One file ``report.json`` in the directory of the run, written once: what the run planned or
why it stopped, and the changes that need a human's approval. Its bytes are canonical JSON
(ADR-020: ASCII, sorted keys, no spaces, one LF) without a time stamp, so they are the same
on every system.

The report is read back as untrusted data: a process with the human's rights can change it.
``parse_report`` accepts only the canonical bytes of a valid model and never raises; every
problem is one code, ``RUN-REPORT-001``, whose message repeats no value and no key of the
file. This package never imports ``infra.domain.log`` and does no I/O.
"""

from collections.abc import Iterable
from typing import Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from infra.domain.approval.resource import RequiredApproval, requirements_of
from infra.domain.digests import HEX16, Hex16, Sha256Hex
from infra.domain.results import Finding, Location
from infra.domain.serialization import dumps_json
from infra.domain.stage.state_key import stage_problem
from infra.domain.tenancy.ids import ClientId, EnvId, ProjectId, StageId

RUN_SCHEMA: Final = "infra.run/v0"
REPORT_FILE: Final = "report.json"
MAX_REPORT_BYTES: Final = 1024 * 1024
SOURCE: Final = "run"
RUN_REPORT: Final = "RUN-REPORT-001"
RUNS_SHOWN: Final = "~/.infra/runs"

RunKind = Literal["plan", "blocked"]

_AGAIN = " Start the run again; do not edit the report by hand."
_TOO_LARGE = "The report of the run is larger than 1 MiB." + _AGAIN
_NOT_CANONICAL = "The report of the run is not in the canonical form infra writes." + _AGAIN
_NOT_FORMAT = "The report of the run is not a valid report infra.run/v0." + _AGAIN


class RunReport(BaseModel):
    """What one run planned (``plan``) or why it stopped (``blocked``)."""

    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, validate_by_name=True, validate_by_alias=True
    )

    schema_version: Literal["infra.run/v0"] = Field(alias="schema")
    run_id: Hex16
    kind: RunKind
    client: ClientId
    project: ProjectId
    environment: EnvId | None
    stage: StageId
    spec_hash: Sha256Hex
    plan_hash: Sha256Hex | None
    requirements: tuple[RequiredApproval, ...]

    @model_validator(mode="after")
    def _rules(self) -> Self:
        problem = stage_problem(self.project, self.environment, self.stage)
        if problem is not None:
            raise ValueError(problem)
        if (self.kind == "plan") != (self.plan_hash is not None):
            msg = "plan_hash must be present exactly for a run of kind plan"
            raise ValueError(msg)
        if self.kind == "blocked" and any(r.kind == "resource-action" for r in self.requirements):
            msg = "a blocked run has no plan, so no requirement of kind resource-action"
            raise ValueError(msg)
        if self.requirements != requirements_of(self.requirements):
            msg = "requirements must be sorted by kind, address and action, without repetitions"
            raise ValueError(msg)
        return self


def run_report(
    *,
    run_id: str,
    kind: RunKind,
    client: str,
    project: str,
    environment: str | None,
    stage: str,
    spec_hash: str,
    plan_hash: str | None,
    requirements: Iterable[RequiredApproval],
) -> RunReport:
    """The report with the list of requirements sorted and merged; ValidationError for values
    outside the format (a bug in the caller)."""
    return RunReport.model_validate(
        {
            "schema": RUN_SCHEMA,
            "run_id": run_id,
            "kind": kind,
            "client": client,
            "project": project,
            "environment": environment,
            "stage": stage,
            "spec_hash": spec_hash,
            "plan_hash": plan_hash,
            "requirements": requirements_of(requirements),
        }
    )


def report_bytes(report: RunReport) -> bytes:
    """The canonical form: ASCII JSON, sorted keys, no spaces, one LF at the end."""
    data: JsonValue = report.model_dump(mode="json", by_alias=True)
    return dumps_json(data, compact=True).encode("ascii")


def run_place(run_id: str | None, name: str = "") -> str:
    """A place in the directory of runs as the messages show it: never the expanded home
    directory, and a run identifier only when it has the form of one."""
    shown = run_id if run_id is not None and HEX16.fullmatch(run_id) else "<run_id>"
    return "/".join(part for part in (RUNS_SHOWN, shown, name) if part)


def report_finding(message: str, run_id: str | None) -> Finding:
    return Finding(
        source=SOURCE,
        severity="error",
        code=RUN_REPORT,
        message=message,
        location=Location(field=run_place(run_id, REPORT_FILE)),
    )


def parse_report(data: bytes) -> RunReport | Finding:
    """The report in ``data``, or ``RUN-REPORT-001``; never raises for any bytes."""
    if len(data) > MAX_REPORT_BYTES:
        return report_finding(_TOO_LARGE, None)
    try:
        report = RunReport.model_validate_json(data, strict=True)
    except ValueError, RecursionError:  # ValidationError is a ValueError
        return report_finding(_NOT_FORMAT, None)
    if report_bytes(report) != data:
        return report_finding(_NOT_CANONICAL, None)
    return report
