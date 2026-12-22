"""The approval of the changes of a run report (ADR-043; plan Z1.8.3e, D2, D4-D7).

Two phases, because the caller builds the log of the project only behind the account guard
and learns the project only from the report:

- ``prepare_from_report`` reads the report, checks its scope (``RUN-CONTEXT-001``, before
  anything else is read), reads ``approvals.yaml`` of the report's stage and matches the
  requests. A change without a request stops it (``APPROVAL-MISSING-001``, exit code 3) with
  a snippet to paste, before any log or question: all or nothing. No log, terminal or cloud.
- ``confirm_from_report`` asks only for the requirements without an approval entry in the
  log of the report's chain (``evaluate_approvals`` without entries of the local queue), in
  the order of the report, and writes each through ``grant_approval``. An interruption says
  which approvals were written (``data.progress``), so the next call does not ask for them.

A request approves nothing, and its reason never leaves the file: the document comes from
the fields of the report only (D7).
"""

from dataclasses import dataclass, replace
from typing import Final

from pydantic import JsonValue

from infra.app.approval import EntryContext, grant_approval
from infra.app.approval_lookup import evaluate_approvals
from infra.app.run_report import load_report
from infra.domain.approval.document import resource_action_document
from infra.domain.approval.requests import REQUESTS, check_requests
from infra.domain.approval.resource import RequiredApproval, ResourceAction
from infra.domain.context import Context
from infra.domain.human_file import locator, raise_findings
from infra.domain.log.keys import ChainRef
from infra.domain.results import Blocked, Failed, Finding, Location
from infra.domain.run.report import REPORT_FILE, RunReport, run_place
from infra.domain.run.request_match import match_requests, missing_findings, request_snippet
from infra.domain.run.scope import scope_finding, stage_dir_finding
from infra.ports.approval_requests import RequestFiles
from infra.ports.decision_log import DecisionLog
from infra.ports.runs import RunStore
from infra.ports.terminal import Terminal

APPROVAL_RUN: Final = "APPROVAL-RUN-001"
# An entry in the log, not a judgement that the change is approved (W6).
ALREADY: Final = "an approval entry already exists"
_NO_RUN: Final = (
    "There is no report of this run on this computer. Copy the run_id from the output of the "
    "plan on this computer, or plan again."
)


@dataclass(frozen=True)
class Prepared:
    report: RunReport
    chain: ChainRef
    warnings: tuple[Finding, ...]


@dataclass(frozen=True)
class Written:
    address: str
    action: ResourceAction
    document_hash: str
    seq: int


@dataclass(frozen=True)
class ReportConfirmation:
    run_id: str
    written: tuple[Written, ...]
    already: tuple[RequiredApproval, ...]  # an approval entry already exists
    warnings: tuple[Finding, ...]


def _chain(report: RunReport) -> ChainRef:
    return ChainRef(report.client, report.project, report.environment, report.stage)


def prepare_from_report(
    store: RunStore, files: RequestFiles, context: Context, run_id: str
) -> Prepared:
    """The report of ``run_id`` in the scope of ``context`` with a request for each of its
    requirements; see the module. ``Failed`` for the errors of the report (``RUN-*``,
    ``APPROVAL-RUN-001``) and of the file (``INPUT-*``, ``APPROVAL-SECRET-*``)."""
    report = load_report(store, run_id)
    if report is None:
        place = Location(field=run_place(run_id, REPORT_FILE))
        raise Failed(
            Finding(
                source="approval",
                severity="error",
                code=APPROVAL_RUN,
                message=_NO_RUN,
                location=place,
            )
        )
    outside = scope_finding(
        report,
        client=context.client,
        project=context.project,
        environment=context.environment,
        stage=context.stage,
    )
    if outside is not None:
        raise Blocked(outside)
    stage = files.read(report.project, report.environment, report.stage)
    if stage is None:
        raise Blocked(stage_dir_finding())
    requests, locate = None, None
    if stage.text is not None:
        requests, findings, parsed = check_requests(stage.text, stage.shown)
        raise_findings(findings)  # a secret stops it even with a valid model (W5)
        if requests is None or parsed is None:
            msg = "a file without findings must have validated"
            raise RuntimeError(msg)
        locate = locator(parsed, REQUESTS)
    match = match_requests(report, requests)
    found = missing_findings(match, locate, stage.shown)
    warnings = tuple(sorted((f for f in found if f.severity == "warning"), key=Finding.sort_key))
    if match.missing:
        snippet = request_snippet(match.missing, whole_file=stage.text is None)
        exists = stage.text is not None
        data: dict[str, JsonValue] = {
            "approvals_file": {"path": stage.shown, "exists": exists, "snippet": snippet}
        }
        missing = (f for f in found if f.severity != "warning")
        raise Blocked(*missing, *warnings, data=data)
    return Prepared(report=report, chain=_chain(report), warnings=warnings)


def _pairs(items: tuple[RequiredApproval, ...]) -> list[JsonValue]:
    return [{"action": item.action, "address": item.address} for item in items]


def confirm_from_report(
    prepared: Prepared, terminal: Terminal, log: DecisionLog, entry: EntryContext
) -> ReportConfirmation:
    """Ask for and write the missing approvals of ``prepared`` (see the module).

    The chain comes from the report; ``prepared.chain`` of another stage is a bug in the
    caller (ValueError), as is a log that is the local queue before bootstrap: the package
    takes no approval from the queue, so the caller refuses before this call (A9). A report
    without a plan or requirements returns at once without the log and the terminal (A3).
    ``entry.run_id`` becomes the report's. A ``Blocked`` of a question carries
    ``data.progress`` (``written``, ``already``, ``remaining``) and the warnings; errors of
    the log and an interruption pass unchanged, after the progress lines already shown.
    """
    report = prepared.report
    chain = _chain(report)
    if prepared.chain != chain:
        msg = "prepared.chain must be the chain of the report"
        raise ValueError(msg)
    if log.local_queue:
        msg = "approvals from a report are never written to the local queue"
        raise ValueError(msg)
    plan_hash = report.plan_hash
    if plan_hash is None or not report.requirements:
        return ReportConfirmation(report.run_id, (), (), prepared.warnings)
    context = replace(entry, run_id=report.run_id)
    missing = evaluate_approvals(
        log,
        chain,
        report.requirements,
        spec_hash=report.spec_hash,
        plan_hash=plan_hash,
        accept_queued=False,
    ).missing
    already = tuple(item for item in report.requirements if item not in missing)
    if missing and already and terminal.problem() is None:
        lines = (f"{ALREADY[:1].upper()}{ALREADY[1:]}: {i.action} {i.address}\n" for i in already)
        terminal.show("".join(lines))
    written: list[Written] = []
    for index, item in enumerate(missing):
        document = resource_action_document(
            item,
            client=chain.client,
            project=chain.project,
            environment=chain.environment,
            stage=chain.stage,
            spec_hash=report.spec_hash,
            plan_hash=plan_hash,
        )
        try:
            granted = grant_approval(terminal, log, document, context, chain)
        except Blocked as error:
            progress: JsonValue = {
                "written": [
                    {
                        "action": w.action,
                        "address": w.address,
                        "document_hash": w.document_hash,
                        "seq": w.seq,
                    }
                    for w in written
                ],
                "already": _pairs(already),
                "remaining": _pairs(missing[index:]),
            }
            data = {**(error.data or {}), "progress": progress}
            raise Blocked(*error.findings, *prepared.warnings, data=data) from None
        seq = granted.recorded.seq
        written.append(Written(item.address, item.action, granted.document_hash, seq))
        terminal.show(
            f"Approval {index + 1} of {len(missing)} written: {item.action} {item.address}, "
            f"entry {seq}\n"
        )
    return ReportConfirmation(report.run_id, tuple(written), already, prepared.warnings)
