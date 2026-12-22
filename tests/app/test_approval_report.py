"""The approval from a run report on the real ``HomeRunStore`` and ``LocalRequestFiles`` in a
temporary directory, with the fakes of the terminal and the log (plan Z1.8.3e: the criterion,
D4, A3, A5, A9, W1, W5, W6, W8, W9)."""

import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import pytest

from approval_fakes import Answer, ScriptedTerminal, entry_context
from infra.adapters.fs.approval_requests import LocalRequestFiles
from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.runs import HomeRunStore
from infra.app.approval_lookup import evaluate_approvals
from infra.app.approval_report import (
    ALREADY,
    Prepared,
    ReportConfirmation,
    confirm_from_report,
    prepare_from_report,
)
from infra.app.run_report import begin_run, save_report
from infra.domain.approval.document import document_hash, prefix, resource_action_document
from infra.domain.approval.resource import RequiredApproval
from infra.domain.context import Context
from infra.domain.log.keys import ChainRef
from infra.domain.results import Blocked, Failed
from infra.ports.approval_requests import StageRequests
from log_fakes import MemoryDecisionLog, deny, op_id
from run_reports import BUCKET, DB, PLAN, need, report

STAGE = "projects/web/envs/prod/stages/data"
HEAD = 'apiVersion: "infra/v0"\nkind: "ApprovalRequests"\nrequests:\n'
SHOP = Context(client="shop", project=None, environment=None, stage=None, aws_profile=None)
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
BOTH = HEAD + "".join(
    f'  - address: "{a}"\n    action: "forget"\n    reason: "Rmarker"  # Cmarker\n'
    for a in (BUCKET, DB)
)
OLD = '  - address: "aws_s3_bucket.old"\n    action: "delete"\n    reason: "Rmarker"\n'


@dataclass
class Setup:
    store: HomeRunStore
    root: Path
    run_id: str

    def write(self, text: str, stage: str = STAGE) -> None:
        (self.root / stage / "approvals.yaml").write_bytes(text.encode("utf-8"))

    def prepare(self, context: Context = SHOP, files: Any = None) -> Prepared:
        files = files or LocalRequestFiles(RepoRoot.resolve(self.root))
        return prepare_from_report(self.store, files, context, self.run_id)


def _setup(tmp_path: Path, stage: str = STAGE, text: str | None = BOTH, **changes: Any) -> Setup:
    store = HomeRunStore(tmp_path / ".infra" / "runs")
    run_id = begin_run(store).run_id
    save_report(store, report(run_id=run_id, **changes))
    (tmp_path / "repo" / stage).mkdir(parents=True)
    setup = Setup(store, tmp_path / "repo", run_id)
    if text is not None:
        setup.write(text, stage)
    return setup


class Spy:
    """``RequestFiles`` that counts its calls (W8)."""

    calls = 0

    def read(self, project: str, environment: str | None, stage: str) -> StageRequests | None:
        self.calls += 1
        return None


def _hash(prepared: Prepared, item: RequiredApproval) -> str:
    found, chain = prepared.report, prepared.chain
    document = resource_action_document(
        item,
        client=chain.client,
        project=chain.project,
        environment=chain.environment,
        stage=chain.stage,
        spec_hash=found.spec_hash,
        plan_hash=PLAN,
    )
    return document_hash(document)


def _right(prepared: Prepared, *items: RequiredApproval) -> list[Answer]:
    return [prefix(_hash(prepared, item)) for item in items]


def _confirm(prepared: Prepared, terminal: Any, log: MemoryDecisionLog) -> ReportConfirmation:
    return confirm_from_report(prepared, terminal, log, entry_context(op_id(9)))


def _blocked(call: Any, *args: Any) -> Blocked:
    with pytest.raises(Blocked) as caught:
        call(*args)
    return caught.value


def _failed(call: Any, *args: Any) -> Failed:
    with pytest.raises(Failed) as caught:
        call(*args)
    return caught.value


def _log() -> MemoryDecisionLog:
    return MemoryDecisionLog("shop", "web")


def test_a_change_without_a_request_gives_code_3_and_the_snippet(tmp_path: Path) -> None:
    setup = _setup(tmp_path, text=None)
    blocked = _blocked(setup.prepare)
    assert [(f.code, f.location and f.location.address) for f in blocked.findings] == [
        ("APPROVAL-MISSING-001", DB),
        ("APPROVAL-MISSING-001", BUCKET),
    ]
    file: Any = (blocked.data or {})["approvals_file"]
    assert (file["path"], file["exists"]) == (f"{STAGE}/approvals.yaml", False)
    assert file["snippet"].startswith(HEAD)
    setup.write(HEAD + _item_db())
    blocked = _blocked(setup.prepare)
    file = (blocked.data or {})["approvals_file"]
    tail = '    action: "forget"\n    reason: ""\n'
    assert file["exists"] is True and file["snippet"] == f'  - address: "{BUCKET}"\n' + tail
    setup.write(HEAD + _item_db() + file["snippet"].replace('""', '"Moved."'))
    prepared = setup.prepare()
    assert (prepared.report.run_id, prepared.warnings) == (setup.run_id, ())


def _item_db() -> str:
    return f'  - address: "{DB}"\n    action: "forget"\n    reason: "Rmarker"\n'


def test_a_request_without_a_change_is_a_warning(tmp_path: Path) -> None:
    prepared = _setup(tmp_path, text=BOTH + OLD).prepare()
    assert [(f.code, f.severity) for f in prepared.warnings] == [
        ("APPROVAL-REQUEST-001", "warning")
    ]
    place = prepared.warnings[0].location
    assert place is not None and (place.field, place.address) == ("requests", "aws_s3_bucket.old")
    (tmp_path / "b").mkdir()
    blocked = _blocked(_setup(tmp_path / "b", text=HEAD + _item_db() + OLD).prepare)
    assert [f.code for f in blocked.findings] == ["APPROVAL-MISSING-001", "APPROVAL-REQUEST-001"]
    assert "marker" not in repr((blocked.findings, blocked.data))  # W9


def test_the_written_approvals_pass_evaluate_approvals(tmp_path: Path) -> None:
    prepared = _setup(tmp_path).prepare()
    log, needs = _log(), prepared.report.requirements
    terminal = ScriptedTerminal(_right(prepared, *needs))
    result = _confirm(prepared, terminal, log)
    assert [(w.address, w.seq) for w in result.written] == [(DB, 1), (BUCKET, 2)]
    evaluation = evaluate_approvals(
        log,
        prepared.chain,
        needs,
        spec_hash=prepared.report.spec_hash,
        plan_hash=PLAN,
        accept_queued=False,
    )
    assert evaluation.missing == ()
    assert evaluation.granted == tuple(sorted(w.document_hash for w in result.written))
    assert evaluation.granted == tuple(sorted(_hash(prepared, item) for item in needs))
    assert f"Approval 2 of 2 written: forget {BUCKET}, entry 2\n" in terminal.shown
    data = b"".join(v for vs in log.objects.values() for v in vs if v is not None)
    assert data.count(f'"run_id":"{prepared.report.run_id}"'.encode()) == 2


def test_an_interrupted_confirmation_says_what_was_written(tmp_path: Path) -> None:
    prepared = _setup(tmp_path).prepare()
    log, (first, second) = _log(), prepared.report.requirements
    terminal = ScriptedTerminal([*_right(prepared, first), "x", "y", "z"])
    blocked = _blocked(_confirm, prepared, terminal, log)
    assert [f.code for f in blocked.findings] == ["APPROVAL-PREFIX-001"]
    assert "marker" not in repr((blocked.findings, blocked.data))  # W9
    progress: Any = (blocked.data or {})["progress"]
    assert [w["address"] for w in progress["written"]] == [first.address]
    assert progress["remaining"] == [{"action": "forget", "address": second.address}]
    assert progress["already"] == [] and "approval" in (blocked.data or {})
    assert any(line.startswith("Approval 1 of 2 written") for line in terminal.shown)
    again = ScriptedTerminal(_right(prepared, second))
    result = _confirm(prepared, again, log)
    assert (result.already, [w.address for w in result.written]) == ((first,), [second.address])
    assert len(again.prompts) == 1
    assert again.shown[0] == f"An approval entry already exists: forget {first.address}\n"
    assert ALREADY == "an approval entry already exists"


@pytest.mark.parametrize(
    "context",
    [
        replace(SHOP, client="other"),
        replace(SHOP, project="api"),
        replace(SHOP, project="web", environment="dev"),
        replace(SHOP, project="web", environment="prod", stage="app"),
    ],
)
def test_a_report_of_another_client_or_place_is_blocked(tmp_path: Path, context: Context) -> None:
    """D4, W1, W8: before the file is read; no value of the report in the output."""
    setup, spy = _setup(tmp_path), Spy()
    blocked = _blocked(setup.prepare, context, spy)
    assert [(f.code, f.severity) for f in blocked.findings] == [("RUN-CONTEXT-001", "blocked")]
    assert spy.calls == 0 and blocked.data is None
    words = set(re.findall(r"[a-z0-9-]+", repr(blocked.findings)))
    assert words.isdisjoint(("shop", "web", "prod", "data", setup.run_id, PLAN)), words


@pytest.mark.parametrize(
    "stage", ["projects/web/envs/prod/stages/Data", "projects/web/Envs/prod/stages/data", "x/y"]
)
def test_the_stage_of_the_report_is_not_in_this_repository(tmp_path: Path, stage: str) -> None:
    """A2, W7: the same result on every system."""
    setup = _setup(tmp_path, stage=stage, text=BOTH)
    blocked = _blocked(setup.prepare)
    assert [(f.code, f.severity) for f in blocked.findings] == [("RUN-CONTEXT-001", "blocked")]
    assert "directory of the stage" in blocked.findings[0].message


def test_no_report_and_a_bad_report_read_no_file(tmp_path: Path) -> None:
    setup, spy = _setup(tmp_path), Spy()
    for run_id, code in (("0" * 16, "APPROVAL-RUN-001"), ("../x", "RUN-ID-001")):
        found = _failed(prepare_from_report, setup.store, spy, SHOP, run_id)
        assert [f.code for f in found.findings] == [code]
    path = tmp_path / ".infra" / "runs" / setup.run_id / "report.json"
    path.write_bytes(path.read_bytes().replace(b"}", b" }"))
    found = _failed(setup.prepare, SHOP, spy)
    assert [f.code for f in found.findings] == ["RUN-REPORT-001"] and spy.calls == 0


@pytest.mark.parametrize(
    "changes",
    [{"kind": "blocked", "plan_hash": None, "requirements": []}, {"requirements": []}],
)
def test_nothing_to_approve_touches_neither_log_nor_terminal(
    tmp_path: Path, changes: dict[str, Any]
) -> None:
    """A3."""
    prepared = _setup(tmp_path, **changes).prepare()
    log, terminal = _log(), ScriptedTerminal([])
    result = _confirm(prepared, terminal, log)
    assert (result.written, result.already) == ((), ())
    assert (log.reads, log.creates, terminal.shown, terminal.prompts) == (0, 0, [], [])


def test_a_credential_in_a_reason_stops_before_any_question(tmp_path: Path) -> None:
    """W5: the model is valid and every change has a request."""
    setup = _setup(tmp_path, text=BOTH.replace("Rmarker", f"key {AWS_KEY}", 1))
    found = _failed(setup.prepare)
    assert [f.code for f in found.findings] == ["APPROVAL-SECRET-002"]


def test_the_caller_cannot_swap_the_chain_or_use_the_queue(tmp_path: Path) -> None:
    """W6, A9: before the log is read and before a question."""
    prepared = _setup(tmp_path).prepare()
    swapped = replace(prepared, chain=ChainRef("shop", "web", "dev", "data"))
    terminal = ScriptedTerminal([])
    with pytest.raises(ValueError, match="chain"):
        _confirm(swapped, terminal, _log())
    queue = MemoryDecisionLog("shop", "web", local_queue=True)
    with pytest.raises(ValueError, match="queue"):
        _confirm(prepared, terminal, queue)
    assert (queue.reads, terminal.prompts) == (0, [])


@pytest.mark.parametrize(
    ("stage", "environment", "name"),
    [
        ("projects/web/bootstrap", None, "bootstrap"),
        ("projects/web/envs/prod/stages/bootstrap-prod", "prod", "bootstrap-prod"),
    ],
)
def test_the_bootstrap_stages_end_to_end(
    tmp_path: Path, stage: str, environment: str | None, name: str
) -> None:
    """A5: scope, the file of the stage, the chain, the write and the evaluation."""
    store = HomeRunStore(tmp_path / ".infra" / "runs")
    run_id = begin_run(store).run_id
    save_report(
        store, report(run_id=run_id, environment=environment, stage=name, requirements=[need(DB)])
    )
    (tmp_path / "repo" / stage).mkdir(parents=True)
    setup = Setup(store, tmp_path / "repo", run_id)
    setup.write(HEAD + _item_db(), stage)
    at = replace(SHOP, project="web", environment=environment, stage=name)
    prepared = setup.prepare(at)
    assert prepared.chain == ChainRef("shop", "web", environment, name)
    log = _log()
    _confirm(prepared, ScriptedTerminal(_right(prepared, need(DB))), log)
    evaluation = evaluate_approvals(
        log,
        prepared.chain,
        (need(DB),),
        spec_hash=prepared.report.spec_hash,
        plan_hash=PLAN,
        accept_queued=False,
    )
    assert evaluation.missing == ()


def test_json_and_a_failed_write(tmp_path: Path) -> None:
    """D6 and deviation 6: the warnings travel; no line in --json, which cannot show."""
    prepared = _setup(tmp_path, text=BOTH + OLD).prepare()
    log = _log()
    blocked = _blocked(_confirm, prepared, ScriptedTerminal([], problem="json"), log)
    assert [f.code for f in blocked.findings] == ["APPROVAL-TTY-001", "APPROVAL-REQUEST-001"]
    progress: Any = (blocked.data or {})["progress"]
    assert len(progress["remaining"]) == 2
    assert log.creates == 0
    log.create_faults = [lambda *_: None, deny()]
    terminal = ScriptedTerminal(_right(prepared, *prepared.report.requirements))
    found = _failed(_confirm, prepared, terminal, log)
    assert "LOG-WRITE-001" in [f.code for f in found.findings]
    assert any(line.startswith("Approval 1 of 2 written") for line in terminal.shown)
    quiet = ScriptedTerminal([], problem="json")
    progress = (_blocked(_confirm, prepared, quiet, log).data or {})["progress"]
    assert (quiet.shown, progress["already"]) == ([], [{"action": "forget", "address": DB}])


def test_no_text_of_the_file_reaches_any_output(tmp_path: Path) -> None:
    """W9: the reason and the comment; an unknown key stops the file without its value."""
    extra = '  - address: "aws_s3_bucket.old"\n    action: "delete"\n    reason: "Rmarker3"  # C2\n'
    setup = _setup(tmp_path, text=BOTH + extra)
    prepared = setup.prepare()
    assert [f.code for f in prepared.warnings] == ["APPROVAL-REQUEST-001"]
    log, terminal = _log(), ScriptedTerminal([])
    terminal.answers = _right(prepared, *prepared.report.requirements)
    result = _confirm(prepared, terminal, log)
    outputs = [terminal.shown, terminal.prompts, prepared, result]
    outputs.append([v for vs in log.objects.values() for v in vs])
    assert "marker" not in repr(outputs)
    setup.write(BOTH.replace("reason:", 'Kmarker: "Vmarker"\n    reason:', 1))
    found = _failed(setup.prepare)
    assert "marker" not in repr(found.findings)
