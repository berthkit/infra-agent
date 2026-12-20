"""The criterion of Z1.8.3b on fakes of the log and the terminal: an approval holds only for
its address and action; one of a previous plan or from before a change of spec_hash does not
pass; plan, approval and package without a new plan pass (N-043-1). The whole path in the CLI
comes with the approval command and ``infra package``."""

import inspect

import pytest

from approval_fakes import BUCKET, PLAN, SPEC, ScriptedTerminal, entry_context, required
from infra.app.approval import grant_approval
from infra.app.approval_lookup import ApprovalEvaluation, evaluate_approvals
from infra.domain.approval.document import document_hash, prefix, resource_action_document
from infra.domain.approval.resource import RequiredApproval, ResourceAction, requirements_of
from infra.domain.log.keys import ChainRef
from log_fakes import CLIENT, PROD, PROJECT, MemoryDecisionLog, op_id

DEV = ChainRef(CLIENT, PROJECT, "dev", "data")
OTHER_PLAN, OTHER_SPEC = "7" * 64, "8" * 64


def _plan_and_approve(log: MemoryDecisionLog, requirement: RequiredApproval) -> str:
    """The run of a plan reported ``requirement``; a human approves it in a terminal."""
    document = resource_action_document(
        requirement,
        client=CLIENT,
        project=PROJECT,
        environment=PROD.environment,
        stage=PROD.stage,
        spec_hash=SPEC,
        plan_hash=PLAN,
    )
    terminal = ScriptedTerminal([prefix(document_hash(document))])
    granted = grant_approval(terminal, log, document, entry_context(op_id(1)), PROD)
    return granted.document_hash


def _package(
    log: MemoryDecisionLog,
    requirements: tuple[RequiredApproval, ...],
    *,
    chain: ChainRef = PROD,
    spec_hash: str = SPEC,
    plan_hash: str = PLAN,
) -> ApprovalEvaluation:
    return evaluate_approvals(
        log, chain, requirements, spec_hash=spec_hash, plan_hash=plan_hash, accept_queued=False
    )


def test_plan_approval_package_without_a_new_plan() -> None:
    """N-043-1: the package gets the hash of the approval for its ``approvals`` field."""
    log = MemoryDecisionLog()
    requirements = requirements_of([required()])
    digest = _plan_and_approve(log, requirements[0])
    creates = log.creates
    assert _package(log, requirements) == ApprovalEvaluation(granted=(digest,), missing=())
    assert log.creates == creates  # the evaluation writes nothing
    parameters = set(inspect.signature(evaluate_approvals).parameters)
    assert parameters == {"log", "chain", "requirements", "spec_hash", "plan_hash", "accept_queued"}


@pytest.mark.parametrize(
    ("address", "action"),
    [
        (BUCKET.replace("[0]", "[1]"), "forget"),
        ("module.assets.aws_s3_bucket.logs[0]", "forget"),
        (BUCKET, "delete"),
        (BUCKET, "delete-create"),
        (BUCKET, "create-delete"),
    ],
)
def test_the_approval_holds_only_for_its_address_and_action(
    address: str, action: ResourceAction
) -> None:
    log = MemoryDecisionLog()
    _plan_and_approve(log, required())
    other = (required(address, action),)
    assert _package(log, other) == ApprovalEvaluation(granted=(), missing=other)


def test_the_approval_holds_only_in_its_stage() -> None:
    log = MemoryDecisionLog()
    _plan_and_approve(log, required())
    wanted = (required(),)
    assert _package(log, wanted, chain=DEV) == ApprovalEvaluation(granted=(), missing=wanted)


def test_an_approval_of_a_previous_plan_does_not_pass() -> None:
    log = MemoryDecisionLog()
    _plan_and_approve(log, required())
    wanted = (required(),)
    evaluation = _package(log, wanted, plan_hash=OTHER_PLAN)
    assert evaluation == ApprovalEvaluation(granted=(), missing=wanted)


def test_an_approval_from_before_a_change_of_spec_hash_does_not_pass() -> None:
    log = MemoryDecisionLog()
    _plan_and_approve(log, required())
    wanted = (required(),)
    evaluation = _package(log, wanted, spec_hash=OTHER_SPEC)
    assert evaluation == ApprovalEvaluation(granted=(), missing=wanted)


def test_one_of_two_approvals_is_missing() -> None:
    log = MemoryDecisionLog()
    requirements = requirements_of([required(), required("terraform_data.a", "delete")])
    digest = _plan_and_approve(log, requirements[0])
    evaluation = _package(log, requirements)
    assert evaluation == ApprovalEvaluation(granted=(digest,), missing=requirements[1:])
