"""Eval scenarios of Z1.3.10b (plan, "Testy", rows "akceptacja 3" and "eval"; DoD: the row
of Z1.12.3 names these tests)."""

import json

import pytest

from bootstrap.bootstrap_data import edit, specs, tenancy
from infra.cli.exit_codes import ExitCode, exit_code_for
from infra.domain.bootstrap.classify import (
    CHANGE,
    REFERENCE,
    TRUST_REMOVED,
    ConfirmedReference,
    MissingReference,
    classify,
)
from infra.domain.bootstrap.spec import BootstrapStack, bootstrap_problems
from infra.domain.results import Failed, Finding
from infra.domain.spec.canonical import canonical_json
from infra.domain.spec.rules import COMPONENT_RESERVED
from spec.spec_repo import edit as edit_spec
from spec.spec_repo import failures as spec_failures


@pytest.mark.parametrize("name", ["log", "state", "trail"])
def test_eval_scenario_bootstrap_components(name: str) -> None:
    """Proof 3: the bootstrap specification with its components is valid, and the same
    component in a human's spec.yaml is SPEC-COMPONENT-002."""
    for stack in specs().values():
        assert name in {component.name for component in stack.spec.components} or (
            name != "trail" and stack.metadata.stage != "bootstrap"
        )
        assert bootstrap_problems(stack) == []
        assert BootstrapStack.model_validate(json.loads(canonical_json(stack))) == stack
    found = spec_failures(edit_spec(('name: "main"', f'name: "{name}"')))
    assert [f.code for f in found] == [COMPONENT_RESERVED]


READER = '      - {account: "123456789012", role: "ci/infra-reader"}\n'


def _outcome(found: tuple[Finding, ...]) -> list[tuple[str, str | None]]:
    text = "".join(f.model_dump_json() for f in found)
    for value in ("ci/infra-reader", "123456789012", "platform-team", "1200", "EUR"):
        assert value not in text
    return [(f.code, f.location.field if f.location else None) for f in found]


def test_eval_scenario_removed_human_blocks_until_the_bootstrap_package() -> None:
    current = specs(edit((READER, "")))
    for stage, reference in specs().items():
        found = classify(current[stage], ConfirmedReference(reference))
        assert _outcome(found) == [(TRUST_REMOVED, "identities.aws.plan_assumers")]
        assert exit_code_for(found) == ExitCode.BLOCKED


def test_eval_scenario_no_confirmed_reference_blocks() -> None:
    for stack in specs().values():
        found = classify(stack, MissingReference("absent"))
        assert _outcome(found) == [(REFERENCE, None)]
        assert exit_code_for(found) == ExitCode.BLOCKED


def test_eval_scenario_budget_change_warns() -> None:
    current = specs(edit(("amount: 1000,", "amount: 1200,")))
    reference = specs()
    found = classify(current["bootstrap-prod"], ConfirmedReference(reference["bootstrap-prod"]))
    assert _outcome(found) == [(CHANGE, "environments.prod.budget.amount")]
    assert exit_code_for(found) == ExitCode.OK
    assert classify(current["bootstrap-dev"], ConfirmedReference(reference["bootstrap-dev"])) == ()


def test_eval_scenario_project_without_owner_and_with_another_currency() -> None:
    text = edit(
        ('  owner: "platform-team"\n', ""),
        ('amount: 300, currency: "USD"', 'amount: 300, currency: "EUR"'),
    )
    with pytest.raises(Failed) as caught:
        tenancy(text)
    found = caught.value.findings
    assert sorted(_outcome(found)) == [
        ("INPUT-SCHEMA-001", "environments.dev.budget.currency"),
        ("INPUT-SCHEMA-001", "metadata.owner"),
    ]
