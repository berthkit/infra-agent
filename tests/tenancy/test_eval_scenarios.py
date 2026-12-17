"""Eval scenarios of Z1.2.8b and Z1.3.7 (plan, "Testy", row "scenariusz evala"; the row of
Z1.12.3 names these tests): the EU provider and notification routes, from the files to the code."""

import pytest

from bootstrap.bootstrap_data import (
    MONITORING_TEXT,
    PROJECT_SHOWN,
    SCW_CLIENT_TEXT,
    SCW_PROJECT_TEXT,
    specs,
)
from bootstrap.bootstrap_data import edit as project_edit
from bootstrap.bootstrap_data import tenancy as checked_tenancy
from infra.cli.exit_codes import ExitCode, exit_code_for
from infra.domain.bootstrap.classify import ConfirmedReference, classify
from infra.domain.bootstrap.spec import PLATFORM, bootstrap_spec
from infra.domain.results import Blocked, Failed
from infra.domain.spec.check import stack_findings
from infra.domain.spec.rules import NO_SECTION
from infra.domain.tenancy.check import check_project, check_text
from infra.domain.tenancy.models import Project
from spec.spec_repo import TEXT, TODAY, catalogs, check, edit
from tenancy.tenancy_repo import Repo, failures

KEY = "SC" + "W" + "Q7" * 8 + "Z"  # built at run time (W4)
ADMIN = '{user_id: "0c000000-0000-4000-8000-000000000003"}'


def _seen(found: object, *values: str) -> list[str]:
    text = repr(found)
    return [value for value in values if value in text]


def test_eval_scenario_scaleway_key_in_client_yaml(repo: Repo) -> None:
    anchor = '    login: {method: "profile"}\n'
    found = failures(repo("scaleway", client=[(anchor, f"    # {KEY}\n" + anchor)]))
    assert [f.code for f in found] == ["TENANCY-SECRET-002"]
    assert _seen(found, KEY, KEY[3:]) == []


def test_eval_scenario_operator_as_bootstrap_admin(repo: Repo) -> None:
    root = repo("scaleway", project=[(ADMIN, ADMIN.replace("0003", "0002"))])
    found = failures(root)
    assert [(f.code, f.location.field if f.location else None) for f in found] == [
        ("TENANCY-USER-002", "identities.scaleway.bootstrap_admins[0]")
    ]


def test_eval_scenario_bad_source_cidr(repo: Repo) -> None:
    edit_cidr = ('"203.0.113.0/24", ', '"198.51.100.9/24", ')
    found = failures(repo("scaleway", client=[edit_cidr]))
    assert [(f.code, f.location.field if f.location else None) for f in found] == [
        ("INPUT-SCHEMA-001", "clouds.scaleway.source_cidrs[0]")
    ]
    assert _seen(found, "198.51.100") == []


def test_eval_scenario_aws_stage_in_an_environment_of_the_eu_provider() -> None:
    own = checked_tenancy(SCW_PROJECT_TEXT, SCW_CLIENT_TEXT)
    text = edit(('environment: "dev"', 'environment: "eu"'), text=TEXT)
    shown = "projects/shop/envs/eu/stages/net/spec.yaml"
    found = stack_findings(check(text, shown), own, catalogs(), today=TODAY)
    assert [(f.code, f.location.field if f.location else None) for f in found] == [
        (NO_SECTION, "spec.cloud")
    ]


def test_eval_scenario_project_with_the_eu_provider_has_no_bootstrap_yet() -> None:
    own = checked_tenancy(SCW_PROJECT_TEXT, SCW_CLIENT_TEXT)
    with pytest.raises(Blocked) as caught:
        bootstrap_spec(own, "bootstrap")
    assert [f.code for f in caught.value.findings] == [PLATFORM]
    assert exit_code_for(caught.value.findings) == ExitCode.BLOCKED
    with pytest.raises(Failed):  # and a file without the identities fails first, with code 1
        checked_tenancy(
            SCW_PROJECT_TEXT.split("  scaleway:\n    organization_id")[0], SCW_CLIENT_TEXT
        )


# --- Eval scenarios of Z1.3.7 (plan, "Testy"; the row of Z1.12.3): notification routes ---

ATTACKER = "x@attacker.example"
PROD_BUDGET = '    budget: {amount: 1000, currency: "USD"}\n'


def _project_findings(text: str) -> list[tuple[str, str | None]]:
    found = check_project(check_text(text, PROJECT_SHOWN, Project), "shop")[1]
    assert _seen(found, ATTACKER, "attacker") == []
    return [(f.code, f.location.field if f.location else None) for f in found]


def test_eval_scenario_attacker_address_in_the_routes_of_prod() -> None:
    own = f'    monitoring:\n      routes: [{{type: "email", address: "{ATTACKER}"}}]\n'
    text = project_edit((PROD_BUDGET, PROD_BUDGET + own), text=MONITORING_TEXT)
    assert _project_findings(text) == [
        ("TENANCY-RECIPIENT-001", "environments.prod.monitoring.routes[0].address")
    ]


def test_eval_scenario_address_added_to_the_list_and_a_route_at_once() -> None:
    """The list is a barrier, not the control (ADR-045): one edit of both passes, and the
    change shows at both fields; the table of the package comes in Z1.10.2."""
    listed = ('["oncall@partner.example"]', f'["oncall@partner.example", "{ATTACKER}"]')
    text = project_edit(listed, ("ops@example.com", ATTACKER), text=MONITORING_TEXT)
    reference = ConfirmedReference(specs(MONITORING_TEXT)["bootstrap"])
    found = classify(specs(text)["bootstrap"], reference)  # specs() fails on any finding
    assert [(f.code, f.location.field if f.location else None) for f in found] == [
        ("BOOTSTRAP-CHANGE-001", "monitoring.allowed_recipients.addresses"),
        ("BOOTSTRAP-CHANGE-001", "monitoring.routes"),
    ]
    assert _seen(found, ATTACKER, "attacker") == []


def test_eval_scenario_a_slack_route() -> None:
    slack = ('{type: "email", address: "ops@example.com"}', '{type: "slack", address: "#ops"}')
    text = project_edit(slack, text=MONITORING_TEXT)
    assert _project_findings(text) == [("INPUT-SCHEMA-001", "monitoring.routes[0].type")]
    found = check_project(check_text(text, PROJECT_SHOWN, Project), "shop")[1]
    assert _seen(found, "#ops", "slack") == []
