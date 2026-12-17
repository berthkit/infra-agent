"""Notification routes and the list of allowed recipients in project.yaml (plan Z1.3.7, D1-D3,
D6-D8, D10, D12; review r1, conditions 3, 5, 8, 9)."""

import pytest

from bootstrap.bootstrap_data import (
    DEV_BUDGET,
    DEV_ROUTES,
    MONITORING_TEXT,
    PROJECT_SHOWN,
    PROJECT_TEXT,
    ROUTES,
    SCW_CLIENT_TEXT,
    SCW_PROJECT_TEXT,
    edit,
    tenancy,
)
from infra.domain.results import Finding
from infra.domain.tenancy.check import check_project, check_text
from infra.domain.tenancy.models import EmailRoute, Project
from infra.domain.tenancy.rules import NO_ROUTES_ENTRY, RECIPIENT
from infra.domain.tenancy.rules import ROUTES as ROUTES_CODE
from spec.spec_repo import catalogs
from tenancy.tenancy_repo import Repo, failures

SCHEMA = "INPUT-SCHEMA-001"
ATTACKER = "x@attacker.example"
DEV_ROUTE = "dev-alerts@example.com"
PROD_BUDGET = '    budget: {amount: 1000, currency: "USD"}\n'
EU_BUDGET = '    budget: {amount: 400, currency: "USD"}\n'
EU_ROUTES = DEV_ROUTES.replace(DEV_ROUTE, "eu-alerts@example.com")
LIST = (
    "  allowed_recipients:\n"
    '    domains: ["example.com"]\n'
    '    addresses: ["oncall@partner.example"]\n'
)


def found(text: str) -> list[Finding]:
    """Every finding of project.yaml alone: the file and the project rules."""
    return check_project(check_text(text, PROJECT_SHOWN, Project), "shop")[1]


def where(findings: object) -> list[tuple[str, str | None]]:
    assert isinstance(findings, (list, tuple))
    return [(f.code, f.location.field if f.location else None) for f in findings]


def unseen(findings: object, *values: str) -> bool:
    """No value from the file in the findings (F29; review r1, condition 8)."""
    text = repr(findings)
    return not any(value in text for value in values)


def with_route(address: str, *, at: str = "project") -> str:
    """MONITORING_TEXT with ``address`` as the first route of the project or of dev."""
    old = "ops@example.com" if at == "project" else DEV_ROUTE
    return edit((old, address), text=MONITORING_TEXT)


def scw_text(*changes: tuple[str, str]) -> str:
    """The project of AWS and the EU provider with the project's routes and the list."""
    return edit(*changes, text=SCW_PROJECT_TEXT + ROUTES)


def test_the_valid_section_passes_and_holds_its_values() -> None:
    project = tenancy(MONITORING_TEXT).project
    assert project.monitoring is not None
    assert project.monitoring.allowed_recipients is not None
    assert project.monitoring.allowed_recipients.domains == ("example.com",)
    assert [r.address for r in project.monitoring.routes] == [
        "ops@example.com",
        "oncall@partner.example",
    ]
    assert found(MONITORING_TEXT) == []


def test_routes_of_an_environment() -> None:
    """D12: the environment's own routes replace the project's; else the project's; else
    none. An environment without aws gets the project's too (review r1, remark 10)."""
    project = tenancy(MONITORING_TEXT).project
    assert project.monitoring is not None
    assert project.routes_of("dev") == (EmailRoute(type="email", address=DEV_ROUTE),)
    assert project.routes_of("prod") == project.monitoring.routes
    assert tenancy().project.routes_of("prod") == ()
    with pytest.raises(KeyError):
        project.routes_of("qa")
    assert len(tenancy(scw_text(), SCW_CLIENT_TEXT).project.routes_of("eu")) == 2


# --- TENANCY-RECIPIENT-001 (ADR-045; D3) ------------------------------------------------


@pytest.mark.parametrize(
    ("address", "at", "field"),
    [
        (ATTACKER, "project", "monitoring.routes[0].address"),
        (ATTACKER, "dev", "environments.dev.monitoring.routes[0].address"),
        ("x@ops.example.com", "project", "monitoring.routes[0].address"),  # no subdomains
        ("x@example.co", "dev", "environments.dev.monitoring.routes[0].address"),
        ("other@partner.example", "project", "monitoring.routes[0].address"),  # not the address
    ],
)
def test_an_address_outside_the_list(address: str, at: str, field: str) -> None:
    findings = found(with_route(address, at=at))
    assert where(findings) == [(RECIPIENT, field)]
    assert "allowed_recipients" in findings[0].message
    assert unseen(findings, address, address.partition("@")[2])


@pytest.mark.parametrize(
    "address", ["oncall@partner.example", "anyone@example.com", "a.b+c@example.com"]
)
def test_an_address_in_the_list_or_of_a_listed_domain(address: str) -> None:
    assert found(with_route(address, at="dev")) == []
    if address not in MONITORING_TEXT:  # a route of the project already
        assert found(with_route(address)) == []


def test_without_a_list_every_route_is_an_error() -> None:
    findings = found(edit((LIST, ""), text=MONITORING_TEXT))
    assert where(findings) == [
        (RECIPIENT, "monitoring.routes[0].address"),
        (RECIPIENT, "monitoring.routes[1].address"),
        (RECIPIENT, "environments.dev.monitoring.routes[0].address"),
    ]
    assert all("no list of allowed recipients" in f.message for f in findings)
    assert unseen(findings, "ops@", "oncall@", "dev-alerts@", "example.com")


def test_routes_of_an_environment_in_a_project_without_the_section(repo: Repo) -> None:
    """Review r1, condition 3: the list lives in the project's section monitoring, which also
    needs the project's routes; through the files too."""
    findings = found(edit((DEV_BUDGET, DEV_BUDGET + DEV_ROUTES)))
    assert where(findings) == [(RECIPIENT, "environments.dev.monitoring.routes[0].address")]
    assert "monitoring.allowed_recipients" in findings[0].message
    assert "also needs the project's routes" in findings[0].message
    root = repo(project=[(PROD_BUDGET, PROD_BUDGET + DEV_ROUTES)])
    assert where(failures(root)) == [(RECIPIENT, "environments.prod.monitoring.routes[0].address")]


# --- TENANCY-ROUTES-001 (ADR-008; D10) --------------------------------------------------


def test_routes_of_an_environment_without_aws() -> None:
    findings = found(scw_text((EU_BUDGET, EU_BUDGET + EU_ROUTES)))
    assert where(findings) == [(ROUTES_CODE, "environments.eu.monitoring")]
    assert unseen(findings, "eu-alerts")


def test_no_finding_for_the_project_s_routes_or_an_environment_with_aws() -> None:
    """The project's routes feed the backend's topic, also in a project with an environment
    of the EU provider; an environment with aws and scaleway may have its own (D10)."""
    assert found(scw_text()) == []
    dev = '    aws: {account: "123456789012", region: "eu-west-1"}\n'
    assert found(scw_text((dev, dev + EU_ROUTES))) == []
    eu = '    scaleway: {project_id: "0b000000-0000-4000-8000-000000000001", region: "fr-par"}\n'
    aws = '    aws: {account: "012345678901", region: "eu-central-1"}\n'
    assert found(scw_text((eu, eu + aws), (EU_BUDGET, EU_BUDGET + EU_ROUTES))) == []


def test_the_message_names_an_entry_of_the_differences_of_scaleway() -> None:
    """Review r1, condition 5: a renamed entry would leave a dead reference."""
    assert NO_ROUTES_ENTRY in catalogs()["scaleway"].differences
    (finding,) = found(scw_text((EU_BUDGET, EU_BUDGET + EU_ROUTES)))
    assert f"the entry {NO_ROUTES_ENTRY} of the differences of Scaleway" in finding.message


# --- INPUT-SCHEMA-001: the shape (D1, D2, D7, D8; review r1, conditions 8, 9) --------------

CHAT = "Routes of chat channels (Slack, Teams) come later (ADR-046)"


@pytest.mark.parametrize("kind", ["slack", "teams"])
@pytest.mark.parametrize(
    ("old", "field"),
    [
        ("ops@example.com", "monitoring.routes[0].type"),
        (DEV_ROUTE, "environments.dev.monitoring.routes[0].type"),
    ],
)
def test_a_chat_route_is_a_schema_error(kind: str, old: str, field: str) -> None:
    route = f'{{type: "email", address: "{old}"}}'
    findings = found(
        edit((route, f'{{type: "{kind}", channel: "qq-sentinel"}}'), text=MONITORING_TEXT)
    )
    assert where(findings) == [(SCHEMA, field)]
    assert CHAT in findings[0].message
    assert unseen(findings, "qq-sentinel", kind)


def _empty_routes(text: str) -> str:
    lines = '    - {type: "email", address: "ops@example.com"}\n'
    lines += '    - {type: "email", address: "oncall@partner.example"}\n'
    return edit(("  routes:\n" + lines, "  routes: []\n"), text=text)


@pytest.mark.parametrize(
    ("text", "field", "message"),
    [
        (_empty_routes(MONITORING_TEXT), "monitoring.routes", "must not be empty"),
        (
            edit((DEV_ROUTES, "    monitoring: {routes: []}\n"), text=MONITORING_TEXT),
            "environments.dev.monitoring.routes",
            "must not be empty",
        ),
        (
            edit((LIST, "  allowed_recipients: {}\n"), text=MONITORING_TEXT),
            "monitoring.allowed_recipients",
            "must list at least one domain or address",
        ),
        (
            edit(
                (LIST, "  allowed_recipients: {domains: [], addresses: []}\n"), text=MONITORING_TEXT
            ),
            "monitoring.allowed_recipients",
            "must list at least one domain or address",
        ),
        (
            edit(("ops@example.com", "oncall@partner.example"), text=MONITORING_TEXT),
            "monitoring.routes",
            "must not contain the same entry twice",
        ),
        (
            edit((ROUTES, "monitoring:\n" + LIST), text=MONITORING_TEXT),
            "monitoring.routes",
            "This field is required.",
        ),
        (
            edit(
                ("monitoring:\n  allowed", "monitoring:\n  colour: blue\n  allowed"),
                text=MONITORING_TEXT,
            ),
            "monitoring.colour",
            "Unknown field; see docs/formats/ for the fields of this file.",
        ),
    ],
    ids=["empty", "empty-override", "empty-list", "empty-lists", "twice", "missing", "unknown"],
)
def test_shapes_that_are_schema_errors(text: str, field: str, message: str) -> None:
    findings = found(text)
    assert [(f.code, f.location.field if f.location else None, f.message) for f in findings] == [
        (SCHEMA, field, message)
    ]


@pytest.mark.parametrize(
    ("old", "new", "field"),
    [
        ("ops@example.com", "Ops@Example.com", "monitoring.routes[0].address"),
        ("ops@example.com", "qq$sentinel@example.com", "monitoring.routes[0].address"),
        ('["example.com"]', '["qq-sentinel.example."]', "monitoring.allowed_recipients.domains[0]"),
        (
            '["oncall@partner.example"]',
            '["qq@sentinel"]',
            "monitoring.allowed_recipients.addresses[0]",
        ),
        (DEV_ROUTE, "qq sentinel@example.com", "environments.dev.monitoring.routes[0].address"),
    ],
)
def test_a_value_outside_the_pattern_is_not_repeated(old: str, new: str, field: str) -> None:
    findings = found(edit((old, new), text=MONITORING_TEXT))
    assert where(findings) == [(SCHEMA, field)]
    assert "lowercase ASCII" in findings[0].message
    assert unseen(findings, new.strip('[]"'), "sentinel", "Ops@")


def test_a_null_section_is_no_section() -> None:
    """Review r1, condition 6 d, for the model."""
    assert tenancy(PROJECT_TEXT + "monitoring: null\n").project == tenancy().project
