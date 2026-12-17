"""The owner and the budgets of project.yaml (plan Z1.3.10b, D1, D2; review r1, condition 6)."""

from pathlib import Path

import pytest

from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from tenancy.tenancy_repo import Repo, failures

OWNER = '  owner: "platform-team"\n'
BACKEND_BUDGET = '  budget: {amount: 50, currency: "USD"}\n'
DEV_BUDGET = '    budget: {amount: 300, currency: "USD"}\n'
CURRENCY = (
    "Input should be 'USD'. The currency of a budget must be the currency of cost "
    "estimates, in this version USD (ADR-037); see docs/formats/project.md."
)


def _only(root: Path) -> tuple[str, str | None, str]:
    (one,) = failures(root)
    assert one.location is not None
    return one.code, one.location.field, one.message


def test_the_fixture_has_an_owner_and_budgets(repo: Repo) -> None:
    project = load_tenancy(RepoRoot.resolve(repo()), "shop").project
    assert project.metadata.owner == "platform-team"
    assert (project.backend.budget.amount, project.backend.budget.currency) == (50, "USD")
    assert {env: e.budget.amount for env, e in project.environments.items()} == {
        "dev": 300,
        "prod": 1000,
    }


@pytest.mark.parametrize(
    ("old", "field"),
    [
        (OWNER, "metadata.owner"),
        (BACKEND_BUDGET, "backend.budget"),
        (DEV_BUDGET, "environments.dev.budget"),
    ],
)
def test_the_owner_and_the_budgets_are_required(repo: Repo, old: str, field: str) -> None:
    assert _only(repo(project=[(old, "")])) == (
        "INPUT-SCHEMA-001",
        field,
        "This field is required.",
    )


@pytest.mark.parametrize("value", ["qq@sentinel.example", "QQSentinel", "q"])
def test_an_owner_is_an_identifier_without_its_value(repo: Repo, value: str) -> None:
    code, field, message = _only(repo(project=[('"platform-team"', f'"{value}"')]))
    assert (code, field) == ("INPUT-SCHEMA-001", "metadata.owner")
    assert value not in message


WHOLE = "Must be a whole number, without quotes."


@pytest.mark.parametrize(
    ("amount", "message"),
    [
        ("300.0", WHOLE),
        ("1e3", WHOLE),
        ('"300"', WHOLE),
        ("true", WHOLE),
        ("null", WHOLE),
        ("0", "Must be at least 1."),
        ("-300", "Must be at least 1."),
        ("1000000001", "Must be at most 1000000000."),
        ("9223372036854775808", "Must be at most 1000000000."),
    ],
)
def test_an_amount_is_a_whole_number_within_the_format(
    repo: Repo, amount: str, message: str
) -> None:
    edit = ("amount: 300,", f"amount: {amount},")
    assert _only(repo(project=[edit])) == (
        "INPUT-SCHEMA-001",
        "environments.dev.budget.amount",
        message,
    )


@pytest.mark.parametrize("amount", ["0x12C", "0o454", "0300", "+300", "300"])
def test_other_yaml_notations_of_a_whole_number_read_as_that_number(
    repo: Repo, amount: str
) -> None:
    # Condition 6: one value, so one canonical form (test_spec.py compares the spec_hash).
    root = repo(project=[("amount: 300,", f"amount: {amount},")])
    project = load_tenancy(RepoRoot.resolve(root), "shop").project
    assert project.environments["dev"].budget.amount == 300


def test_an_underscore_in_an_amount_reads_as_the_number(repo: Repo) -> None:
    root = repo(project=[("amount: 1000,", "amount: 1_000,")])
    project = load_tenancy(RepoRoot.resolve(root), "shop").project
    assert project.environments["prod"].budget.amount == 1000


@pytest.mark.parametrize(
    ("old", "new", "field"),
    [
        (BACKEND_BUDGET, BACKEND_BUDGET.replace("USD", "EUR"), "backend.budget.currency"),
        (DEV_BUDGET, DEV_BUDGET.replace("USD", "EUR"), "environments.dev.budget.currency"),
        (DEV_BUDGET, DEV_BUDGET.replace('"USD"', '"usd"'), "environments.dev.budget.currency"),
    ],
)
def test_a_currency_other_than_usd_names_the_currency_of_estimates(
    repo: Repo, old: str, new: str, field: str
) -> None:
    code, where, message = _only(repo(project=[(old, new)]))
    assert (code, where, message) == ("INPUT-SCHEMA-001", field, CURRENCY)
    assert "EUR" not in message
    assert "usd" not in message


def test_other_literal_fields_get_no_currency_note(repo: Repo) -> None:
    code, field, message = _only(repo(project=[('kind: "Project"', 'kind: "Projects"')]))
    assert (code, field) == ("INPUT-SCHEMA-001", "kind")
    assert message == "Input should be 'Project'."
