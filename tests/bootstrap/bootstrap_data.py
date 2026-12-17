"""The fixture's project.yaml as text, edits of it and the bootstrap stages it gives, through
the whole check of the text (plan Z1.3.10b, proof 1; review r1, condition 7)."""

import dataclasses

from infra.domain.bootstrap.spec import BootstrapStack, bootstrap_projection, bootstrap_stages
from infra.domain.spec.canonical import spec_hash
from infra.domain.tenancy.check import Tenancy, check_client, check_project, check_text, tenancy_of
from infra.domain.tenancy.models import Client, Environment, Project
from tenancy.tenancy_repo import VALID

ROOT = VALID / "s3"
PROJECT_SHOWN = "projects/shop/project.yaml"
CLIENT_TEXT = (ROOT / "client.yaml").read_text(encoding="utf-8")
PROJECT_TEXT = (ROOT / PROJECT_SHOWN).read_text(encoding="utf-8")
STAGES = ("bootstrap", "bootstrap-dev", "bootstrap-prod")
# AWS and the EU provider (plan Z1.2.8b): dev in AWS, eu at the EU provider alone.
SCW_ROOT = VALID / "scaleway"
SCW_CLIENT_TEXT = (SCW_ROOT / "client.yaml").read_text(encoding="utf-8")
SCW_PROJECT_TEXT = (SCW_ROOT / PROJECT_SHOWN).read_text(encoding="utf-8")
SCW_STAGES = ("bootstrap", "bootstrap-dev")


def edit(*changes: tuple[str, str], text: str = PROJECT_TEXT) -> str:
    """``text`` with each ``old`` (which must occur) replaced once by ``new``."""
    for old, new in changes:
        assert old in text, old
        text = text.replace(old, new, 1)
    return text


# Notification routes (plan Z1.3.7, D1): the list, the project's routes and routes of dev.
# The fixtures stay without them, so the bootstrap goldens prove an unchanged spec_hash.
ROUTES = (
    "monitoring:\n"
    "  allowed_recipients:\n"
    '    domains: ["example.com"]\n'
    '    addresses: ["oncall@partner.example"]\n'
    "  routes:\n"
    '    - {type: "email", address: "ops@example.com"}\n'
    '    - {type: "email", address: "oncall@partner.example"}\n'
)
DEV_BUDGET = '    budget: {amount: 300, currency: "USD"}\n'
DEV_ROUTES = (
    '    monitoring:\n      routes:\n        - {type: "email", address: "dev-alerts@example.com"}\n'
)
MONITORING_TEXT = edit((DEV_BUDGET, DEV_BUDGET + DEV_ROUTES)) + ROUTES


def tenancy(text: str = PROJECT_TEXT, client_text: str = CLIENT_TEXT) -> Tenancy:
    """check_text -> check_project -> tenancy_of; raises ``Failed`` on any finding."""
    client = check_client(check_text(client_text, "client.yaml", Client))
    project = check_project(check_text(text, PROJECT_SHOWN, Project), "shop")
    return tenancy_of(client, project, "shop")


def specs(text: str = PROJECT_TEXT, client_text: str = CLIENT_TEXT) -> dict[str, BootstrapStack]:
    """The projection of every bootstrap stage, the part of the EU provider included."""
    own = tenancy(text, client_text)
    return {stage: bootstrap_projection(own, stage) for stage in bootstrap_stages(own)}


def scw_specs(text: str = SCW_PROJECT_TEXT) -> dict[str, BootstrapStack]:
    return specs(text, SCW_CLIENT_TEXT)


def hashes(text: str = PROJECT_TEXT) -> dict[str, str]:
    return {stage: spec_hash(stack) for stage, stack in specs(text).items()}


def with_environments(own: Tenancy, **environments: Environment) -> Tenancy:
    """``own`` with environments replaced or added, without the checks of the text."""
    merged = {**own.project.environments, **environments}
    project = own.project.model_copy(update={"environments": merged})
    return dataclasses.replace(own, project=project)


def project_of(own: Tenancy, **update: object) -> Tenancy:
    return dataclasses.replace(own, project=own.project.model_copy(update=update))


def environment(account: str, region: str = "eu-central-1", amount: int = 10) -> Environment:
    return Environment.model_validate(
        {
            "production": False,
            "aws": {"account": account, "region": region},
            "budget": {"amount": amount, "currency": "USD"},
        }
    )
