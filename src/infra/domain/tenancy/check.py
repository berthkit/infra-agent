"""Check client.yaml and project.yaml from their text (plan Z1.2.1; Z1.1b.1, ADR-028).

Reading the files is the job of ``infra.adapters.fs.tenancy``; this module gets text and
returns models and findings, without I/O.

Order per file (plan P7): read as UTF-8; scan the raw text for secrets; check
YAML constructs and collect resolved scalars; scan the scalars for secrets the text scan
missed; scan key names; validate the model. Then client rules, project rules and, when both
files are valid, scope rules. Every finding of both files is reported at once, in one ``Failed``.
The check of one file is ``infra.domain.human_file``, shared with spec.yaml (plan Z1.3.1,
D8); this module gives it what is particular to the two files.

Messages come from the error type, the field path and fixed text only: never from input
values, ``str()`` of a library exception or a Pydantic error's ``msg`` with input in it.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath

from pydantic import BaseModel

from infra.domain import human_file
from infra.domain.human_file import SCHEMA, FileCheck, HumanFile, Locate, raise_findings, unreadable
from infra.domain.results import Failed, Finding, Location
from infra.domain.tenancy.ids import id_problem
from infra.domain.tenancy.models import FIELD_NAMES, SUSPENDED_SECTIONS, Client, Project
from infra.domain.tenancy.rules import (
    account_rules,
    client_rules,
    organization_rules,
    project_rules,
    scope_rules,
)
from infra.domain.tenancy.secrets import IDENTIFIER_MAPS
from infra.domain.yaml_input import DataPath, Parsed

CLIENT_FILE = PurePosixPath("client.yaml")
KEY_NAME_CODE = "TENANCY-SECRET-001"
VALUE_CODE = "TENANCY-SECRET-002"
ID = "TENANCY-ID-001"
_UNREACHABLE = "a file without findings must have validated"

# Plan Z1.2.8a, D2: the message depends on the key's name and place only, never on a value.
# The document follows the place (plan Z1.2.8b, D17): the top level is in either file.
_SUSPENDED = "Not supported in this version (ADR-027); remove this section. See "
_CLIENT_DOC = "docs/formats/client.md"
_PROJECT_DOC = "docs/formats/project.md"
_OTHER_BACKENDS = (
    " Other backends are not supported in this version (ADR-027); see docs/formats/project.md."
)
_CURRENCY = (
    " The currency of a budget must be the currency of cost estimates, in this version USD "
    "(ADR-037); see docs/formats/project.md."
)
_CHAT_ROUTES = (
    " Routes of chat channels (Slack, Teams) come later (ADR-046); this version takes "
    "e-mail only. See docs/formats/project.md."
)
# credentials belong outside the files (plan Z1.2.8a, D5); the advice names no platform.
_CREDENTIALS = "credentials belong in a profile or an environment variable."


def project_file(project_id: str) -> PurePosixPath:
    return PurePosixPath("projects", project_id, "project.yaml")


@dataclass(frozen=True)
class Tenancy:
    client: Client
    project: Project
    project_dir: str  # POSIX, relative to the root of the client repository


def _suspended_section(path: DataPath) -> str | None:
    """The document for a suspended platform's section, at the top, in clouds or in an
    environment; None for any other path."""
    if not path or path[-1] not in SUSPENDED_SECTIONS:
        return None
    if len(path) == 1:
        return f"{_CLIENT_DOC} or {_PROJECT_DOC}"
    if len(path) == 2 and path[0] == "clouds":
        return _CLIENT_DOC
    if len(path) == 3 and path[0] == "environments":
        return _PROJECT_DOC
    return None


def _unknown_field(path: DataPath) -> str | None:
    document = _suspended_section(path)
    return None if document is None else f"{_SUSPENDED}{document}."


def _currency(path: DataPath) -> bool:
    """budget.currency of the backend or of an environment (plan Z1.3.10b, D2)."""
    return path == ("backend", "budget", "currency") or (
        len(path) == 4 and path[0] == "environments" and path[2:] == ("budget", "currency")
    )


def _route_type(path: DataPath) -> bool:
    """routes[i].type of the project's or an environment's monitoring (plan Z1.3.7, D8)."""
    head, tail = path[:-4], path[-4:]
    in_place = head == () or (len(head) == 2 and head[0] == "environments")
    return in_place and tail[:2] == ("monitoring", "routes") and tail[3:] == ("type",)


def _other_variant(path: DataPath) -> str:
    if path == ("backend", "type"):
        return _OTHER_BACKENDS
    if _route_type(path):
        return _CHAT_ROUTES
    return _CURRENCY if _currency(path) else ""


TENANCY = HumanFile(
    source="tenancy",
    key_name_code=KEY_NAME_CODE,
    value_code=VALUE_CODE,
    credentials=_CREDENTIALS,
    field_names=FIELD_NAMES,
    quote_example="012345678901",  # an account number: the usual case in these files
    identifier_maps=IDENTIFIER_MAPS,
    unknown_field=_unknown_field,
    other_variant=_other_variant,
)


def _locator(parsed: Parsed) -> Locate:
    return human_file.locator(parsed, TENANCY)


def check_text[M: BaseModel](text: str, shown: str, model: type[M]) -> FileCheck[M]:
    """Secrets, YAML constructs, key names and the model, for the text of one file."""
    return human_file.check_text(text, shown, model, TENANCY)


def _raise_errors(findings: list[Finding]) -> None:
    """``raise_findings`` for client.yaml and project.yaml, whose rules give errors only: a
    finding left over (a warning) would be lost here, so it is a bug of infra (review r1 of
    plan Z1.3.5, condition 1)."""
    if raise_findings(findings):
        msg = "a warning of client.yaml or project.yaml has no caller to reach"
        raise RuntimeError(msg)


def check_project_id(project_id: str) -> None:
    problem = id_problem(project_id)
    if problem is not None:
        message = f"The project identifier {problem}."
        location = Location(field="project_id")
        raise Failed(
            Finding(source="tenancy", severity="error", code=ID, message=message, location=location)
        )


def check_client(check: FileCheck[Client]) -> FileCheck[Client]:
    """The file check plus the rules of client.yaml alone, when the file itself is valid
    (plan Z1.2.8b, D14)."""
    client, findings, parsed = check
    if client is not None and parsed is not None:
        findings = [*findings, *client_rules(client, _locator(parsed))]
    return client, findings, parsed


def client_of(check: FileCheck[Client]) -> Client:
    """The checked client; raises ``Failed`` with every finding of the file."""
    client, findings, _ = check
    _raise_errors(findings)
    if client is None:  # no findings means the model validated
        raise RuntimeError(_UNREACHABLE)
    return client


def check_project(check: FileCheck[Project], project_id: str) -> FileCheck[Project]:
    """The file check plus the project rules, when the file itself is valid."""
    project, findings, parsed = check
    if project is not None and parsed is not None:
        findings = [*findings, *project_rules(project, project_id, _locator(parsed))]
    return project, findings, parsed


def check_accounts(
    check: FileCheck[Project],
    others: Mapping[str, frozenset[str]],
    organizations: Mapping[str, frozenset[str]],
) -> FileCheck[Project]:
    """The project check plus ADR-036 and the exclusive Scaleway organization (plan Z1.2.8b,
    D2) against the other projects of the repository: their accounts and organizations."""
    project, findings, parsed = check
    if project is not None and parsed is not None:
        locate = _locator(parsed)
        findings = [
            *findings,
            *account_rules(project, others, locate),
            *organization_rules(project, organizations, locate),
        ]
    return project, findings, parsed


def project_of(check: FileCheck[Project]) -> Project:
    """The checked project; raises ``Failed`` with every finding of the file and its rules."""
    project, findings, _ = check
    _raise_errors(findings)
    if project is None:
        raise RuntimeError(_UNREACHABLE)
    return project


def tenancy_of(client: FileCheck[Client], project: FileCheck[Project], project_id: str) -> Tenancy:
    """Both files and the scope rules between them; raises ``Failed`` with every finding.

    ``project`` comes from ``check_project``. Findings keep the order client, project,
    scope rules.
    """
    client_model, client_findings, _ = client
    project_model, project_findings, parsed = project
    findings = [*client_findings, *project_findings]
    if client_model is not None and project_model is not None and parsed is not None:
        findings.extend(scope_rules(client_model, project_model, _locator(parsed)))
    _raise_errors(findings)
    if client_model is None or project_model is None:
        raise RuntimeError(_UNREACHABLE)
    return Tenancy(client_model, project_model, f"projects/{project_id}")


__all__ = [
    "CLIENT_FILE",
    "SCHEMA",
    "TENANCY",
    "FileCheck",
    "Tenancy",
    "check_accounts",
    "check_client",
    "check_project",
    "check_project_id",
    "check_text",
    "client_of",
    "project_file",
    "project_of",
    "tenancy_of",
    "unreadable",
]
