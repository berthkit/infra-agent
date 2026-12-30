"""Shared data of the Scaleway guard tests (plan Z1.2.5a).

tests/fixtures/tenancy/valid/scaleway: the backend account 012345678901 in eu-central-1,
``dev`` in AWS, ``eu`` at Scaleway and ``identities.scaleway`` (a mixed project). The AWS
stand-ins of aws_guard_fixtures answer for the backend account, the identity a Scaleway
stage checks in AWS (ADR-023). Every value is synthetic.
"""

import json
import re
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from aws_guard_fixtures import HELPER, MFA_TRUST, ROLE_ID, Files, Store
from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from infra.domain.context import AwsProfile, Context, ScwProfile
from infra.domain.guard import scw_required
from infra.domain.guard.aws_protocol import (
    CallerIdentity,
    CredentialInfo,
    IdentityFacts,
    RoleInfo,
)
from infra.domain.guard.scw_identity import ScwRequest, ScwResponse
from infra.domain.guard.scw_policies import (
    ADMIN_SETS,
    OPERATOR_PROJECT_SETS,
    PLAN_PROJECT_SETS,
    PLAN_READ_SETS,
)
from infra.domain.guard.scw_profile import IsolatedScwProfile
from infra.domain.guard.scw_required import REQUIRED
from infra.domain.guard.scw_tool_profile import ScwToolConfig
from infra.domain.results import Finding
from infra.domain.tenancy.check import Tenancy
from infra.ports.aws_identity import ToolEnv
from infra.ports.scaleway import MaterializedScwConfig, ScwToolPaths

SCALEWAY = Path(__file__).resolve().parent / "fixtures" / "tenancy" / "valid" / "scaleway"
BACKEND = "012345678901"
ORGANIZATION = "0a000000-0000-4000-8000-000000000001"
PROJECT = "0b000000-0000-4000-8000-000000000001"
OTHER_PROJECT = "0b000000-0000-4000-8000-000000000002"
SCW_PROFILE = ScwProfile("plan", "flag")
# W-K1: no literal of the shape of an access key anywhere in the repository; built here.
ACCESS_KEY = "SCW" + "0" * 17
# Not a user_id of project.yaml, so a search for it in a session finds only a leak.
SECRET_KEY = "0f000000-0000-4000-8000-00000000beef"  # noqa: S105 (synthetic)
PLAN_FIELDS: dict[str, str] = {
    "access_key": ACCESS_KEY,
    "secret_key": SECRET_KEY,
    "default_organization_id": ORGANIZATION,
    "default_project_id": PROJECT,
    "default_region": "fr-par",
    "default_zone": "fr-par-1",
}


def scw_config(fields: Mapping[str, str] = PLAN_FIELDS, name: str = "plan", top: str = "") -> bytes:
    """A Scaleway configuration file with ``fields`` in the profile ``name`` (``default``:
    the top level) after the text ``top``."""
    if name == "default":
        return (top + "".join(f"{k}: {v}\n" for k, v in fields.items())).encode()
    lines = "".join(f"    {k}: {v}\n" for k, v in fields.items())
    return f"{top}profiles:\n  {name}:\n{lines}".encode()


class ScwFiles:
    """A stand-in ``ScwUserFiles``: answers per file name and records the paths read."""

    def __init__(self, **answers: bytes | Finding | None) -> None:
        self.answers = {"config.yaml": scw_config(), **answers}
        self.paths: list[str] = []

    def read_config(self, path: str) -> bytes | Finding | None:
        self.paths.append(path)
        return self.answers.get(path.replace("\\", "/").rsplit("/", 1)[-1])


def backend_profile(helper: str = HELPER) -> str:
    return (
        f"[profile dev]\nrole_arn = arn:aws:iam::{BACKEND}:role/infra-plan\n"
        "source_profile = base\n\n"
        f"[profile base]\ncredential_process = {helper}\n"
    )


def backend_files(helper: str = HELPER) -> Files:
    return Files(backend_profile(helper))


def backend_facts(role: str = "infra-plan") -> IdentityFacts:
    """Like ``facts`` of aws_guard_fixtures, in the backend account: the subprocess reads the
    role only for a role the mode allows."""
    gate = role in ("infra-plan", "infra-bootstrap")
    return IdentityFacts(
        credentials=CredentialInfo(access_key_prefix="ASIA", method="assume-role"),
        caller=CallerIdentity(
            account=BACKEND,
            partition="aws",
            kind="assumed-role",
            role_name=role,
            role_id_prefix=ROLE_ID,
        ),
        role=RoleInfo(path="/", role_id=ROLE_ID, name=role, trust_policy=MFA_TRUST)
        if gate
        else None,
        role_skipped=not gate,
    )


def scw_tenancy() -> Tenancy:
    return load_tenancy(RepoRoot.resolve(SCALEWAY), "shop")


def without_scaleway_identities(tenancy: Tenancy) -> Tenancy:
    """The same project without identities.scaleway (model_copy skips validation)."""
    identities = tenancy.project.identities.model_copy(update={"scaleway": None})
    project = tenancy.project.model_copy(update={"identities": identities})
    return Tenancy(tenancy.client, project, tenancy.project_dir)


def both_blocks() -> Tenancy:
    """``eu`` with an aws block as well (model_copy skips the validation of the file)."""
    tenancy = scw_tenancy()
    environments = dict(tenancy.project.environments)
    aws = environments["dev"].aws
    environments["eu"] = environments["eu"].model_copy(update={"aws": aws})
    project = tenancy.project.model_copy(update={"environments": environments})
    return Tenancy(tenancy.client, project, tenancy.project_dir)


def eu_context(
    *,
    environment: str | None = "eu",
    stage: str | None = None,
    scw_profile: ScwProfile | None = SCW_PROFILE,
) -> Context:
    return Context(
        client="acme",
        project="shop",
        environment=environment,
        stage=stage,
        aws_profile=AwsProfile("dev", "flag"),
        scw_profile=scw_profile,
    )


def bootstrap_context() -> Context:
    return eu_context(environment=None, stage="bootstrap")


# --- the online phase (plan Z1.2.5h): answers of GetAPIKey and GetProject ---------------------

APPLICATION = "0d000000-0000-4000-8000-000000000001"  # operators[0] in project.yaml
OTHER_APPLICATION = "0d000000-0000-4000-8000-000000000002"
USER = "0c000000-0000-4000-8000-000000000002"
CREATED = "2026-12-11T10:00:00Z"
EXPIRES = "2026-12-11T10:55:00Z"
DATE = "Fri, 11 Dec 2026 10:05:00 GMT"
# W1: a secret the API would never send back (F26), recognizable on every way out.
ANSWER_SECRET = "0e000000-0000-4000-8000-00000000beef"  # noqa: S105 (synthetic)


def key_body(**changes: object) -> bytes:
    """A GetAPIKey answer of the plan key (the shape of the SDK, F26; FH4); ``changes``
    replace fields, ``None`` writes ``null`` and ``...`` removes the field."""
    fields: dict[str, object] = {
        "access_key": ACCESS_KEY,
        "secret_key": ANSWER_SECRET,
        "application_id": APPLICATION,
        "user_id": None,
        "description": "description-of-the-key-marker",
        "created_at": CREATED,
        "updated_at": CREATED,
        "expires_at": EXPIRES,
        "default_project_id": PROJECT,
        "editable": True,
        "deletable": True,
        "managed": False,
        "creation_ip": "192.0.2.1",
    }
    fields.update(changes)
    return json.dumps({k: v for k, v in fields.items() if v is not ...}).encode()


def project_body(**changes: object) -> bytes:
    fields: dict[str, object] = {
        "id": PROJECT,
        "name": "eu",
        "organization_id": ORGANIZATION,
        "created_at": CREATED,
        "updated_at": CREATED,
        "description": "",
        "qualification": None,
    }
    fields.update(changes)
    return json.dumps({k: v for k, v in fields.items() if v is not ...}).encode()


# The projects of this organization in client.yaml and its default project (FB7).
PROJECTS = (ORGANIZATION, PROJECT, OTHER_PROJECT)
PROJECT_NAME = "name-of-a-project-marker"


def projects_body(
    ids: Sequence[str] = PROJECTS, total: object = None, organization: str = ORGANIZATION
) -> bytes:
    """A page of ListProjects (the shape of the SDK, FB5); ``total`` without a value counts
    ``ids``."""
    projects = [
        json.loads(project_body(id=one, name=PROJECT_NAME, organization_id=organization))
        for one in ids
    ]
    total = len(ids) if total is None else total
    return json.dumps({"total_count": total, "projects": projects}).encode()


def answer(body: bytes, status: int = 200, dates: tuple[str, ...] = (DATE,)) -> ScwResponse:
    return ScwResponse(status, dates, body)


# --- the IAM lists (plan Z1.2.5n): the form of the SDK (FN1-FN3) and of the sandbox (FN4) ------

IAM_MARK = "name-of-an-iam-object-marker"
OPERATORS = ("0c000000-0000-4000-8000-000000000002", "0c000000-0000-4000-8000-000000000001")
ADMIN = "0c000000-0000-4000-8000-000000000003"
Json = dict[str, Any]
# The bearer of an administrator's key, for ``key_body`` and ``listed_key``.
OF_ADMIN: dict[str, object] = {"application_id": None, "user_id": ADMIN}


def iam_id(number: int) -> str:
    return f"0f000000-0000-4000-8000-{number:012x}"


def rule(*sets: str, **changes: object) -> Json:
    """A rule in the scope of the organization; ``...`` removes a field."""
    fields: Json = {
        "permission_set_names": list(sets),
        "condition": "",
        "deny": False,
        "project_ids": [],
        "organization_id": ORGANIZATION,
        "account_root_user_id": None,
    }
    fields.update(changes)
    return {k: v for k, v in fields.items() if v is not ...}


def project_rule(*sets: str, **changes: object) -> Json:
    return rule(*sets, **{"project_ids": [PROJECT], "organization_id": None, **changes})


def group(number: int, **changes: object) -> Json:
    fields: Json = {
        "id": iam_id(number),
        "organization_id": ORGANIZATION,
        "name": IAM_MARK,
        "user_ids": [],
        "application_ids": [],
        "all_users": False,
        "all_applications": False,
    }
    fields.update(changes)
    return {k: v for k, v in fields.items() if v is not ...}


def policy(number: int, *rules: Json, **changes: object) -> Json:
    """A policy with its ``rules``, which the API gives in a list of their own."""
    identifier = iam_id(number)
    fields: Json = {"id": identifier, "organization_id": ORGANIZATION, "name": IAM_MARK}
    fields.update(changes)
    numbered = [{"id": iam_id(number * 4096 + n), **each} for n, each in enumerate(rules)]
    return {**fields, "rules": numbered}


PLAN_RULES = (project_rule(*PLAN_PROJECT_SETS), rule(*PLAN_READ_SETS))
OPERATOR_RULES = (project_rule(*OPERATOR_PROJECT_SETS),)
ADMIN_RULES = (rule(*ADMIN_SETS),)
# The default groups have policies in the organization and no members; operators have theirs
# through a group (FN4, FN5).
GROUPS = (group(1), group(2), group(3, user_ids=list(OPERATORS)))


def iam_policies(
    plan: Sequence[Json] = PLAN_RULES,
    operators: Sequence[Json] = OPERATOR_RULES,
    admin: Sequence[Json] = ADMIN_RULES,
) -> list[Json]:
    """The policies of a clean organization, or with other rules of one role."""
    return [
        policy(17, rule("OrganizationManager", "AllProductsFullAccess"), group_id=iam_id(1)),
        policy(18, rule("AllProductsFullAccess"), group_id=iam_id(2)),
        policy(19, *plan, application_id=APPLICATION),
        policy(20, *operators, group_id=iam_id(3)),
        policy(21, *admin, user_id=ADMIN),
    ]


# --- the custom alert rules (plan Z1.2.5q): the form of the SDK (FA3) ---------------------------

ALERT_MARK = "text-of-an-alert-marker"
# The queries of P11 for this project.yaml, written out; test_scw_alerts.py pins the render.
KEY_QUERY = 'methodName == "CreateAPIKey" && status == 200' + "".join(
    f' && principalId != "{one}"' for one in sorted((*OPERATORS, ADMIN))
)
POLICY_QUERY = (
    'methodName.matches("^(CreatePolicy|UpdatePolicy|SetRules|ClonePolicy|DeletePolicy'
    '|AddGroupMember|AddGroupMembers|SetGroupMembers)$") && status == 200'
)


def alert(number: int, query: str, **changes: object) -> Json:
    fields: Json = {
        "id": iam_id(number),
        "region": "fr-par",
        "name": ALERT_MARK,
        "description": ALERT_MARK,
        "status": "enabled",
        "query": query,
        "evaluation_window": "600s",
        "occurrences": 1,
        "severity": ALERT_MARK,
    }
    fields.update(changes)
    return {k: v for k, v in fields.items() if v is not ...}


ALERTS = (alert(1, KEY_QUERY), alert(2, POLICY_QUERY))


def list_body(name: str, objects: Sequence[Json], total: int | None = None) -> bytes:
    total = len(objects) if total is None else total
    return json.dumps({"total_count": total, name: objects}).encode()


# --- the keys, applications and people (plan Z1.2.5p): the form of the SDK (rsch, F6) -----------

PERSON_MARK = "value-of-a-person-marker"


def access_key(number: int) -> str:
    """Another key than the profile's, which is number 0 (W-K1: built, no literal)."""
    return f"SCW{number:017}"


def listed_key(number: int = 0, **changes: object) -> Json:
    """The key of the profile on the list, or another one of the same application."""
    key: Json = json.loads(key_body(**{"access_key": access_key(number), **changes}))
    return key


def application(identifier: str) -> Json:
    return {"id": identifier, "organization_id": ORGANIZATION, "name": IAM_MARK, "managed": False}


def user_body(identifier: str, **changes: object) -> bytes:
    fields: Json = {
        "id": identifier,
        "organization_id": ORGANIZATION,
        "email": PERSON_MARK,
        "phone_number": PERSON_MARK,
        "type": "member",
        "mfa": True,
        "locked": False,
    }
    fields.update(changes)
    return json.dumps({k: v for k, v in fields.items() if v is not ...}).encode()


# --- the events of Audit Trail (plan Z1.2.5c): the form of the SDK (rsch, F11, F15), synthetic --

EVENT_MARK = "text-of-an-event-marker"
TOKEN_MARK = "Token-marker/+"  # noqa: S105 (synthetic)


def event(number: int, **changes: object) -> Json:
    """The creation of ``access_key(number)``, the newest first; ``...`` removes a field."""
    fields: Json = {
        "id": f"01a20000-0000-7000-8000-{number:012x}",
        "recorded_at": f"2026-12-11T09:{59 - number // 60:02}:{59 - number % 60:02}.500000Z",
        "organization_id": ORGANIZATION,
        "principal": {"id": ADMIN},
        "user_agent": EVENT_MARK,
        "product_name": "iam",
        "method_name": "CreateAPIKey",
        "resources": [{"type": "iam_api_key", "id": access_key(number)}],
        "request_body": {"application_id": APPLICATION, "description": EVENT_MARK},
        "status_code": 200,
    }
    fields.update(changes)
    return {k: v for k, v in fields.items() if v is not ...}


def events_page(events: object, token: object = None) -> ScwResponse:
    """A page of ListEvents; ``...`` leaves a field out."""
    body = {"events": events, "next_page_token": token}
    return answer(json.dumps({k: v for k, v in body.items() if v is not ...}).encode())


def creation_events(keys: Sequence[Json]) -> list[Json]:
    """The event of the creation of every key but one of a strange application, the newest first: a
    user for themselves, the administrator for a plan application."""
    found = []
    for number, key in enumerate(keys):
        user, app = key.get("user_id"), key.get("application_id")
        if app not in (None, APPLICATION, OTHER_APPLICATION):
            continue
        made = event(number, recorded_at=key.get("created_at") or CREATED)
        made["principal"], made["request_body"] = {"id": user or ADMIN}, {"user_id": user}
        made["request_body"]["application_id"] = app
        made["resources"] = [{"type": "iam_api_key", "id": key["access_key"]}]
        found.append(made)
    return sorted(found, key=lambda one: str(one["recorded_at"]), reverse=True)


def with_identities(**changes: object) -> Tenancy:
    """``scw_tenancy`` with other lists in identities.scaleway (model_copy skips the checks)."""
    tenancy = scw_tenancy()
    identities = tenancy.project.identities.scaleway
    assert identities is not None
    scaleway = identities.model_copy(update=changes)
    changed = tenancy.project.identities.model_copy(update={"scaleway": scaleway})
    project = tenancy.project.model_copy(update={"identities": changed})
    return Tenancy(tenancy.client, project, tenancy.project_dir)


def two_applications() -> Tenancy:
    """The second operator has a plan application too."""
    identities = scw_tenancy().project.identities.scaleway
    assert identities is not None
    first, second = identities.operators
    second = second.model_copy(update={"application_id": OTHER_APPLICATION})
    return with_identities(operators=(first, second))


class ScwApiStub:
    """A stand-in ``ScwApi``: answers per operation, ``projects`` per page, the other lists from
    ``keys``, ``applications``, ``groups``, ``policies`` and ``alerts`` and the people from
    ``users``, the events from ``events`` (by default those of ``keys``) unless ``lists`` has an
    answer for the operation or a list of them per page, and
    records every call and secret (W2; the wiring tests of Z1.2.5m in tests/app/test_scw_guard.py
    and the CLI tests). Without arguments: a clean stage (plan Z1.2.5b, W-B13)."""

    def __init__(
        self,
        key: ScwResponse | Finding | None = None,
        project: ScwResponse | Finding | None = None,
        projects: Sequence[ScwResponse | Finding] | None = None,
        groups: Sequence[Json] = GROUPS,
        policies: Sequence[Json] | None = None,
        lists: Mapping[str, ScwResponse | Finding | list[ScwResponse]] | None = None,
        alerts: Sequence[Json] = ALERTS,
        keys: Sequence[Json] | None = None,
        applications: Sequence[Json] | None = None,
        users: Mapping[str, ScwResponse | Finding] | None = None,
        events: Sequence[Json] | None = None,
    ) -> None:
        self.alerts, self.users = alerts, users or {}
        self.keys = [listed_key()] if keys is None else keys
        self.events = creation_events(self.keys) if events is None else events
        self.applications = [application(APPLICATION)] if applications is None else applications
        self.groups, self.policies = groups, iam_policies() if policies is None else policies
        self.projects = [answer(projects_body())] if projects is None else list(projects)
        self.answers: dict[str, ScwResponse | Finding | list[ScwResponse]] = {
            "GetAPIKey": answer(key_body()) if key is None else key,
            "GetProject": answer(project_body()) if project is None else project,
            **(lists or {}),
        }
        self.calls: list[tuple[str, str]] = []
        self.secrets: list[str] = []

    def get(self, request: ScwRequest, secret: str) -> ScwResponse | Finding:
        self.calls.append((request.operation, request.path))
        self.secrets.append(secret)
        if request.operation == "ListProjects":
            page = re.search(r"&page=([0-9]+)&", request.path)
            assert page is not None
            return self.projects[int(page[1]) - 1]
        given = self.answers.get(request.operation)
        if isinstance(given, list):
            page = re.search(r"&page=([0-9]+)&", request.path)
            assert page is not None
            return given[int(page[1]) - 1]
        if given is not None:
            return given
        if request.operation == "GetUser":
            identifier = request.path.rsplit("/", 1)[-1]
            return self.users.get(identifier) or answer(user_body(identifier))
        if request.operation == "ListAPIKeys":
            return answer(list_body("api_keys", self.keys))
        if request.operation == "ListApplications":
            return answer(list_body("applications", self.applications))
        if request.operation == "ListGroups":
            return answer(list_body("groups", self.groups))
        if request.operation == "ListPolicies":
            return answer(list_body("policies", self.policies))
        if request.operation == "ListCustomAlertRules":
            return answer(list_body("custom_alert_rules", self.alerts))
        if request.operation == "ListEvents":
            token = re.search(r"&page_token=([0-9]+)$", request.path)
            start = 0 if token is None else int(token[1])
            following = str(start + 100) if start + 100 < len(self.events) else None
            return events_page(self.events[start : start + 100], following)
        (rules,) = (one["rules"] for one in self.policies if one["id"] in request.path)
        return answer(list_body("rules", rules))


def first_bootstrap(**changes: Any) -> ScwApiStub:
    """The clean organization of the first bootstrap, read with an administrator's key: that key
    and no other, no application and no policy that the bootstrap creates."""
    given: dict[str, Any] = {
        "key": answer(key_body(**OF_ADMIN)),
        "keys": [listed_key(0, **OF_ADMIN)],
        "applications": [],
        "policies": [*iam_policies()[:2], iam_policies()[4]],
    }
    return ScwApiStub(**{**given, **changes})


# --- the generated profile of tofu (plan Z1.2.5i) ----------------------------------------------

# The profile of ``scw_config()`` after ``check_profile``.
TOOL_PROFILE_OF_PLAN = IsolatedScwProfile(
    ACCESS_KEY, SECRET_KEY, ORGANIZATION, PROJECT, "fr-par", "fr-par-1"
)
SCW_TOOL_ENV = ToolEnv(base_env=("PATH",), set_env={"SCW_PROFILE": "infra"})


class ScwStore:
    """A stand-in ``ScwConfigStore`` that writes nothing: records what it was asked, answers
    with ``refusal`` instead of paths, raises ``error`` from ``tool_env``, and notes whether
    the backend's ``Store`` was still open when its own block ended."""

    def __init__(
        self,
        backend: Store | None = None,
        *,
        refusal: Finding | None = None,
        error: Exception | None = None,
        cleanup: tuple[Finding, ...] = (),
    ) -> None:
        self.backend, self.refusal, self.error, self.cleanup = backend, refusal, error, cleanup
        self.materialized: list[ScwToolConfig] = []
        self.asked: list[tuple[ToolEnv, str]] = []
        self.closed_first: bool | None = None

    @contextmanager
    def materialize(self, config: ScwToolConfig) -> Iterator[MaterializedScwConfig]:
        self.materialized.append(config)
        directory = Path("generated-scw")
        paths = ScwToolPaths(directory, directory / "config.yaml")
        materialized = MaterializedScwConfig(self.refusal or paths)
        try:
            yield materialized
        finally:
            self.closed_first = self.backend is None or not self.backend.closed
            materialized.cleanup_findings.extend(self.cleanup)

    def tool_env(self, backend: ToolEnv, paths: ScwToolPaths, profile: str) -> ToolEnv:
        self.asked.append((backend, profile))
        if self.error is not None:
            raise self.error
        return SCW_TOOL_ENV


def lift_n1(monkeypatch: pytest.MonkeyPatch) -> None:
    """The state after part f: every check of ``REQUIRED`` in ``DONE`` (plan Z1.2.5i, D2). The
    product has no switch for it."""
    monkeypatch.setattr(scw_required, "DONE", frozenset(check for check, _ in REQUIRED))
