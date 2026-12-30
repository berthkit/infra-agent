"""``ScalewayAccountGuard`` (plan Z1.2.5a, D1, D2, D6, D12; W2, W-R2, W-R16, W-R18; plan
Z1.2.5j, J1, J2, J5-J7; plan Z1.2.5i, D1, D2, D8, D9).

With the stand-in AWS ports of aws_guard_fixtures answering for the backend account: the
order of the phases, nothing started after an offline finding of either phase, the AWS
files read once, one finding per TLS code, the backend's ``tool_env`` and ``worker``
dropped, N1 on every Scaleway stage and on the bootstrap stage of a project with
``identities.scaleway``, and a spy for every check in ``DONE``. The last section lifts N1 as
part f will (every check in ``DONE``) and shows what the guard hands out then.
"""

from collections.abc import Callable, Mapping
from dataclasses import fields
from pathlib import Path
from typing import Any

import pytest

from aws_guard_fixtures import (
    ROLE_ID,
    TOOL_ENV,
    Files,
    Source,
    Store,
    context,
    facts,
    valid_tenancy,
)
from infra.adapters.scaleway.store import TempScwConfigStore
from infra.app import scw_guard
from infra.app.guard import AwsGuardPorts, GuardedRun, GuardedSession, run_guarded
from infra.app.scw_guard import ScalewayAccountGuard
from infra.cli.exit_codes import exit_code_for
from infra.domain.catalog.models import Platform
from infra.domain.context import Context
from infra.domain.guard.aws_rules import GuardData, bootstrap_finding
from infra.domain.guard.enforce import enforce_finding
from infra.domain.guard.scw_creations import CreationsCheck
from infra.domain.guard.scw_identity import ScwIdentityCheck, transport_finding
from infra.domain.guard.scw_policies import ADMIN_SETS, PLAN_READ_SETS, reader_of
from infra.domain.guard.scw_profile import ScwGuardData
from infra.domain.guard.scw_required import BOOTSTRAP_RUNS, DONE
from infra.domain.guard.scw_tool_profile import tool_config
from infra.domain.results import Blocked, Failed, Finding, LeftBehind, Location
from infra.domain.tenancy.check import Tenancy
from infra.ports.account_guard import AccountGuard, GuardOutcome
from infra.ports.scaleway import ScwConfigStore
from scw_guard_fixtures import (
    ACCESS_KEY,
    ADMIN,
    ALERT_MARK,
    ALERTS,
    APPLICATION,
    BACKEND,
    EVENT_MARK,
    GROUPS,
    IAM_MARK,
    KEY_QUERY,
    OF_ADMIN,
    OPERATOR_RULES,
    OPERATORS,
    ORGANIZATION,
    OTHER_APPLICATION,
    OTHER_PROJECT,
    PERSON_MARK,
    PLAN_FIELDS,
    PLAN_RULES,
    PROJECT,
    PROJECT_NAME,
    PROJECTS,
    SCW_TOOL_ENV,
    SECRET_KEY,
    TOOL_PROFILE_OF_PLAN,
    ScwApiStub,
    ScwFiles,
    ScwStore,
    access_key,
    alert,
    answer,
    application,
    backend_facts,
    backend_files,
    bootstrap_context,
    creation_events,
    eu_context,
    event,
    first_bootstrap,
    group,
    iam_id,
    iam_policies,
    key_body,
    lift_n1,
    list_body,
    listed_key,
    policy,
    project_body,
    project_rule,
    projects_body,
    rule,
    scw_config,
    scw_tenancy,
    user_body,
    with_identities,
    without_scaleway_identities,
)

HOME = {"HOME": "/home/user"}
OFFLINE_DATA = ScwGuardData("plan", ORGANIZATION, PROJECT)
# GetAPIKey: created 10:00, expires 10:55, Date 10:05 (scw_guard_fixtures).
ONLINE_DATA = ScwGuardData("plan", ORGANIZATION, PROJECT, APPLICATION, 3300, 3000)


def run(
    ctx: Context,
    tenancy: Tenancy | None,
    store: Store,
    source: Source,
    environ: Mapping[str, str] = HOME,
    files: ScwFiles | None = None,
    api: ScwApiStub | None = None,
    aws_files: Files | None = None,
    scw_store: ScwStore | None = None,
) -> GuardOutcome:
    """One run of the guard. Plan Z1.2.5i, D2: with N1 in the result, in whatever case, the
    store of tofu's profile is never asked and nothing is handed out."""
    ports = AwsGuardPorts(aws_files or backend_files(), store, source)
    scw_store = scw_store or ScwStore()
    guard = ScalewayAccountGuard(ports, files or ScwFiles(), api or ScwApiStub(), scw_store)
    with guard.run(ctx, tenancy, environ, windows=False) as outcome:
        if "GUARD-INCOMPLETE-001" in codes(outcome):
            assert (scw_store.materialized, scw_store.asked) == ([], [])
            assert (outcome.tool_env, outcome.worker) == (None, None)
        return outcome


def codes(outcome: GuardOutcome) -> list[str]:
    return [finding.code for finding in outcome.findings]


def test_a_scaleway_stage_checks_the_backend_and_ends_with_n1() -> None:
    store, source = Store(), Source(backend_facts())
    outcome = run(eu_context(), scw_tenancy(), store, source)
    assert codes(outcome) == ["GUARD-INCOMPLETE-001"]
    # guard_aws ran on the backend account (ADR-023) ...
    (request,) = source.requests
    assert (request.stage_account, request.region, request.mode) == (
        BACKEND,
        "eu-central-1",
        "plan",
    )
    assert outcome.aws.role == f"arn:aws:iam::{BACKEND}:role/infra-plan"
    # ... and its tofu environment and log access were dropped (FA19, D12).
    assert store.handed_out == 1
    assert (outcome.tool_env, outcome.worker) == (None, None)
    assert store.closed


def test_the_bootstrap_stage_of_a_project_with_scaleway_identities_ends_with_n1() -> None:
    # W-R16: the backend's identity is checked as for an AWS bootstrap, then N1.
    store, source = Store(), Source(backend_facts())
    outcome = run(bootstrap_context(), scw_tenancy(), store, source)
    assert codes(outcome) == ["GUARD-INCOMPLETE-001"]
    assert len(source.requests) == 1
    assert (outcome.tool_env, outcome.worker) == (None, None)


def test_an_offline_block_of_the_backend_starts_nothing() -> None:
    # W2, D12: no network and no subprocess after a stopping offline finding.
    store, source = Store(), Source(backend_facts())
    environ = {**HOME, "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"}
    outcome = run(eu_context(), scw_tenancy(), store, source, environ)
    assert codes(outcome) == ["GUARD-ENV-001", "GUARD-INCOMPLETE-001"]
    assert (store.materialized, source.requests, store.handed_out) == ([], [], 0)
    assert (outcome.tool_env, outcome.worker, outcome.cleanup_findings) == (None, None, ())


def test_a_blocking_identity_of_the_backend_stays_in_the_result() -> None:
    store, source = Store(), Source(backend_facts("admin"))
    outcome = run(eu_context(), scw_tenancy(), store, source)
    assert codes(outcome) == ["GUARD-IDENTITY-001", "GUARD-INCOMPLETE-001"]
    assert (outcome.tool_env, outcome.worker, store.handed_out) == (None, None, 0)


def test_a_profile_of_the_stage_account_is_not_the_backend() -> None:
    # The environment's own AWS account is not the identity of a Scaleway stage.
    store, source = Store(), Source(facts())
    outcome = run(eu_context(), scw_tenancy(), store, source, aws_files=Files())
    assert codes(outcome) == ["GUARD-ACCOUNT-001", "GUARD-INCOMPLETE-001"]
    assert source.requests == []


@pytest.mark.parametrize(
    ("environ", "probes"),
    [
        pytest.param(HOME, 1, id="clean"),
        pytest.param({**HOME, "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"}, 0, id="aws-block"),
    ],
)
@pytest.mark.parametrize("ctx", [eu_context(), bootstrap_context()], ids=["env", "bootstrap"])
def test_a_scaleway_stage_reads_the_aws_files_once(
    ctx: Context, environ: Mapping[str, str], probes: int
) -> None:
    # Plan Z1.2.5j, J1, W-J2 (impl-rv Z1.2.5a r1, note 4): guard_aws gets the offline phase.
    files, store, source = backend_files(), Store(), Source(backend_facts())
    run(ctx, scw_tenancy(), store, source, environ, aws_files=files)
    assert (files.reads, len(source.requests)) == (1, probes)


# --- the EU phase on infra's environment (plan Z1.2.5j, J2, J6, J7; W2, W-R3, W-J7) ------------

MARK = "recognizable-value-for-tests"  # W1: never in a finding
EU_BLOCKS = [
    pytest.param({**HOME, "SCW_API_URL": MARK}, ["GUARD-ENV-004"], id="env-004"),
    pytest.param(
        {**HOME, "SCW_MARK_KEY": MARK, "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"},
        ["GUARD-ENV-001", "GUARD-ENV-004"],
        id="both-phases",
    ),
    pytest.param(
        {**HOME, "ALL_PROXY": MARK, "HTTPS_PROXY": MARK, "SSL_CERT_FILE": MARK},
        ["GUARD-TLS-001", "GUARD-TLS-002"],
        id="tls-once",
    ),
    pytest.param({**HOME, "SCW_CONFIG_PATH": "scw.yaml"}, ["GUARD-ENV-005"], id="env-005"),
    # Plan Z1.2.5h, D18; plan Z1.2.5m, W-X1: GUARD-ENV-006 alone starts nothing, on both stages.
    pytest.param({**HOME, "OPENSSL_CONF": MARK}, ["GUARD-ENV-006"], id="env-006"),
    pytest.param({**HOME, "OPENSSL_ENGINES": ""}, ["GUARD-ENV-006"], id="env-006-empty"),
    pytest.param({}, ["GUARD-ENV-003", "GUARD-ENV-005"], id="no-home"),
]


@pytest.mark.parametrize(("environ", "expected"), EU_BLOCKS)
@pytest.mark.parametrize("ctx", [eu_context(), bootstrap_context()], ids=["env", "bootstrap"])
def test_an_eu_finding_starts_nothing(
    ctx: Context, environ: Mapping[str, str], expected: list[str]
) -> None:
    store, source, api = Store(), Source(backend_facts()), ScwApiStub()
    outcome = run(ctx, scw_tenancy(), store, source, environ, api=api)
    assert sorted(codes(outcome)) == sorted([*expected, "GUARD-INCOMPLETE-001"])
    assert (store.materialized, source.requests, store.handed_out) == ([], [], 0)
    assert api.calls == []  # W2, W-R2, W-X1: no request to Scaleway either
    assert (outcome.tool_env, outcome.worker, outcome.scaleway) == (None, None, None)
    assert MARK not in repr(outcome)


def test_the_tls_findings_carry_the_names_of_both_lists() -> None:
    environ = {**HOME, "ALL_PROXY": MARK, "HTTPS_PROXY": MARK, "SSL_CERT_FILE": MARK}
    outcome = run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()), environ)
    trust, proxy = (f for f in outcome.findings if f.code.startswith("GUARD-TLS-"))
    assert "SSL_CERT_FILE." in trust.message
    assert "ALL_PROXY, HTTPS_PROXY." in proxy.message


def test_the_two_home_findings_name_their_own_file() -> None:
    # W-J7: the AWS phase's SSO token cache and the EU phase's configuration file.
    outcome = run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()), {})
    by_code = {f.code: f.message for f in outcome.findings}
    assert "SSO token" in by_code["GUARD-ENV-003"]
    assert "Scaleway configuration file" in by_code["GUARD-ENV-005"]
    assert all("Set HOME" in by_code[code] for code in ("GUARD-ENV-003", "GUARD-ENV-005"))


def without_backend() -> Tenancy:
    """``scw_tenancy`` with a backend region of no AWS partition (model_copy skips checks)."""
    tenancy = scw_tenancy()
    backend = tenancy.project.backend.model_copy(update={"region": "xx-nowhere-1"})
    project = tenancy.project.model_copy(update={"backend": backend})
    return Tenancy(tenancy.client, project, tenancy.project_dir)


def test_the_eu_phase_runs_without_a_backend_account() -> None:
    # W-Q6: the branch of GUARD-CONTEXT-001 reports the EU findings as well (J7).
    store, source = Store(), Source(backend_facts())
    environ = {**HOME, "SCW_API_URL": MARK}
    outcome = run(eu_context(), without_backend(), store, source, environ)
    assert sorted(codes(outcome)) == ["GUARD-CONTEXT-001", "GUARD-ENV-004", "GUARD-INCOMPLETE-001"]
    assert (store.materialized, source.requests) == ([], [])


# --- the spies: every check in DONE runs on the path of a Scaleway stage (J5, W-R13, W-J1) -----

# The check of DONE -> the function of infra.app.scw_guard that runs it.
CHECKS = {
    "scw-env": "scw_env_findings",
    "scw-profile": "check_profile",
    "profile-key-identity": "online_key_identity",
    "org-projects": "online_org_projects",
    "iam-keys-users": "online_iam_keys_users",
    "iam-policies": "online_iam_policies",
    "audit-alerts": "online_audit_alerts",
    "tofu-env": "tool_config",
    "bootstrap-eu": "check_bootstrap_run",
}
# What runs on an environment; the bootstrap stage has its own table, BOOTSTRAP_RUNS.
ON_ENVIRONMENT = DONE - {"bootstrap-eu"}
# Checks called only when no finding of the earlier phases stops, N1 not counted (plan
# Z1.2.5m, DM1, W-H2): the online phase, on the environment stage only, after it the projects,
# the keys, the policies and the alerts of the organization (plan Z1.2.5b, D6; plan Z1.2.5p, D6;
# plan Z1.2.5n, D8; plan Z1.2.5q, D7) and then the text of tofu's profile (plan Z1.2.5i, D2;
# after a finding of a phase
# before them: ONLINE_FINDINGS, ORGANIZATION_FINDINGS, KEY_FINDINGS, POLICY_FINDINGS and
# ALERT_FINDINGS below).
OF_ORGANIZATION = frozenset({"org-projects", "iam-keys-users", "iam-policies", "audit-alerts"})
AFTER_THE_OTHERS = frozenset({"profile-key-identity", *OF_ORGANIZATION, "tofu-env"})


def spies(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Replace each function of ``CHECKS`` with a spy; the list collects the checks called."""
    called: list[str] = []
    for check, name in CHECKS.items():
        real = getattr(scw_guard, name)

        def spy(*args: Any, _real: Any = real, _check: str = check, **kwargs: Any) -> Any:
            called.append(_check)
            return _real(*args, **kwargs)

        monkeypatch.setattr(scw_guard, name, spy)
    return called


@pytest.mark.parametrize(
    ("ctx", "tenancy", "environ", "facts_of", "stopped"),
    [
        pytest.param(eu_context(), scw_tenancy, HOME, "infra-plan", False, id="env"),
        pytest.param(bootstrap_context(), scw_tenancy, HOME, "admin", True, id="bootstrap-block"),
        pytest.param(
            eu_context(),
            scw_tenancy,
            {**HOME, "AWS_SESSION_TOKEN": "x"},
            "infra-plan",
            True,
            id="aws-block",
        ),
        pytest.param(eu_context(), scw_tenancy, HOME, "admin", True, id="aws-online-block"),
        pytest.param(eu_context(), without_backend, HOME, "infra-plan", True, id="no-backend"),
    ],
)
def test_every_done_check_is_called(
    monkeypatch: pytest.MonkeyPatch,
    ctx: Context,
    tenancy: Callable[[], Tenancy],
    environ: Mapping[str, str],
    facts_of: str,
    stopped: bool,
) -> None:
    assert set(CHECKS) == DONE
    assert ON_ENVIRONMENT - {"scw-env", "scw-profile"} == AFTER_THE_OTHERS
    called = spies(monkeypatch)
    run(ctx, tenancy(), Store(), Source(backend_facts(facts_of)), environ)
    expected = ON_ENVIRONMENT - AFTER_THE_OTHERS if stopped else ON_ENVIRONMENT
    assert sorted(called) == sorted(expected)


def test_a_stage_of_another_platform_is_refused() -> None:
    # W-R18 in the other direction: an AWS stage never passes through this guard.
    store, source = Store(), Source(facts())
    for ctx, tenancy, code in (
        (context(), valid_tenancy(), "GUARD-ENFORCE-001"),
        (eu_context(environment="dev"), scw_tenancy(), "GUARD-ENFORCE-001"),
        (context(environment=None, stage="bootstrap"), valid_tenancy(), "GUARD-ENFORCE-001"),
        (context(), None, "GUARD-CONTEXT-001"),
    ):
        outcome = run(ctx, tenancy, store, source)
        assert codes(outcome) == [code]
        assert (outcome.tool_env, outcome.worker) == (None, None)
    assert (store.materialized, source.requests) == ([], [])


# --- the profile on the environment stage (plan Z1.2.5k, K3-K5, K8; W2, W-P5, W-P10, W-K5) -----

PRIMARY = "/home/user/.config/scw/config.yaml"
FALLBACK = "/home/user/.config/scw/config.yml"
UNREADABLE = Finding(source="guard", severity="error", code="GUARD-PROFILE-001", message="m")


@pytest.mark.parametrize(
    ("environ", "answers", "read"),
    [
        pytest.param(HOME, {}, [PRIMARY, FALLBACK], id="config-yaml"),
        pytest.param(
            HOME,
            {"config.yaml": None, "config.yml": scw_config()},
            [PRIMARY, FALLBACK],
            id="config-yml",
        ),
        pytest.param(
            {**HOME, "SCW_CONFIG_PATH": "/plan/p.yaml"},
            {"p.yaml": scw_config()},
            ["/plan/p.yaml"],
            id="variable",
        ),
    ],
)
def test_the_profile_is_read_where_the_sdk_reads_it(
    environ: Mapping[str, str], answers: dict[str, bytes | None], read: list[str]
) -> None:
    # W-P5, W-R5: the paths of config_paths, config.yml only without SCW_CONFIG_PATH.
    files = ScwFiles(**answers)
    outcome = run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()), environ, files)
    assert (codes(outcome), files.paths) == (["GUARD-INCOMPLETE-001"], read)
    assert outcome.scaleway == ONLINE_DATA  # K5, with the online phase (W-V7)


NOT_CHECKED = [
    pytest.param({"scw_profile": None}, HOME, {}, "GUARD-PROFILE-001", 0, id="no-profile"),
    pytest.param({}, {**HOME, "SCW_CONFIG_PATH": "p.yaml"}, {}, "GUARD-ENV-005", 0, id="env-005"),
    pytest.param({}, HOME, {"config.yaml": None}, "GUARD-PROFILE-001", 2, id="no-file"),
    pytest.param({}, HOME, {"config.yml": b"x"}, "GUARD-PROFILE-005", 2, id="two-files"),
    pytest.param(
        {},
        HOME,
        {"config.yaml": UNREADABLE, "config.yml": b"x"},
        "GUARD-PROFILE-001",
        1,
        id="unreadable",
    ),
]


@pytest.mark.parametrize(("change", "environ", "answers", "code", "reads"), NOT_CHECKED)
def test_a_profile_phase_without_a_check_stops_everything(
    monkeypatch: pytest.MonkeyPatch,
    change: dict[str, Any],
    environ: Mapping[str, str],
    answers: dict[str, bytes | Finding | None],
    code: str,
    reads: int,
) -> None:
    # W-K5, W2: a stopping finding, no data, nothing started, check_profile never called.
    called = spies(monkeypatch)
    store, source, files = Store(), Source(backend_facts()), ScwFiles(**answers)
    outcome = run(eu_context(**change), scw_tenancy(), store, source, environ, files)
    assert sorted(codes(outcome)) == sorted([code, "GUARD-INCOMPLETE-001"])
    assert (store.materialized, source.requests, store.handed_out) == ([], [], 0)
    assert (outcome.scaleway, len(files.paths), called) == (None, reads, ["scw-env"])
    if code == "GUARD-PROFILE-001" and reads == 0:
        assert outcome.findings[0].location == Location(field="--scw-profile")


@pytest.mark.parametrize(
    "environ",
    [HOME, {**HOME, "SCW_API_URL": MARK}, {**HOME, "AWS_SESSION_TOKEN": "x"}],
    ids=["clean", "env-004", "aws-block"],
)
def test_a_profile_finding_starts_nothing_and_comes_with_the_others(
    environ: Mapping[str, str],
) -> None:
    # J7: the profile is read whatever the other phases find; W2: nothing starts after it.
    store, source = Store(), Source(backend_facts())
    files = ScwFiles(**{"config.yaml": scw_config(top="api_url: x\n")})
    outcome = run(eu_context(), scw_tenancy(), store, source, environ, files)
    assert "GUARD-PROFILE-007" in codes(outcome)
    assert len(codes(outcome)) == (2 if environ == HOME else 3)
    assert (store.materialized, source.requests, store.handed_out) == ([], [], 0)
    assert outcome.scaleway is None


def test_the_bootstrap_stage_needs_a_profile_too() -> None:
    files, api, source = ScwFiles(), first_bootstrap(), Source(backend_facts())
    ctx = eu_context(environment=None, stage="bootstrap", scw_profile=None)
    outcome = run(ctx, scw_tenancy(), Store(), source, HOME, files, api)
    assert sorted(codes(outcome)) == ["GUARD-INCOMPLETE-001", "GUARD-PROFILE-001"]
    assert (files.paths, source.requests, api.calls, outcome.scaleway) == ([], [], [], None)


def test_the_organization_of_both_phases_is_reported_apart() -> None:
    # W-P12: the AWS phase's account and the EU phase's organization, two findings.
    store, source = Store(), Source(facts())
    other = {**PLAN_FIELDS, "default_organization_id": "0a000000-0000-4000-8000-000000000002"}
    files = ScwFiles(**{"config.yaml": scw_config(other)})
    outcome = run(eu_context(), scw_tenancy(), store, source, HOME, files, aws_files=Files())
    accounts = [f for f in outcome.findings if f.code == "GUARD-ACCOUNT-001"]
    assert len(accounts) == 2
    assert len({(f.location, f.message) for f in accounts}) == 2
    assert {"scw-config default_organization_id"} <= {
        f.location.field for f in accounts if f.location is not None
    }


def test_a_stage_without_the_scaleway_identity_is_enforce() -> None:
    # K8: the tenancy rules exclude it; the composition error stops the stage.
    store, source = Store(), Source(backend_facts())
    outcome = run(eu_context(), without_scaleway_identities(scw_tenancy()), store, source)
    assert codes(outcome) == ["GUARD-ENFORCE-001", "GUARD-INCOMPLETE-001"]
    assert (source.requests, outcome.scaleway) == ([], None)


# --- the online phase of the profile's key (plan Z1.2.5h, D13-D15; plan Z1.2.5m, DM1; W2, W-R2,
# W-V7, W-N5, W-N6, WM2) ----------------------------------------------------------------------

KEY_PATH = f"/iam/v1alpha1/api-keys/{ACCESS_KEY}"
PROJECT_PATH = f"/account/v3/projects/{PROJECT}"
PROJECTS_PATH = (
    f"/account/v3/projects?organization_id={ORGANIZATION}"
    "&order_by=created_at_asc&page=1&page_size=100"
)
ALERTS_PATH = (
    "/audit-trail/v1alpha1/regions/fr-par/custom-alert-rules"
    f"?organization_id={ORGANIZATION}&page=1&page_size=100"
)
EVENTS_PATH = (
    f"/audit-trail/v1alpha1/regions/fr-par/events?organization_id={ORGANIZATION}"
    "&method_name=CreateAPIKey&recorded_after=2026-09-12T10%3A05%3A00Z"
    "&recorded_before=2026-12-11T10%3A05%3A00Z&order_by=recorded_at_desc&page_size=100"
)


# Plan Z1.2.5p, W-S6: the people of project.yaml, each once; nobody of an answer.
KEYS_CALLS = [
    ("ListAPIKeys", PROJECTS_PATH.replace("/account/v3/projects", "/iam/v1alpha1/api-keys")),
    (
        "ListApplications",
        PROJECTS_PATH.replace("/account/v3/projects", "/iam/v1alpha1/applications"),
    ),
    *(("GetUser", f"/iam/v1alpha1/users/{one}") for one in (*OPERATORS, ADMIN)),
]


def test_the_online_phases_read_the_key_and_the_organization_inside_the_aws_block() -> None:
    # D15: after guard_aws (its probe done, its files still there) and before N1; WM2: N1
    # alone does not hold the phase back. Plan Z1.2.5b, W-B20: exactly these requests. Plan
    # Z1.2.5n, D7: no rules of the two default groups without members.
    store, source = Store(), Source(backend_facts())
    seen: list[tuple[int, bool]] = []

    class Watching(ScwApiStub):
        def get(self, request: Any, secret: str) -> Any:
            seen.append((len(source.requests), store.closed))
            return super().get(request, secret)

    api = Watching()
    outcome = run(eu_context(), scw_tenancy(), store, source, api=api)
    assert codes(outcome) == ["GUARD-INCOMPLETE-001"]
    assert api.calls == [
        ("GetAPIKey", KEY_PATH),
        ("GetProject", PROJECT_PATH),
        ("ListProjects", PROJECTS_PATH),
        *KEYS_CALLS,
        ("ListGroups", PROJECTS_PATH.replace("/account/v3/projects", "/iam/v1alpha1/groups")),
        ("ListPolicies", PROJECTS_PATH.replace("/account/v3/projects", "/iam/v1alpha1/policies")),
        *(
            ("ListRules", f"/iam/v1alpha1/rules?policy_id={iam_id(n)}&page=1&page_size=100")
            for n in (19, 20, 21)
        ),
        ("ListCustomAlertRules", ALERTS_PATH),
        ("ListEvents", EVENTS_PATH),
    ]
    assert api.secrets == [SECRET_KEY] * 15
    assert seen == [(1, False)] * 15
    assert outcome.scaleway == ONLINE_DATA  # W-V7: the only case with the online fields
    assert store.closed


@pytest.mark.parametrize(
    ("ctx", "tenancy", "environ", "role", "scaleway"),
    [
        pytest.param(eu_context(), scw_tenancy, HOME, "admin", OFFLINE_DATA, id="aws-online-block"),
        pytest.param(
            eu_context(),
            scw_tenancy,
            {**HOME, "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"},
            "infra-plan",
            None,
            id="aws-offline-block",
        ),
        pytest.param(bootstrap_context(), scw_tenancy, HOME, "admin", OFFLINE_DATA, id="bootstrap"),
        pytest.param(eu_context(), without_backend, HOME, "infra-plan", None, id="no-backend"),
    ],
)
def test_no_scaleway_request_after_a_stopping_finding(
    ctx: Context,
    tenancy: Callable[[], Tenancy],
    environ: Mapping[str, str],
    role: str,
    scaleway: ScwGuardData | None,
) -> None:
    # W2, W-R2: none after a block of the AWS phase, also with N1 beside it (W-N5), on both kinds
    # of stage, or without a backend account; W-V7: GuardOutcome.scaleway per case.
    api = ScwApiStub()
    outcome = run(ctx, tenancy(), Store(), Source(backend_facts(role)), environ, api=api)
    assert "GUARD-INCOMPLETE-001" in codes(outcome)
    assert (api.calls, outcome.scaleway) == ([], scaleway)


def test_a_profile_finding_sends_no_request() -> None:
    api = ScwApiStub()
    files = ScwFiles(**{"config.yaml": scw_config(top="api_url: x\n")})
    outcome = run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()), HOME, files, api)
    assert ("GUARD-PROFILE-007" in codes(outcome), api.calls) == (True, [])


ONLINE_FINDINGS = [
    pytest.param(
        ScwApiStub(key=answer(key_body(application_id=OTHER_APPLICATION))),
        ["GUARD-IDENTITY-001"],
        2,
        id="identity-001",
    ),
    pytest.param(
        ScwApiStub(project=answer(project_body(id=OTHER_PROJECT))),
        ["GUARD-PROJECT-001"],
        2,
        id="project-001",
    ),
    pytest.param(
        ScwApiStub(key=transport_finding("GetAPIKey")), ["GUARD-API-001"], 1, id="api-001"
    ),
    pytest.param(ScwApiStub(key=answer(b"{}", 401)), ["GUARD-API-004"], 1, id="api-004"),
    pytest.param(ScwApiStub(key=answer(b"{}", 403)), ["GUARD-API-002"], 2, id="api-002"),
]


@pytest.mark.parametrize(("api", "found", "reads"), ONLINE_FINDINGS)
def test_a_finding_of_the_online_phase_comes_with_n1(
    monkeypatch: pytest.MonkeyPatch, api: ScwApiStub, found: list[str], reads: int
) -> None:
    # D13: after GUARD-API-001 or 401 the second read does not start; W-V7: the offline data
    # stays, the online fields stay None; W1: no value of the answer in the outcome.
    # Plan Z1.2.5i, D2: and no text of tofu's profile; plan Z1.2.5b, D6, W-B20: and no read of
    # the organization (``reads`` counts every request).
    called, store = spies(monkeypatch), Store()
    outcome = run(eu_context(), scw_tenancy(), store, Source(backend_facts()), api=api)
    assert sorted(called) == sorted(ON_ENVIRONMENT - OF_ORGANIZATION - {"tofu-env"})
    assert sorted(codes(outcome)) == sorted([*found, "GUARD-INCOMPLETE-001"])
    assert (len(api.calls), outcome.scaleway, store.closed) == (reads, OFFLINE_DATA, True)
    assert OTHER_APPLICATION not in repr(outcome) and SECRET_KEY not in repr(outcome)


# --- the projects of the organization (plan Z1.2.5b, D2, D6; W-B9, W-B13, W-B20) ---------------

AFTER_PROJECTS = OF_ORGANIZATION - {"org-projects"}
FOREIGN_PROJECT = "0b000000-0000-4000-8000-00000000000f"
FOREIGN_PAGE = answer(projects_body([*PROJECTS, FOREIGN_PROJECT]))
FIRST_PAGE = answer(projects_body(total=4))
SHORT_PAGES = [answer(projects_body([iam_id(n)], 99)) for n in range(60)]
# The pages, the code and whether it ends the reads of the organization (plan Z1.2.5n, D8).
ORGANIZATION_FINDINGS = [
    pytest.param([FOREIGN_PAGE], "GUARD-ORG-001", False, id="org-001"),
    pytest.param([answer(projects_body([PROJECT]))], "GUARD-API-006", False, id="api-006"),
    pytest.param([FIRST_PAGE, answer(b"{}", 401)], "GUARD-API-004", True, id="api-004"),
    pytest.param([FIRST_PAGE, answer(b"{}", 403)], "GUARD-API-002", False, id="api-002"),
    pytest.param([FIRST_PAGE, answer(b"{}")], "GUARD-API-003", False, id="api-003"),
    pytest.param(SHORT_PAGES, "GUARD-API-005", True, id="api-005"),
    pytest.param(
        [FIRST_PAGE, transport_finding("ListProjects")], "GUARD-API-001", True, id="api-001"
    ),
]


@pytest.mark.parametrize("lifted", [False, True], ids=["n1", "every-check-done"])
@pytest.mark.parametrize(("pages", "found", "ends"), ORGANIZATION_FINDINGS)
def test_a_finding_of_the_organization_stops_tofu(
    monkeypatch: pytest.MonkeyPatch, pages: list[Any], found: str, ends: bool, lifted: bool
) -> None:
    # W-B13: the data of the key stays, because the key passed; also without N1 no file with
    # the secret and no environment. A finding on the second page ends the list. W-N15: the
    # keys and people (5 requests), the policies (5), the alerts (1) and the events (1) are
    # read unless the finding ends the reads.
    if lifted:
        lift_n1(monkeypatch)
    called, scw_store, api = spies(monkeypatch), ScwStore(), ScwApiStub(projects=pages)
    source = Source(backend_facts())
    outcome = run(eu_context(), scw_tenancy(), Store(), source, api=api, scw_store=scw_store)
    assert sorted(called) == sorted(
        ON_ENVIRONMENT - {"tofu-env"} - (AFTER_PROJECTS if ends else set())
    )
    assert sorted(codes(outcome)) == sorted([found] if lifted else [found, "GUARD-INCOMPLETE-001"])
    reads = 2 + len(pages) + (0 if ends else 12)
    assert (len(api.calls), outcome.scaleway) == (reads, ONLINE_DATA)
    assert (scw_store.materialized, outcome.tool_env, outcome.worker) == ([], None, None)
    assert FOREIGN_PROJECT not in repr(outcome) and PROJECT_NAME not in repr(outcome)


# --- the keys, applications and people of the organization (plan Z1.2.5p, D6, D7, D15, D19) -----

DOWN, EXPIRED_KEY = transport_finding("GetUser"), answer(b"", 401)
FULL_PAGES = [answer(list_body("api_keys", [listed_key(n)], 99)) for n in range(60)]
EXCHANGED = [
    answer(list_body("api_keys", [listed_key()], 2)),
    answer(list_body("api_keys", [listed_key(2, created_at="2026-12-11T10:05:01Z")], 2)),
]
STRANGER = iam_id(98)  # a bearer and an application no request may name (W-S6)
# The change, the codes, the requests of the phase, whether it ends the reads and whether the
# list of keys is a proof (W-A3, W-S1).
KEY_FINDINGS = [
    pytest.param(
        {
            "keys": [listed_key(), listed_key(1, application_id=None, user_id=STRANGER)],
            "applications": [application(APPLICATION), application(STRANGER)],
        },
        ["GUARD-ORG-002", "GUARD-ORG-003"],
        5,
        False,
        True,
        id="strangers",
    ),
    pytest.param(
        {"keys": [listed_key(), listed_key(1, expires_at=None)]},
        ["GUARD-SESSION-004"],
        5,
        False,
        True,
        id="undated",
    ),
    pytest.param(
        {"users": {OPERATORS[0]: answer(b"", 404), ADMIN: answer(user_body(ADMIN, mfa=False))}},
        ["GUARD-IDENTITY-010", "GUARD-MFA-003"],
        5,
        False,
        True,
        id="people",
    ),
    pytest.param({"keys": []}, ["GUARD-API-006"], 5, False, False, id="no-own-key"),
    pytest.param(
        {"lists": {"ListAPIKeys": EXCHANGED}}, ["GUARD-API-003"], 6, False, False, id="exchanged"
    ),
    pytest.param(
        {"lists": {"ListAPIKeys": answer(b"{}")}}, ["GUARD-API-003"], 5, False, False, id="keys-003"
    ),
    pytest.param(
        {"lists": dict.fromkeys(("ListAPIKeys", "ListApplications", "GetUser"), answer(b"", 403))},
        ["GUARD-API-002"] * 3,
        5,
        False,
        False,
        id="all-403",
    ),
    pytest.param(
        {"lists": {"ListAPIKeys": FULL_PAGES}}, ["GUARD-API-005"], 59, True, False, id="keys-005"
    ),
    *(
        pytest.param({"lists": {name: given}}, [code], reads, True, reads > 1, id=f"{name}-{code}")
        for name, reads in (("ListAPIKeys", 1), ("ListApplications", 2), ("GetUser", 3))
        for given, code in ((DOWN, "GUARD-API-001"), (EXPIRED_KEY, "GUARD-API-004"))
    ),
]


@pytest.mark.parametrize("lifted", [False, True], ids=["n1", "every-check-done"])
@pytest.mark.parametrize(("change", "found", "reads", "ends", "proof"), KEY_FINDINGS)
def test_a_finding_of_the_keys_or_the_people_stops_tofu(
    monkeypatch: pytest.MonkeyPatch,
    change: dict[str, Any],
    found: list[str],
    reads: int,
    ends: bool,
    proof: bool,
    lifted: bool,
) -> None:
    if lifted:
        lift_n1(monkeypatch)
    phases: list[scw_guard._Phases] = []
    real = scw_guard._run_phases

    def watching(online: Any, now: scw_guard._Phases) -> None:
        phases.append(now)
        real(online, now)

    monkeypatch.setattr(scw_guard, "_run_phases", watching)
    called, scw_store, api = spies(monkeypatch), ScwStore(), ScwApiStub(**change)
    source = Source(backend_facts())
    outcome = run(eu_context(), scw_tenancy(), Store(), source, api=api, scw_store=scw_store)
    after = {"iam-policies", "audit-alerts"} if ends else set()
    assert sorted(called) == sorted(ON_ENVIRONMENT - {"tofu-env"} - after)
    assert sorted(codes(outcome)) == sorted([*found, *([] if lifted else ["GUARD-INCOMPLETE-001"])])
    assert (len(api.calls), outcome.scaleway) == (3 + reads + (0 if ends else 7), ONLINE_DATA)
    assert (scw_store.materialized, outcome.tool_env, outcome.worker) == ([], None, None)
    (now,) = phases
    assert (now.active_keys is not None) == proof
    for value in (STRANGER, access_key(1), access_key(2), PERSON_MARK, IAM_MARK):
        assert value not in repr(outcome) and value not in repr(api.calls)


@pytest.mark.parametrize("left", [0, 1, 2, 3, 4])
def test_the_counter_holds_the_applications_and_the_people_too(left: int) -> None:
    # D7: after one page of projects and 59 - ``left`` of keys, ``left`` requests are free.
    pages = 59 - left
    keys = [answer(list_body("api_keys", [listed_key(n)], pages)) for n in range(pages)]
    api = ScwApiStub(lists={"ListAPIKeys": keys})
    outcome = run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()), api=api)
    (one,) = (one for one in outcome.findings if one.code == "GUARD-API-005")
    operation = "ListApplications" if left == 0 else "GetUser" if left < 4 else "ListGroups"
    assert (one.location, len(api.calls)) == (Location(field=f"scaleway-api {operation}"), 62)
    assert ("Delete the expired API keys" in one.message) == (left < 4)


# --- the IAM policies of the organization (plan Z1.2.5n, D6-D8; W-N1, W-N7, W-N13, W-N15) -------

NO_PROJECT_READ = iam_policies(
    plan=[PLAN_RULES[0], rule(*(name for name in PLAN_READ_SETS if name != "ProjectReadOnly"))]
)
POLICY_FINDINGS = [
    pytest.param(
        {"policies": iam_policies(admin=[rule("IAMManager")])}, ["GUARD-POLICY-002"], 6, id="002"
    ),
    # W-N15: the refused list and the missing set that explains it, at once.
    pytest.param(
        {"policies": NO_PROJECT_READ, "projects": [answer(b"{}", 403)]},
        ["GUARD-API-002", "GUARD-POLICY-004"],
        6,
        id="403-and-004",
    ),
    pytest.param({"groups": GROUPS[:2]}, ["GUARD-API-006"], 3, id="unknown-group"),
    pytest.param({"lists": {"ListGroups": answer(b"", 403)}}, ["GUARD-API-002"], 2, id="groups"),
    pytest.param(
        {"lists": {"ListGroups": transport_finding("ListGroups")}}, ["GUARD-API-001"], 1, id="down"
    ),
    pytest.param({"lists": {"ListPolicies": answer(b"{}")}}, ["GUARD-API-003"], 3, id="policies"),
    pytest.param({"lists": {"ListRules": answer(b"", 401)}}, ["GUARD-API-004"], 3, id="rules"),
]
# Plan Z1.2.5q: the alerts are the last of the six requests, whatever they or the policies say.
NO_ALERTS = ["GUARD-ALERT-001", "GUARD-ALERT-001"]
ALERT_FINDINGS = [
    pytest.param({"alerts": []}, NO_ALERTS, 6, id="no-alerts"),
    pytest.param(
        {"alerts": [], "policies": iam_policies(admin=[rule("IAMManager")])},
        [*NO_ALERTS, "GUARD-POLICY-002"],
        6,
        id="both-phases",
    ),
    pytest.param(
        {"alerts": [alert(1, KEY_QUERY, status=ALERT_MARK, occurrences=2), ALERTS[1]]},
        ["GUARD-ALERT-002", "GUARD-ALERT-003"],
        6,
        id="off-and-twice",
    ),
    *(
        pytest.param({"lists": {"ListCustomAlertRules": given}}, [code], 6, id=f"alerts-{code}")
        for given, code in (
            (transport_finding("ListCustomAlertRules"), "GUARD-API-001"),
            (answer(b"", 403), "GUARD-API-002"),
            (answer(b"{}"), "GUARD-API-003"),
            (answer(b"", 401), "GUARD-API-004"),
        )
    ),
]


@pytest.mark.parametrize("lifted", [False, True], ids=["n1", "every-check-done"])
@pytest.mark.parametrize(("change", "found", "reads"), [*POLICY_FINDINGS, *ALERT_FINDINGS])
def test_a_finding_of_the_policies_or_the_alerts_stops_tofu(
    monkeypatch: pytest.MonkeyPatch,
    change: dict[str, Any],
    found: list[str],
    reads: int,
    lifted: bool,
) -> None:
    # ``reads``: the requests after the projects, the keys and the people; the first finding of a
    # read ends its phase, and no answer or a 401 in the policies leaves the alerts unread (D7).
    if lifted:
        lift_n1(monkeypatch)
    called, scw_store, api = spies(monkeypatch), ScwStore(), ScwApiStub(**change)
    source = Source(backend_facts())
    outcome = run(eu_context(), scw_tenancy(), Store(), source, api=api, scw_store=scw_store)
    ends = reads < 6 and found[0] in ("GUARD-API-001", "GUARD-API-004")
    assert sorted(called) == sorted(
        ON_ENVIRONMENT - {"tofu-env"} - ({"audit-alerts"} if ends else set())
    )
    assert sorted(codes(outcome)) == sorted([*found, *([] if lifted else ["GUARD-INCOMPLETE-001"])])
    # Plan Z1.2.5c, W10: the events come last, never after a finding that ends the reads.
    events = int(found[0] not in ("GUARD-API-001", "GUARD-API-004"))
    assert (len(api.calls), outcome.scaleway) == (8 + reads + events, ONLINE_DATA)
    assert (scw_store.materialized, outcome.tool_env, outcome.worker) == ([], None, None)
    for value in (IAM_MARK, "IAMManager", ALERT_MARK, "principalId", *OPERATORS):
        assert value not in repr(outcome)


def test_an_empty_list_of_alerts_is_two_findings_in_a_fixed_order() -> None:
    # R3: the same code and place; only the texts keep the two apart after ``_sorted``.
    source = Source(backend_facts())
    outcome = run(eu_context(), scw_tenancy(), Store(), source, api=ScwApiStub(alerts=[]))
    keys, policies, incomplete = outcome.findings
    assert (keys.code, policies.code) == ("GUARD-ALERT-001", "GUARD-ALERT-001")
    assert "on API keys" in keys.message and "on changes of IAM policies" in policies.message
    assert incomplete.code == "GUARD-INCOMPLETE-001"


@pytest.mark.parametrize("pages", [1, 2])
@pytest.mark.parametrize("over", [0, 1, 2], ids=["at-the-limit", "alerts-over", "rules-over"])
def test_one_counter_holds_every_request_of_the_organization(
    monkeypatch: pytest.MonkeyPatch, pages: int, over: int
) -> None:
    # W-N1, W-N13: the pages of the projects count too; the 61st request does not leave, and on
    # a part of the policies no rule is judged (there is no plan policy: no GUARD-POLICY-004).
    # Plan Z1.2.5q, W-Q8, W-Q9: the alerts are one of the 60; after a counter used up by the
    # policies they are not asked for, and nothing is ready for tofu.
    lift_n1(monkeypatch)
    called = spies(monkeypatch)
    numbers = range(100, 160 - pages - 8 + over)
    held = [policy(n, *OPERATOR_RULES, user_id=OPERATORS[0]) for n in numbers]
    if over < 2:
        held[-1] = policy(numbers[-1], *PLAN_RULES, application_id=APPLICATION)
    projects = [answer(projects_body())]
    if pages == 2:
        projects = [answer(projects_body(PROJECTS[:1], 3)), answer(projects_body(PROJECTS[1:], 3))]
    api = ScwApiStub(projects=projects, policies=held)
    outcome = run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()), api=api)
    assert len(api.calls) == 2 + 60 + (not over)  # the events have a budget of their own
    # The rules are read in the order of ListPolicies.
    read = [path for operation, path in api.calls if operation == "ListRules"]
    assert [iam_id(n) in path for n, path in zip(numbers, read, strict=False)] == [True] * len(read)
    assert codes(outcome) == (["GUARD-API-005"] if over else [])
    assert ("tofu-env" in called) == (not over)
    assert ("audit-alerts" in called) == (over < 2)
    if over:
        operation = "ListCustomAlertRules" if over == 1 else "ListRules"
        assert outcome.findings[0].location == Location(field=f"scaleway-api {operation}")
    if over == 1:  # R2: what took the requests, not the alerts
        advice = "Delete the projects, the IAM groups and the IAM policies nobody uses."
        assert outcome.findings[0].message.endswith(advice)


# --- who created the keys (plan Z1.2.5c, D3, D5, D8, D10; W10, WA4) -----------------------------

OWN_EVENT = creation_events([listed_key()])[0]
FOR_ANOTHER: dict[str, Any] = {
    "principal": {"id": OPERATORS[0]},
    "request_body": {"user_id": ADMIN, "note": EVENT_MARK},
}
TAKEOVER = event(1, **FOR_ANOTHER)
OLD = {"created_at": "2026-12-11T09:50:00Z", "expires_at": "2026-12-11T10:45:00Z"}
# The change, the codes and the requests of the events.
CREATION_FINDINGS = [
    pytest.param({"events": [OWN_EVENT, TAKEOVER]}, ["GUARD-CREATION-001"], 1, id="takeover"),
    pytest.param(
        {"events": [OWN_EVENT, event(1, status_code=302)]}, ["GUARD-CREATION-002"], 1, id="status"
    ),
    pytest.param(
        {"keys": [listed_key(), listed_key(1, **OLD)], "events": [OWN_EVENT]},
        ["GUARD-CREATION-003"],
        1,
        id="no-event",
    ),
    pytest.param({"events": []}, ["GUARD-RETRY-001"], 1, id="too-new"),
    # C55: a flood of refused requests hides nothing that was read before the budget ended.
    pytest.param(
        {"events": [OWN_EVENT, TAKEOVER, *(event(n, status_code=403) for n in range(2, 2001))]},
        ["GUARD-CREATION-001", "GUARD-CREATION-004"],
        20,
        id="flood",
    ),
    *(
        pytest.param({"lists": {"ListEvents": given}}, [code], 1, id=code)
        for given, code in (
            (transport_finding("ListEvents"), "GUARD-API-001"),
            (answer(b"", 401), "GUARD-API-004"),
            (answer(b"", 403), "GUARD-API-002"),
            (answer(b"{}"), "GUARD-API-003"),
        )
    ),
]


@pytest.mark.parametrize("lifted", [False, True], ids=["n1", "every-check-done"])
@pytest.mark.parametrize("ctx", [eu_context(), bootstrap_context()], ids=["env", "bootstrap"])
@pytest.mark.parametrize(("change", "found", "reads"), CREATION_FINDINGS)
def test_a_finding_of_the_creations_stops_tofu(
    monkeypatch: pytest.MonkeyPatch,
    ctx: Context,
    change: dict[str, Any],
    found: list[str],
    reads: int,
    lifted: bool,
) -> None:
    if lifted:
        lift_n1(monkeypatch)
    called, scw_store, api = spies(monkeypatch), ScwStore(), ScwApiStub(**change)
    source = Source(backend_facts())
    outcome = run(ctx, scw_tenancy(), Store(), source, api=api, scw_store=scw_store)
    assert sorted(codes(outcome)) == sorted([*found, *([] if lifted else ["GUARD-INCOMPLETE-001"])])
    assert [operation for operation, _ in api.calls].count("ListEvents") == reads
    assert (scw_store.materialized, outcome.tool_env, outcome.worker) == ([], None, None)
    assert "tofu-env" not in called and EVENT_MARK not in repr(outcome)


def test_the_first_bootstrap_checks_the_creations_too() -> None:
    own = creation_events([listed_key(0, **OF_ADMIN)])
    outcome = bootstrap(first_bootstrap(events=[*own, TAKEOVER]))
    assert sorted(codes(outcome)) == ["GUARD-BOOTSTRAP-001", "GUARD-CREATION-001", N1]


def test_a_takeover_comes_before_the_key_of_the_issuer_and_run_it_again_last() -> None:
    # C33, WA4: the order of the codes, among findings of one severity and one source.
    keys = [listed_key(), listed_key(1, **OF_ADMIN)]
    api = ScwApiStub(keys=keys, events=[creation_events(keys)[1], event(2, **FOR_ANOTHER)])
    outcome = run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()), api=api)
    expected = ["GUARD-CREATION-001", "GUARD-IDENTITY-011", N1, "GUARD-RETRY-001"]
    assert codes(outcome) == expected
    assert {(one.severity, one.source) for one in outcome.findings} == {("blocked", "guard")}


def test_the_window_ends_at_the_date_of_the_last_whole_list() -> None:
    # D3: a ``Date`` of Scaleway, the last one, whatever the clock of the machine says.
    late = answer(list_body("custom_alert_rules", ALERTS), dates=("Fri, 11 Dec 2026 10:06:07 GMT",))
    api = ScwApiStub(lists={"ListCustomAlertRules": late})
    run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()), api=api)
    assert api.calls[-1] == ("ListEvents", EVENTS_PATH.replace("%3A05%3A00Z", "%3A06%3A07Z"))


def test_without_any_whole_list_no_event_is_read_and_tofu_gets_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # W10: no ``Date`` for the window; every list has already said why.
    lift_n1(monkeypatch)
    names = ("ListAPIKeys", "ListApplications", "ListGroups", "ListCustomAlertRules")
    refused = answer(b"", 403)
    api = ScwApiStub(projects=[refused], lists=dict.fromkeys(names, refused))
    scw_store, source = ScwStore(), Source(backend_facts())
    outcome = run(eu_context(), scw_tenancy(), Store(), source, api=api, scw_store=scw_store)
    assert codes(outcome) == ["GUARD-API-002"] * 5
    assert "ListEvents" not in dict(api.calls)
    assert (scw_store.materialized, outcome.tool_env, outcome.worker) == ([], None, None)


@pytest.mark.parametrize("date", ["Mon, 01 Jan 0001 00:00:00 GMT", "Mon, 30 Mar 1970 00:00:00 GMT"])
def test_a_date_that_gives_no_window_is_a_finding(date: str) -> None:
    # Both are good IMF-fixdate, but the window would start before 1970, the first before year 1.
    ancient = answer(list_body("custom_alert_rules", ALERTS), dates=(date,))
    api = ScwApiStub(lists={"ListCustomAlertRules": ancient})
    outcome = run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()), api=api)
    assert codes(outcome) == ["GUARD-API-003", N1]
    assert outcome.findings[0].location == Location(field="scaleway-api ListEvents")
    assert "ListEvents" not in dict(api.calls)


def test_without_the_proof_of_the_creations_tofu_gets_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # No finding stops tofu here, so only the missing proof can.
    lift_n1(monkeypatch)
    unproved = CreationsCheck((), checked=False, unjudged=None)
    monkeypatch.setattr(scw_guard, "online_key_creations", lambda *_: unproved)
    called, scw_store, source = spies(monkeypatch), ScwStore(), Source(backend_facts())
    outcome = run(eu_context(), scw_tenancy(), Store(), source, scw_store=scw_store)
    assert (codes(outcome), called) == ([], ORDER[:-1])
    assert (scw_store.materialized, outcome.tool_env, outcome.worker) == ([], None, None)


def test_a_warning_of_the_key_gives_no_environment_without_the_organization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # W-N7; impl-rv Z1.2.5b r1, remark 2: the profile needs the phases, not only no stop.
    warning = Finding(source="guard", severity="warning", code="TEST-KEY-001", message="m")
    lift_n1(monkeypatch)
    monkeypatch.setattr(
        scw_guard, "online_key_identity", lambda *_: ScwIdentityCheck((warning,), APPLICATION)
    )
    called, scw_store, api = spies(monkeypatch), ScwStore(), ScwApiStub()
    source = Source(backend_facts())
    outcome = run(eu_context(), scw_tenancy(), Store(), source, api=api, scw_store=scw_store)
    assert (codes(outcome), api.calls) == (["TEST-KEY-001"], [])
    assert (scw_store.materialized, outcome.tool_env, "tofu-env" in called) == ([], None, False)


def test_an_exception_of_the_online_phase_leaves_through_the_aws_block() -> None:
    # W-N6: the files of the AWS guard are removed on the way out.
    class Raising(ScwApiStub):
        def get(self, request: Any, secret: str) -> Any:
            raise RuntimeError("from the client's thread")

    store = Store()
    with pytest.raises(RuntimeError, match="client's thread"):
        run(eu_context(), scw_tenancy(), store, Source(backend_facts()), api=Raising())
    assert (store.handed_out, store.closed) == (1, True)


# --- what the guard hands out (plan Z1.2.5i, D1, D2, D8, D9; W-I3-W-I5, W-I7, W-I12, W-I13) ----
# With N1 the helper ``run`` checks in every case above that the store is never asked.

AWS_LEFT = Finding(source="guard", severity="warning", code="GUARD-CLEANUP-001", message="aws")
SECRET_LEFT = Finding(source="guard", severity="warning", code="GUARD-CLEANUP-002", message="scw")
UNFIT = Finding(source="guard", severity="blocked", code="GUARD-TEMP-001", message="m")


def guarded[T](
    body: Callable[[GuardedSession], T],
    store: Store,
    scw_store: ScwConfigStore,
    api: ScwApiStub | None = None,
    ctx: Context | None = None,
) -> GuardedRun[T]:
    """The clean environment stage, or ``ctx`` with ``api``, through ``run_guarded``."""
    ports = AwsGuardPorts(backend_files(), store, Source(backend_facts()))
    guards: dict[Platform, AccountGuard] = {
        "scaleway": ScalewayAccountGuard(ports, ScwFiles(), api or ScwApiStub(), scw_store)
    }
    return run_guarded(ctx or eu_context(), scw_tenancy(), HOME, guards, body, windows=False)


@pytest.mark.parametrize("lifted", [True, False], ids=["every-check-done", "control-with-n1"])
def test_the_body_gets_the_stages_environment_only_without_n1(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, lifted: bool
) -> None:
    # D2 (3), W-I5: the real store; the control is the same case without the replacement.
    sessions: list[GuardedSession] = []

    def body(session: GuardedSession) -> str:
        sessions.append(session)
        (directory,) = tmp_path.iterdir()
        file = directory / "config.yaml"
        assert file.read_text(encoding="ascii") == tool_config(TOOL_PROFILE_OF_PLAN).text
        added = {"SCW_CONFIG_PATH": str(file), "SCW_PROFILE": "infra"}
        assert session.tool_env.base_env == TOOL_ENV.base_env
        assert session.tool_env.set_env == {**TOOL_ENV.set_env, **added}
        assert (session.worker.role_id, session.scaleway) == (ROLE_ID, ONLINE_DATA)
        return "planned"

    if lifted:
        lift_n1(monkeypatch)
    store = Store()
    result = guarded(body, store, TempScwConfigStore(tmp_path))
    if lifted:
        assert (result.findings, result.ran, result.value) == ((), True, "planned")
        # W-I7: neither key in anything the body gets.
        assert SECRET_KEY not in repr(sessions) and ACCESS_KEY not in repr(sessions)
    else:
        assert [finding.code for finding in result.findings] == ["GUARD-INCOMPLETE-001"]
        assert (result.ran, sessions) == (False, [])
    assert (list(tmp_path.iterdir()), store.closed) == ([], True)


@pytest.mark.parametrize(
    ("ctx", "environ", "role", "api", "found"),
    [
        pytest.param(eu_context(), HOME, "admin", None, "GUARD-IDENTITY-001", id="aws-online"),
        pytest.param(
            eu_context(),
            HOME,
            "infra-plan",
            ScwApiStub(key=answer(b"{}", 401)),
            "GUARD-API-004",
            id="key-online",
        ),
        pytest.param(
            eu_context(), {**HOME, "ALL_PROXY": MARK}, "infra-plan", None, "GUARD-TLS-002", id="tls"
        ),
    ],
)
def test_without_n1_a_result_that_stops_tofu_still_writes_nothing(
    monkeypatch: pytest.MonkeyPatch,
    ctx: Context,
    environ: Mapping[str, str],
    role: str,
    api: ScwApiStub | None,
    found: str,
) -> None:
    # W-I13: no call of the store at all, not only no tool_env.
    lift_n1(monkeypatch)
    called, scw_store = spies(monkeypatch), ScwStore()
    source = Source(backend_facts(role))
    outcome = run(ctx, scw_tenancy(), Store(), source, environ, api=api, scw_store=scw_store)
    assert codes(outcome) == [found]
    assert (scw_store.materialized, scw_store.asked, "tofu-env" in called) == ([], [], False)
    assert (outcome.tool_env, outcome.worker) == (None, None)


def test_a_directory_not_fit_for_the_secret_blocks_the_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # W-I3, W-I12: exit code 2 and the finding that says what to fix, not GUARD-ENFORCE-001.
    lift_n1(monkeypatch)
    store, scw_store = Store(), ScwStore(refusal=UNFIT, cleanup=(SECRET_LEFT,))
    result = guarded(lambda session: pytest.fail("the body ran"), store, scw_store)
    assert sorted(f.code for f in result.findings) == ["GUARD-CLEANUP-002", "GUARD-TEMP-001"]
    assert (exit_code_for(result.findings), result.ran) == (2, False)
    assert (scw_store.asked, scw_store.closed_first, store.closed) == ([], True, True)


def test_an_exception_of_the_store_leaves_through_both_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lift_n1(monkeypatch)
    store = Store()
    scw_store = ScwStore(store, error=ValueError("assembly"))
    with pytest.raises(ValueError, match="assembly"):
        guarded(lambda session: pytest.fail("the body ran"), store, scw_store)
    assert (scw_store.closed_first, store.closed) == (True, True)


BODY_FINDING = Finding(source="plan", severity="blocked", code="TEST-BODY-001", message="m")


@pytest.mark.parametrize("stop", [None, Blocked, Failed, RuntimeError, KeyboardInterrupt])
@pytest.mark.parametrize(
    ("aws", "scw"), [((AWS_LEFT,), ()), ((), (SECRET_LEFT,)), ((AWS_LEFT,), (SECRET_LEFT,))]
)
def test_both_directories_go_the_secret_first_and_every_warning_stays(
    monkeypatch: pytest.MonkeyPatch,
    stop: type[BaseException] | None,
    aws: tuple[Finding, ...],
    scw: tuple[Finding, ...],
) -> None:
    # W-I4: also when the body ends with Blocked or Failed, or with any other exception or
    # Ctrl+C (LeftBehind; impl-rv Z1.2.5i r1, remark 1).
    lift_n1(monkeypatch)
    store = Store(aws)
    scw_store = ScwStore(store, cleanup=scw)

    def body(session: GuardedSession) -> None:
        assert (session.tool_env, scw_store.asked) == (SCW_TOOL_ENV, [(TOOL_ENV, "infra")])
        if stop is RuntimeError or stop is KeyboardInterrupt:
            raise stop
        if stop is Blocked:
            raise Blocked(BODY_FINDING)
        if stop is Failed:
            raise Failed(BODY_FINDING.model_copy(update={"severity": "error"}))

    if stop is None:
        assert guarded(body, store, scw_store).findings == (*aws, *scw)
    else:
        expected = stop if stop in (Blocked, Failed) else LeftBehind
        with pytest.raises(expected) as caught:
            guarded(body, store, scw_store)
        assert isinstance(caught.value, Blocked | Failed | LeftBehind)
        assert set(aws) | set(scw) <= set(caught.value.findings)
        if isinstance(caught.value, LeftBehind):
            assert isinstance(caught.value.cause, stop)
    assert (scw_store.closed_first, store.closed) == (True, True)


# --- the order of the phases and what a warning does not stop (plan Z1.2.5r, T1-T6) ------------

ORDER = [
    "scw-profile",
    "scw-env",
    "profile-key-identity",
    "org-projects",
    "iam-keys-users",
    "iam-policies",
    "audit-alerts",
    "tofu-env",
]
EU_WARNING = Finding(source="guard", severity="warning", code="TEST-EU-001", message="m")
READS_ENDED = Finding(source="guard", severity="warning", code="GUARD-API-005", message="m")


def test_the_phases_run_in_this_order(monkeypatch: pytest.MonkeyPatch) -> None:
    called = spies(monkeypatch)
    run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()))
    assert called == ORDER


@pytest.mark.parametrize("lifted", [False, True], ids=["n1", "every-check-done"])
def test_a_warning_of_an_offline_phase_stops_nothing_and_stays_in_the_result(
    monkeypatch: pytest.MonkeyPatch, lifted: bool
) -> None:
    # One warning of the AWS phase (AWS_REGION) and one of the EU phase, which has none yet.
    if lifted:
        lift_n1(monkeypatch)
    monkeypatch.setattr(scw_guard, "scw_env_findings", lambda *_: (EU_WARNING,))
    called, scw_store, api = spies(monkeypatch), ScwStore(), ScwApiStub()
    source, environ = Source(backend_facts()), {**HOME, "AWS_REGION": "eu-west-1"}
    outcome = run(
        eu_context(), scw_tenancy(), Store(), source, environ, api=api, scw_store=scw_store
    )
    n1 = [] if lifted else ["GUARD-INCOMPLETE-001"]
    assert sorted(codes(outcome)) == sorted(["GUARD-REGION-002", "TEST-EU-001", *n1])
    assert (called, len(api.calls), outcome.scaleway) == (ORDER, 15, ONLINE_DATA)
    assert outcome.tool_env == (SCW_TOOL_ENV if lifted else None)
    assert (outcome.worker is not None, len(scw_store.materialized)) == (lifted, int(lifted))


@pytest.mark.parametrize(
    ("name", "answered", "found", "last"),
    [
        pytest.param(
            "online_key_identity",
            ScwIdentityCheck(()),
            ["GUARD-IDENTITY-001"],  # Z1.2.5p, D16: explicit, not only a missing proof
            "profile-key-identity",
            id="no-application",
        ),
        pytest.param(
            "online_iam_policies",
            (READS_ENDED,),
            ["GUARD-API-005"],
            "iam-policies",
            id="reads-ended-by-a-warning",
        ),
    ],
)
def test_a_phase_that_did_not_run_gives_no_environment(
    monkeypatch: pytest.MonkeyPatch, name: str, answered: Any, found: list[str], last: str
) -> None:
    # Nothing in the result stops tofu, so only the proof that every phase ran can.
    lift_n1(monkeypatch)
    monkeypatch.setattr(scw_guard, name, lambda *_: answered)
    called, scw_store, source = spies(monkeypatch), ScwStore(), Source(backend_facts())
    outcome = run(eu_context(), scw_tenancy(), Store(), source, scw_store=scw_store)
    assert (codes(outcome), called) == (found, ORDER[: ORDER.index(last) + 1])
    assert (scw_store.materialized, outcome.tool_env, outcome.worker) == ([], None, None)


def test_a_directory_of_the_backend_left_behind_comes_with_n1() -> None:
    result = guarded(lambda session: pytest.fail("the body ran"), Store((AWS_LEFT,)), ScwStore())
    assert [f.code for f in result.findings] == ["GUARD-INCOMPLETE-001", "GUARD-CLEANUP-001"]


@pytest.mark.parametrize(
    ("ctx", "tenancy", "environ"),
    [
        pytest.param(context(), valid_tenancy, HOME, id="other-platform"),
        pytest.param(eu_context(), without_backend, HOME, id="no-backend"),
        pytest.param(eu_context(), scw_tenancy, {**HOME, "SCW_API_URL": MARK}, id="offline-block"),
    ],
)
def test_an_early_exit_names_the_aws_profile_and_nothing_else(
    ctx: Context, tenancy: Callable[[], Tenancy], environ: Mapping[str, str]
) -> None:
    outcome = run(ctx, tenancy(), Store(), Source(backend_facts()), environ)
    assert ctx.aws_profile is not None
    assert outcome.aws == GuardData(profile=ctx.aws_profile.name)
    assert (outcome.scaleway, outcome.cleanup_findings) == (None, ())


# --- the list itself (plan Z1.2.5r, T7-T9; D1, D5, D8) ------------------------------------------


def phases_of(*found: Finding) -> scw_guard._Phases:
    """What ``run`` hands to the list, with ``found`` from the phases before it."""
    return scw_guard._Phases(
        ScwApiStub(), scw_tenancy(), TOOL_PROFILE_OF_PLAN, OFFLINE_DATA, list(found)
    )


def test_only_none_ends_the_list_and_every_finding_is_kept() -> None:
    seen: list[tuple[list[Finding], tuple[Finding, ...]]] = []

    def phase(answered: tuple[Finding, ...] | None) -> scw_guard._Phase:
        def one(now: scw_guard._Phases) -> tuple[Finding, ...] | None:
            seen.append((list(now.found), now.last))
            return answered

        return one

    now = phases_of(EU_WARNING)
    found = now.found
    scw_guard._run_phases((phase((UNFIT,)), phase(()), phase(None), phase((AWS_LEFT,))), now)
    both = [EU_WARNING, UNFIT]
    assert seen == [([EU_WARNING], ()), (both, (UNFIT,)), (both, ())]
    assert now.found is found and found == both


def test_tofus_profile_needs_the_proof_that_the_organization_was_read() -> None:
    now = phases_of()
    assert (scw_guard._tofu_env(now), now.config) == (None, None)
    now.reader = reader_of(scw_tenancy(), APPLICATION, None)
    for organization, creations in ((True, False), (False, True)):  # each needs the other
        now.organization_read, now.creations_checked = organization, creations
        assert (scw_guard._tofu_env(now), now.config) == (None, None)
    now.organization_read = True
    assert (scw_guard._tofu_env(now), now.config) == ((), tool_config(TOOL_PROFILE_OF_PLAN))


def test_the_profile_of_an_administrator_needs_both_proofs_of_the_first_bootstrap() -> None:
    # Fail closed: a missing proof is a finding, not a quiet end; nor does nobody's key pass.
    for found, nobody, user_id, passes in (
        ([bootstrap_finding()], True, ADMIN, True),
        ([bootstrap_finding()], False, ADMIN, False),
        ([], True, ADMIN, False),
        ([], True, None, False),
    ):
        now = phases_of(*found)
        now.organization_read, now.no_application = True, nobody
        now.creations_checked = True
        now.reader = reader_of(scw_tenancy(), None, user_id)
        answered = scw_guard._tofu_env(now)
        assert answered == (() if passes else (enforce_finding(),))
        assert (now.config is not None) == passes


@pytest.mark.parametrize(
    "phase",
    [
        scw_guard._iam_keys_users,
        scw_guard._iam_policies,
        scw_guard._audit_alerts,
        scw_guard._key_creations,
    ],
)
def test_a_phase_that_may_not_start_reads_nothing_and_leaves_no_proof(
    phase: scw_guard._Phase,
) -> None:
    now, api = phases_of(), ScwApiStub()
    now.api, now.key_clean, now.last = api, True, (READS_ENDED,)
    now.reader = reader_of(scw_tenancy(), APPLICATION, None)
    assert (phase(now), api.calls, now.organization_read) == (None, [], False)
    assert (now.active_keys, now.creations_checked) == (None, False)


def test_no_proof_can_be_given_to_the_shared_object() -> None:
    # Plan Z1.2.5p, D16, W-A4: only the phases set these fields.
    given = {one.name for one in fields(scw_guard._Phases) if one.init}
    assert given == {"api", "tenancy", "key", "scaleway", "found"}


@pytest.mark.parametrize("phase", scw_guard.ONLINE[1:6])
def test_a_clean_key_without_its_holder_is_identity_001_and_reads_nothing(
    phase: scw_guard._Phase,
) -> None:
    # The deferred remark 6 of impl-rv Z1.2.5n: a finding of every phase, never a silent end.
    now, api = phases_of(), ScwApiStub()
    now.api, now.key_clean = api, True
    found = phase(now)
    assert found is not None
    assert ([one.code for one in found], api.calls) == (["GUARD-IDENTITY-001"], [])
    assert not now.organization_read


@pytest.mark.parametrize("stop", [RuntimeError, KeyboardInterrupt])
@pytest.mark.parametrize("check", ORDER[2:])
def test_an_exception_of_any_online_phase_leaves_the_guard_without_a_file(
    monkeypatch: pytest.MonkeyPatch, check: str, stop: type[BaseException]
) -> None:
    def raising(*_: Any) -> Any:
        raise stop("from the phase")

    lift_n1(monkeypatch)
    monkeypatch.setattr(scw_guard, CHECKS[check], raising)
    store, scw_store = Store(), ScwStore()
    with pytest.raises(stop, match="from the phase"):
        run(eu_context(), scw_tenancy(), store, Source(backend_facts()), scw_store=scw_store)
    assert (store.handed_out, store.closed, scw_store.materialized) == (1, True, [])


def test_the_shared_object_shows_no_field() -> None:
    # On the class, so a field of a later part is covered too; pytest prints the fields of two
    # dataclasses that differ, whatever their ``repr``.
    assert scw_guard._Phases.__repr__ is object.__repr__
    assert scw_guard._Phases.__eq__ is object.__eq__


# --- the two runs of the bootstrap stage: on an administrator's key and on the plan key ---------

ADMIN_DATA = ScwGuardData("plan", ORGANIZATION, PROJECT, None, 3300, 3000, ADMIN)
APPROVAL, N1 = "GUARD-BOOTSTRAP-001", "GUARD-INCOMPLETE-001"
BOTH_RUNS = pytest.mark.parametrize("admin", [True, False], ids=["administrator", "plan-key"])


def bootstrap(
    api: ScwApiStub, scw_store: ScwStore | None = None, tenancy: Tenancy | None = None
) -> GuardOutcome:
    source = Source(backend_facts())
    ctx, tenancy = bootstrap_context(), tenancy or scw_tenancy()
    return run(ctx, tenancy, Store(), source, api=api, scw_store=scw_store)


def test_the_lists_of_both_stages_differ_in_the_phase_of_the_key_only() -> None:
    # A later part adds its phase in one place.
    assert scw_guard.BOOTSTRAP_ONLINE[1:] == scw_guard.ONLINE[1:]
    assert scw_guard.BOOTSTRAP_ONLINE[0] is not scw_guard.ONLINE[0]


@BOTH_RUNS
def test_a_bootstrap_run_makes_exactly_the_checks_of_the_matrix_in_order(
    monkeypatch: pytest.MonkeyPatch, admin: bool
) -> None:
    called = spies(monkeypatch)
    outcome = bootstrap(first_bootstrap() if admin else ScwApiStub())
    order = [*ORDER[:3], "bootstrap-eu", *ORDER[3:]]
    runs = {c for c, r in BOOTSTRAP_RUNS.items() if (r.admin if admin else r.plan) == "runs"}
    assert called == [check for check in order if check in runs]
    assert set(order) == runs
    assert sorted(codes(outcome)) == ([APPROVAL, N1] if admin else [N1])


def test_the_requests_of_both_bootstrap_runs() -> None:
    # The same closed list as on an environment; only the policies that exist differ.
    environment, plan, admin = ScwApiStub(), ScwApiStub(), first_bootstrap()
    run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()), api=environment)
    assert (bootstrap(plan).scaleway, plan.calls) == (ONLINE_DATA, environment.calls)
    assert bootstrap(admin).scaleway == ADMIN_DATA
    created = [f"/iam/v1alpha1/rules?policy_id={iam_id(n)}" for n in (19, 20)]
    assert admin.calls == [
        one for one in environment.calls if not one[1].startswith(tuple(created))
    ]
    assert set(admin.secrets) == {SECRET_KEY}


@BOTH_RUNS
def test_a_bootstrap_run_hands_out_the_stages_environment_only_without_n1(
    monkeypatch: pytest.MonkeyPatch, admin: bool
) -> None:
    # Under N1 the helper ``run`` checks that the store is never asked.
    def api() -> ScwApiStub:
        return first_bootstrap() if admin else ScwApiStub()

    assert bootstrap(api()).tool_env is None
    lift_n1(monkeypatch)
    scw_store = ScwStore()
    outcome = bootstrap(api(), scw_store)
    assert codes(outcome) == ([APPROVAL] if admin else [])
    assert scw_store.materialized == [tool_config(TOOL_PROFILE_OF_PLAN)]
    assert scw_store.asked == [(TOOL_ENV, "infra")]
    assert (outcome.tool_env, outcome.worker is not None) == (SCW_TOOL_ENV, True)
    # The approval, which no command asks for yet, still holds every body back.
    ran: list[GuardedSession] = []
    result = guarded(ran.append, Store(), ScwStore(), api(), bootstrap_context())
    assert (exit_code_for(result.findings), result.ran, len(ran)) == (
        (3, False, 0) if admin else (0, True, 1)
    )


def test_the_first_bootstrap_does_not_read_project_yaml_as_a_proof() -> None:
    # An application_id there, of an application deleted since, and none at all are the same.
    identities = scw_tenancy().project.identities.scaleway
    assert identities is not None
    bare = [one.model_copy(update={"application_id": None}) for one in identities.operators]
    for tenancy in (scw_tenancy(), with_identities(operators=tuple(bare))):
        outcome = bootstrap(first_bootstrap(), tenancy=tenancy)
        assert (sorted(codes(outcome)), outcome.scaleway) == ([APPROVAL, N1], ADMIN_DATA)


OWN = listed_key(0, **OF_ADMIN)
POLICIES = [*iam_policies()[:2], iam_policies()[4]]
IAM_READER = [*OPERATOR_RULES, rule("IAMReadOnly")]
PAGES = [
    answer(list_body("applications", [application(STRANGER)], 2)),
    answer(list_body("applications", [application(APPLICATION)], 2)),
]
EMPTY_WITH_ONE = list_body("applications", [application(APPLICATION)], 0)
BY_GROUP = policy(30, rule(*ADMIN_SETS), rule("IAMManager", deny=True), group_id=iam_id(4))
NO_FIRST_BOOTSTRAP = [
    pytest.param({"applications": [application(APPLICATION)]}, ["BOOTSTRAP-002"], id="exists"),
    pytest.param({"applications": [application(STRANGER)]}, ["ORG-002"], id="foreign"),
    pytest.param(
        {"lists": {"ListApplications": PAGES}}, ["BOOTSTRAP-002", "ORG-002"], id="second-page"
    ),
    pytest.param(
        {"lists": {"ListApplications": answer(b"", 403)}}, ["API-002"], id="applications-403"
    ),
    pytest.param(
        {"lists": {"ListApplications": answer(b'{"total_count": 0}')}}, ["API-003"], id="no-field"
    ),
    pytest.param(
        {"lists": {"ListApplications": answer(EMPTY_WITH_ONE)}}, ["API-003"], id="zero-with-one"
    ),
    # Whose secret the profile may hold beside the access_key of the administrator: each other
    # key shows itself on the lists.
    pytest.param({"keys": [OWN, listed_key(1)]}, ["BOOTSTRAP-002"], id="key-of-the-application"),
    pytest.param({"keys": [OWN, listed_key(1, **OF_ADMIN)]}, ["IDENTITY-011"], id="second-key"),
    pytest.param(
        {"keys": [OWN, listed_key(1, **{**OF_ADMIN, "user_id": STRANGER})]}, ["ORG-003"], id="alien"
    ),
    *(
        pytest.param(
            {
                "keys": [OWN, listed_key(1, **{**OF_ADMIN, "user_id": one})],
                "policies": [*POLICIES, policy(31, *IAM_READER, user_id=one)],
            },
            ["POLICY-001"],
            id=f"key-of-{name}",
        )
        for name, one in zip(("an-operator", "a-person-of-apply"), OPERATORS, strict=True)
    ),
    pytest.param({"keys": []}, ["API-006"], id="no-own-key"),
    # What makes the empty list a proof.
    *(
        pytest.param(
            {"policies": [policy(21, rule(*(s for s in ADMIN_SETS if s != name)), user_id=ADMIN)]},
            ["POLICY-006"],
            id=f"without-{name}",
        )
        for name in ADMIN_SETS
    ),
    pytest.param(
        {"policies": [BY_GROUP], "groups": [group(4, user_ids=[ADMIN])]}, ["POLICY-005"], id="deny"
    ),
    pytest.param(
        {"policies": [policy(21, rule(*ADMIN_SETS, deny=True), user_id=ADMIN)]},
        ["POLICY-005", "POLICY-006"],
        id="only-deny",
    ),
    pytest.param(
        {"policies": [policy(21, project_rule(*ADMIN_SETS), user_id=ADMIN)]},
        ["POLICY-002", "POLICY-006"],
        id="project-scope",
    ),
    pytest.param({"alerts": []}, ["ALERT-001", "ALERT-001"], id="no-alerts"),
    pytest.param({"projects": [answer(projects_body([PROJECT]))]}, ["API-006"], id="projects"),
    pytest.param(
        {"users": {ADMIN: answer(user_body(ADMIN, mfa=False))}}, ["MFA-003"], id="without-mfa"
    ),
]


@pytest.mark.parametrize(("change", "found"), NO_FIRST_BOOTSTRAP)
def test_any_finding_beside_the_approval_blocks_the_administrators_run(
    monkeypatch: pytest.MonkeyPatch, change: dict[str, Any], found: list[str]
) -> None:
    lift_n1(monkeypatch)
    scw_store, api = ScwStore(), first_bootstrap(**change)
    outcome = bootstrap(api, scw_store)
    expected = sorted([APPROVAL, *(f"GUARD-{code}" for code in found)])
    assert sorted(codes(outcome)) == expected
    assert exit_code_for(outcome.findings) in (1, 2)  # never 3, which asks for an approval
    assert (outcome.scaleway, outcome.tool_env, outcome.worker) == (ADMIN_DATA, None, None)
    assert (scw_store.materialized, scw_store.asked) == ([], [])
    for value in (STRANGER, access_key(1), SECRET_KEY, IAM_MARK):
        assert value not in repr(outcome)


@pytest.mark.parametrize("given", [transport_finding("GetUser"), answer(b"", 401)])
@BOTH_RUNS
def test_no_answer_or_a_refused_key_ends_the_reads_of_a_bootstrap_run(
    monkeypatch: pytest.MonkeyPatch, admin: bool, given: Any
) -> None:
    lift_n1(monkeypatch)
    build: Callable[..., ScwApiStub] = first_bootstrap if admin else ScwApiStub
    whole = build()
    bootstrap(whole)
    operations = list(dict.fromkeys(operation for operation, _ in whole.calls))
    for number, operation in enumerate(operations):
        api, scw_store = build(lists={operation: given}), ScwStore()
        if operation == "ListProjects":
            api = build(projects=[given])
        outcome = bootstrap(api, scw_store)
        assert list(dict.fromkeys(one for one, _ in api.calls)) == operations[: number + 1]
        code = "GUARD-API-001" if isinstance(given, Finding) else "GUARD-API-004"
        assert code in codes(outcome)
        assert (outcome.tool_env, scw_store.materialized) == (None, [])


def test_an_administrators_key_reads_no_organization_on_an_environment() -> None:
    api = first_bootstrap()
    outcome = run(eu_context(), scw_tenancy(), Store(), Source(backend_facts()), api=api)
    assert codes(outcome) == ["GUARD-IDENTITY-001", N1]
    assert [operation for operation, _ in api.calls] == ["GetAPIKey", "GetProject"]
    assert outcome.scaleway == OFFLINE_DATA


def test_the_plan_key_with_the_secret_of_an_administrator_gets_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # An access_key is no secret: the run looks like one on the plan key, needs no approval, and
    # tofu would get the rights of the administrator. His own key on the list gives it away.
    lift_n1(monkeypatch)
    scw_store = ScwStore()
    api = ScwApiStub(keys=[listed_key(), listed_key(1, **OF_ADMIN)])
    outcome = bootstrap(api, scw_store)
    assert codes(outcome) == ["GUARD-IDENTITY-011"]
    assert (outcome.tool_env, outcome.worker, scw_store.materialized) == (None, None, [])


def test_a_run_of_an_administrator_without_its_approval_is_a_bug_in_infra(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lift_n1(monkeypatch)
    monkeypatch.setattr(scw_guard, "check_bootstrap_run", lambda *_: ())
    scw_store = ScwStore()
    outcome = bootstrap(first_bootstrap(), scw_store)
    assert (codes(outcome), outcome.tool_env) == (["GUARD-ENFORCE-001"], None)
    assert scw_store.materialized == []
