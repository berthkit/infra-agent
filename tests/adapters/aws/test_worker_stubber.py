"""Refusals, errors and partitions of the guard's subprocess with botocore's Stubber (plan
Z1.2.4, D5, D28, D-F7; B2, B2b, B10, B16, B39; Z1.2.4c).

``infra.adapters.aws.worker.logic`` runs in this process. Every client botocore creates for
a stubbed service (also the clients of the ``assume-role`` and ``sso`` providers) gets a
``Stubber``, so a call answers from the queue without HTTP. Network and certificate errors
come from a ``before-send`` handler, the place where an HTTP request would leave. The
network guard of pytest counts every socket: each test ends with zero attempts.
"""

import datetime
import hashlib
import json
import os
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import botocore.exceptions
import botocore.session
import pytest
from aws_isolated import (
    ACCOUNT,
    BOTOCORE_READS_IN_LOCALE,
    BOTOCORE_READS_THE_SSO_CACHE_IN_LOCALE,
    REGION,
    build,
    helper_command,
    process_config,
    sso_config,
)
from botocore.stub import Stubber

import network_guard
from infra.adapters.aws.worker import logic
from infra.adapters.aws.worker.logic import (
    StepError,
    caller_identity,
    caller_step,
    classify,
    role_step,
    trust_policy,
)
from infra.domain.guard.aws_errors import ErrorKind, Step
from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.guard.aws_protocol import IdentityFacts, IdentityRequest

pytestmark = [BOTOCORE_READS_IN_LOCALE, BOTOCORE_READS_THE_SSO_CACHE_IN_LOCALE]

DATE = "Tue, 17 Nov 2026 12:00:00 GMT"
ROLE_ID = "AROAEXAMPLEPLAN00001"
Configure = Callable[[Stubber], None]


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """The subprocess's environment in this process; yields the home directory."""
    for name in list(os.environ):
        if name.upper().startswith(("AWS_", "BOTO")):
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    # botocore computes the SSO token cache from the home directory when it is imported, so
    # the station's own ~/.aws/sso/cache would be read here; the subprocess computes it from
    # its HOME or USERPROFILE (AWS_STAGE_ENV).
    cache = str(home / ".aws" / "sso" / "cache")
    monkeypatch.setattr("botocore.credentials.SSOProvider._SSO_TOKEN_CACHE_DIR", cache)
    monkeypatch.setattr("botocore.tokens.SSOTokenProvider._SSO_TOKEN_CACHE_DIR", cache)
    # Retries of network errors (3 attempts, D15) without their back-off pauses.
    monkeypatch.setattr("botocore.endpoint.time.sleep", lambda seconds: None)
    yield home
    assert network_guard.ATTEMPTS == []


def write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: IsolatedAwsConfig) -> None:
    directory = tmp_path / "generated"
    directory.mkdir(exist_ok=True)
    (directory / "config").write_text(config.config_text, encoding="ascii", newline="\n")
    (directory / "credentials").write_text("", encoding="ascii")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(directory / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(directory / "credentials"))
    monkeypatch.setenv("AWS_PROFILE", "infra")


def stub(monkeypatch: pytest.MonkeyPatch, stubs: dict[str, Configure]) -> list[Stubber]:
    """Every client of a service in ``stubs`` answers from a Stubber set up by its function."""
    real = botocore.session.Session.create_client
    made: list[Stubber] = []

    def create(self: Any, service_name: str, *args: Any, **kwargs: Any) -> Any:
        client = real(self, service_name, *args, **kwargs)
        if service_name in stubs:
            stubber = Stubber(client)
            stubs[service_name](stubber)
            stubber.activate()
            made.append(stubber)
        return client

    monkeypatch.setattr(botocore.session.Session, "create_client", create)
    return made


def fail_send(monkeypatch: pytest.MonkeyPatch, event: str, error: Exception) -> list[str]:
    """Raise ``error`` where the HTTP request for ``event`` would leave; count the tries."""
    real = logic.build_session
    tries: list[str] = []

    def failing(request: IdentityRequest) -> Any:
        session = real(request)

        def send(**kwargs: Any) -> None:
            tries.append(str(kwargs["event_name"]))
            raise error

        session.register(event, send)
        return session

    monkeypatch.setattr(logic, "build_session", failing)
    return tries


def request(
    config: IsolatedAwsConfig,
    account: str = ACCOUNT,
    mode: str = "plan",
    sets: tuple[str, ...] = (),
) -> IdentityRequest:
    return IdentityRequest.model_validate(
        {
            "region": REGION,
            "stage_account": account,
            "stage_partition": "aws",
            "mode": mode,
            "bootstrap_permission_sets": sets,
            "expected_sections": {k: dict(v) for k, v in config.expected_sections.items()},
        }
    )


def caller_answer(
    role: str = "infra-plan", partition: str = "aws", account: str = ACCOUNT
) -> dict[str, Any]:
    return {
        "UserId": f"{ROLE_ID}:jan.kowalski",
        "Account": account,
        "Arn": f"arn:{partition}:sts::{account}:assumed-role/{role}/jan.kowalski",
        "ResponseMetadata": {"HTTPHeaders": {"date": DATE}},
    }


def role_answer(name: str = "infra-plan", path: str = "/") -> dict[str, Any]:
    return {
        "Role": {
            "Path": path,
            "RoleName": name,
            "RoleId": ROLE_ID,
            "Arn": f"arn:aws:iam::{ACCOUNT}:role{path}{name}",
            "CreateDate": datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC),
            "AssumeRolePolicyDocument": json.dumps({"Version": "2012-10-17", "Statement": []}),
        }
    }


def assume_chain() -> IsolatedAwsConfig:
    return build(
        {
            "infra": {
                "role_arn": f"arn:aws:iam::{ACCOUNT}:role/infra-plan",
                "source_profile": "infra-1",
            },
            "infra-1": {"credential_process": helper_command("ok", "3600")},
        }
    )


def sso_token(home: Path, session: str = "corp") -> None:
    """A cached SSO token for the session, valid long enough not to be refreshed."""
    cache = home / ".aws" / "sso" / "cache"
    cache.mkdir(parents=True)
    name = hashlib.sha1(session.encode()).hexdigest()  # noqa: S324 (botocore's cache key)
    token = {
        "startUrl": "https://corp.invalid/start",
        "region": REGION,
        "accessToken": "fake-token-for-tests",
        "expiresAt": "2099-01-01T00:00:00Z",
    }
    (cache / f"{name}.json").write_text(json.dumps(token), encoding="utf-8")


def sso_credentials() -> dict[str, Any]:
    expiration = datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC).timestamp() * 1000
    return {
        "roleCredentials": {
            "accessKeyId": "ASIAEXAMPLEEXAMPLE00",
            "secretAccessKey": "fake-secret-for-tests",
            "sessionToken": "fake-token-for-tests",
            "expiration": int(expiration),
        }
    }


Run = Callable[..., IdentityFacts]


@pytest.fixture
def run(env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    def go(config: IsolatedAwsConfig, **changes: Any) -> IdentityFacts:
        write(tmp_path, monkeypatch, config)
        return logic.run(request(config, **changes))

    return go


def _error(facts: IdentityFacts) -> tuple[str | None, str | None]:
    return facts.error_step, facts.error


# --- B2, B2b: partition and the region of the stage -------------------------------------------


def test_b2_a_session_of_another_partition_skips_get_role(
    run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub(
        monkeypatch,
        {"sts": lambda s: s.add_response("get_caller_identity", caller_answer(partition="aws-cn"))},
    )
    facts = run(process_config("ok", "3600"))
    assert facts.error is None
    assert facts.caller is not None
    assert facts.caller.partition == "aws-cn"
    assert facts.role_skipped


@pytest.mark.parametrize("code", ["InvalidClientTokenId", "UnrecognizedClientException"])
def test_b2b_sts_in_the_stage_region_rejects_the_credentials(
    run: Run, monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    stub(monkeypatch, {"sts": lambda s: s.add_client_error("get_caller_identity", code, "x", 403)})
    assert _error(run(process_config("ok", "3600"))) == ("caller", "auth-rejected")


# --- B39: refusals and errors of each step (D28, D-F7) ------------------------------------------


@pytest.mark.parametrize(
    ("code", "kind"),
    [
        ("AccessDenied", "assume-role-denied"),
        ("ExpiredTokenException", "credentials-expired"),
        ("ExpiredToken", "credentials-expired"),
        ("RegionDisabledException", "auth-rejected"),
        ("InvalidClientTokenId", "auth-rejected"),
        ("MalformedPolicyDocument", "service-error"),
    ],
)
def test_b39_assume_role_refused(
    run: Run, monkeypatch: pytest.MonkeyPatch, code: str, kind: str
) -> None:
    stub(monkeypatch, {"sts": lambda s: s.add_client_error("assume_role", code, "x", 403)})
    facts = run(assume_chain())
    assert _error(facts) == ("credentials", kind)
    assert facts.credentials is None


@pytest.mark.parametrize(
    ("code", "status", "kind"),
    [
        ("ForbiddenException", 403, "sso-assignment-denied"),
        ("AccessDeniedException", 403, "sso-assignment-denied"),
        ("ResourceNotFoundException", 404, "sso-assignment-denied"),
        ("UnauthorizedException", 401, "sso-token-rejected"),
        ("TooManyRequestsException", 429, "service-error"),
    ],
)
def test_b39_identity_center_refuses(
    run: Run, env: Path, monkeypatch: pytest.MonkeyPatch, code: str, status: int, kind: str
) -> None:
    sso_token(env)
    stub(
        monkeypatch,
        {"sso": lambda s: s.add_client_error("get_role_credentials", code, "x", status)},
    )
    assert _error(run(sso_config())) == ("credentials", kind)


def test_no_cached_token_is_missing_not_rejected(
    run: Run, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Without a cached token GetRoleCredentials is never called: the Stubber has no answer,
    # so a call would raise UnStubbedResponseError and fail the test.
    stub(monkeypatch, {"sso": lambda s: None})
    assert _error(run(sso_config())) == ("credentials", "sso-token-missing")


@pytest.mark.parametrize("code", ["ExpiredToken", "ExpiredTokenException"])
def test_b39_sts_finds_the_credentials_expired(
    run: Run, monkeypatch: pytest.MonkeyPatch, code: str
) -> None:
    # V9: a helper without Expiration hands out old session keys; STS says they expired.
    stub(monkeypatch, {"sts": lambda s: s.add_client_error("get_caller_identity", code, "x", 403)})
    facts = run(process_config("ok", "3600"))
    assert _error(facts) == ("caller", "credentials-expired")
    assert facts.credentials is not None


def test_b39_an_unknown_service_error_in_the_caller_step(
    run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub(
        monkeypatch,
        {"sts": lambda s: s.add_client_error("get_caller_identity", "InternalFailure", "x", 500)},
    )
    assert _error(run(process_config("ok", "3600"))) == ("caller", "service-error")


@pytest.mark.parametrize(
    ("code", "kind"),
    [
        ("AccessDenied", "access-denied"),
        ("NoSuchEntity", "no-such-role"),
        ("ServiceFailure", "service-error"),
        # impl-rv Z1.2.4c r1, 4b: the session ended between the steps (GUARD-STS-001).
        ("ExpiredToken", "credentials-expired"),
        ("ExpiredTokenException", "credentials-expired"),
    ],
)
def test_b39_get_role_refused(
    run: Run, monkeypatch: pytest.MonkeyPatch, code: str, kind: str
) -> None:
    stub(
        monkeypatch,
        {
            "sts": lambda s: s.add_response("get_caller_identity", caller_answer()),
            "iam": lambda s: s.add_client_error("get_role", code, "x", 403),
        },
    )
    facts = run(process_config("ok", "3600"))
    assert _error(facts) == ("role", kind)
    assert facts.caller is not None


@pytest.mark.parametrize(
    ("error", "kind"),
    [
        (botocore.exceptions.EndpointConnectionError(endpoint_url="https://x.invalid"), "network"),
        (botocore.exceptions.ConnectTimeoutError(endpoint_url="https://x.invalid"), "network"),
        (botocore.exceptions.ReadTimeoutError(endpoint_url="https://x.invalid"), "network"),
        (
            botocore.exceptions.SSLError(
                endpoint_url="https://x.invalid", error=Exception("certificate verify failed")
            ),
            "tls-verify",
        ),
    ],
)
@pytest.mark.parametrize(
    ("step", "event"),
    [
        ("credentials", "before-send.sts.AssumeRole"),
        ("caller", "before-send.sts.GetCallerIdentity"),
        ("role", "before-send.iam.GetRole"),
    ],
)
def test_b39_network_and_certificate_errors_in_each_step(
    run: Run,
    monkeypatch: pytest.MonkeyPatch,
    error: Exception,
    kind: ErrorKind,
    step: Step,
    event: str,
) -> None:
    tries = fail_send(monkeypatch, event, error)
    if step == "role":
        stub(monkeypatch, {"sts": lambda s: s.add_response("get_caller_identity", caller_answer())})
    config = assume_chain() if step == "credentials" else process_config("ok", "3600")
    assert _error(run(config)) == (step, kind)
    # D15: three attempts in the standard retry mode, then the error.
    assert len(tries) == 3


# --- impl-rv Z1.2.4c r1, 4a: the SSO token fails while a later step refreshes ------------------


def _rejected_token() -> Exception:
    """UnauthorizedSSOTokenError as botocore raises it, in the except of a ClientError."""
    try:
        raise botocore.exceptions.ClientError(
            {"Error": {"Code": "UnauthorizedException", "Message": "x"}}, "GetRoleCredentials"
        )
    except botocore.exceptions.ClientError:
        try:
            raise botocore.exceptions.UnauthorizedSSOTokenError() from None
        except botocore.exceptions.UnauthorizedSSOTokenError as error:
            return error


class _RefreshFails:
    """A session whose clients fail as botocore does when it refreshes the credentials."""

    def __init__(self, error: Exception) -> None:
        self._error = error

    def create_client(self, *args: Any, **kwargs: Any) -> Any:
        raise self._error


@pytest.mark.parametrize(
    ("error", "kind"),
    [
        (botocore.exceptions.SSOTokenLoadError(error_msg="x"), "sso-token-missing"),
        (botocore.exceptions.UnauthorizedSSOTokenError(), "sso-token-missing"),
        (_rejected_token(), "sso-token-rejected"),
    ],
)
@pytest.mark.parametrize("later", ["caller", "role"])
def test_an_sso_token_failure_in_a_later_step_is_the_credentials_step(
    error: Exception, kind: str, later: str
) -> None:
    # The pair (credentials, sso-token-*) says "aws sso login"; (caller, sso-token-*) would be
    # outside the table (GUARD-WORKER-001, "report it").
    session = _RefreshFails(error)
    with pytest.raises(StepError) as raised:
        if later == "caller":
            caller_step(session, REGION)
        else:
            role_step(session, REGION, "infra-plan")
    assert (raised.value.step, raised.value.kind) == ("credentials", kind)


# --- impl-rv Z1.2.4c r1, 3: the role's facts within IAM's alphabets -----------------------------


class _GetRole:
    def __init__(self, role: dict[str, Any]) -> None:
        self._role = role

    def create_client(self, *args: Any, **kwargs: Any) -> Any:
        return self

    def get_role(self, RoleName: str) -> dict[str, Any]:
        return {"Role": self._role}


@pytest.mark.parametrize(
    "change",
    [
        {"Path": "/admins\x1b[31m/"},
        {"Path": ""},
        {"Path": "admins/"},
        {"RoleName": "infra-plan\x1b[0m"},
        {"RoleName": ""},
        {"RoleId": ""},
        {"RoleId": "aroa-lower"},
    ],
)
def test_a_role_outside_iams_alphabets_is_a_service_error(change: dict[str, str]) -> None:
    role = {"Path": "/", "RoleName": "infra-plan", "RoleId": ROLE_ID, **change}
    with pytest.raises(StepError) as raised:
        role_step(_GetRole(role), REGION, "infra-plan")
    assert (raised.value.step, raised.value.kind) == ("role", "service-error")


# --- B10 on the worker: the SSO session up to GetRole -------------------------------------------


def test_an_sso_session_of_a_bootstrap_permission_set_reaches_get_role(
    run: Run, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sso_token(env)
    role = "AWSReservedSSO_AdministratorAccess_0123456789abcdef"
    path = f"/aws-reserved/sso.amazonaws.com/{REGION}/"
    stub(
        monkeypatch,
        {
            "sso": lambda s: s.add_response("get_role_credentials", sso_credentials()),
            "sts": lambda s: s.add_response("get_caller_identity", caller_answer(role)),
            "iam": lambda s: s.add_response("get_role", role_answer(role, path)),
        },
    )
    facts = run(sso_config(), mode="human-bootstrap", sets=("AdministratorAccess",))
    assert facts.error is None, facts
    assert facts.credentials is not None
    assert facts.credentials.method == "sso"
    assert facts.credentials.expiry == datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
    assert facts.caller is not None
    assert facts.caller.response_time == datetime.datetime(2026, 11, 17, 12, tzinfo=datetime.UTC)
    assert facts.role is not None
    assert (facts.role.name, facts.role.path) == (role, path)
    # botocore decodes the policy document; it reaches the parent as JSON.
    assert facts.role.trust_policy == {"Version": "2012-10-17", "Statement": []}


# --- B16 on the worker: SSO -> role_arn infra-plan, the main path of ADR-016 --------------------


def assume_role_answer() -> dict[str, Any]:
    return {
        "Credentials": {
            "AccessKeyId": "ASIAEXAMPLEPLAN00002",
            "SecretAccessKey": "fake-secret-for-tests",
            "SessionToken": "fake-token-for-tests",
            "Expiration": datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC),
        },
        "AssumedRoleUser": {
            "AssumedRoleId": f"{ROLE_ID}:jan.kowalski",
            "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/infra-plan/jan.kowalski",
        },
    }


def sso_to_infra_plan() -> IsolatedAwsConfig:
    """infra assumes infra-plan with the credentials of a permission set in infra-1 (SSO)."""
    return build(
        {
            "infra": {
                "role_arn": f"arn:aws:iam::{ACCOUNT}:role/infra-plan",
                "source_profile": "infra-1",
            },
            "infra-1": {
                "sso_session": "corp",
                "sso_account_id": ACCOUNT,
                "sso_role_name": "InfraPlanners",
            },
        },
        {"corp": {"sso_start_url": "https://corp.invalid/start", "sso_region": REGION}},
    )


def test_b16_sso_source_profile_assumes_infra_plan_up_to_get_role(
    run: Run, env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # impl-rv Z1.2.4c r1, note 1: the provider builder of the source profile keeps sso, so
    # a person of IAM Identity Center reaches infra-plan (ADR-016) without any HTTP request.
    sso_token(env)
    sts_clients: list[str] = []

    def sts(stubber: Stubber) -> None:
        # The first STS client belongs to the assume-role provider, the second to the caller
        # step; each answers its one call.
        sts_clients.append("sts")
        if len(sts_clients) == 1:
            stubber.add_response("assume_role", assume_role_answer())
        else:
            stubber.add_response("get_caller_identity", caller_answer())

    made = stub(
        monkeypatch,
        {
            "sso": lambda s: s.add_response("get_role_credentials", sso_credentials()),
            "sts": sts,
            "iam": lambda s: s.add_response("get_role", role_answer()),
        },
    )
    requests = fail_send(monkeypatch, "before-send", RuntimeError("an HTTP request"))
    facts = run(sso_to_infra_plan())
    assert facts.error is None, facts
    assert facts.credentials is not None
    assert facts.credentials.method == "assume-role"
    assert facts.credentials.access_key_prefix == "ASIA"
    assert facts.credentials.expiry == datetime.datetime(2099, 1, 1, tzinfo=datetime.UTC)
    assert facts.caller is not None
    assert (facts.caller.role_name, facts.caller.role_id_prefix) == ("infra-plan", ROLE_ID)
    assert not facts.role_skipped
    assert facts.role is not None
    assert (facts.role.name, facts.role.path, facts.role.role_id) == ("infra-plan", "/", ROLE_ID)
    # One SSO client (GetRoleCredentials of infra-1), two STS clients, one IAM client; every
    # queued answer used, no request left for HTTP.
    assert len(made) == 4
    assert len(sts_clients) == 2
    for stubber in made:
        stubber.assert_no_pending_responses()
    assert requests == []


# --- the parts of the answer (U12, F47, H6) -----------------------------------------------------


@pytest.mark.parametrize(
    ("arn", "kind", "role"),
    [
        (f"arn:aws:sts::{ACCOUNT}:assumed-role/infra-plan/jan", "assumed-role", "infra-plan"),
        (f"arn:aws-us-gov:sts::{ACCOUNT}:assumed-role/r/s", "assumed-role", "r"),
        (f"arn:aws:iam::{ACCOUNT}:root", "root", None),
        (f"arn:aws:iam::{ACCOUNT}:user/admins/jan", "user", None),
        (f"arn:aws:sts::{ACCOUNT}:federated-user/jan", "other", None),
        (f"arn:aws:sts::{ACCOUNT}:assumed-role/bad*name/s", "other", None),
        (f"arn:aws:sts::{ACCOUNT}:assumed-role/r/s/extra", "other", None),
    ],
)
def test_the_caller_without_the_session_name(arn: str, kind: str, role: str | None) -> None:
    answer = {"UserId": f"{ROLE_ID}:jan", "Account": ACCOUNT, "Arn": arn}
    caller = caller_identity(answer)
    assert (caller.kind, caller.role_name) == (kind, role)
    assert caller.role_id_prefix == (ROLE_ID if kind == "assumed-role" else None)
    assert caller.response_time is None
    assert "jan" not in caller.model_dump_json()


@pytest.mark.parametrize(
    "answer",
    [
        {"Account": ACCOUNT, "Arn": f"arn:aws:sts::{OTHER}:assumed-role/r/s"}
        for OTHER in ("111111111111",)
    ]
    + [{"Account": ACCOUNT, "Arn": "not-an-arn"}, {"Account": "x", "Arn": "arn:aws:iam::x:root"}],
)
def test_an_answer_that_does_not_parse_is_a_service_error(answer: dict[str, Any]) -> None:
    with pytest.raises(StepError) as error:
        caller_identity(answer)
    assert (error.value.step, error.value.kind) == ("caller", "service-error")


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"date": DATE}, datetime.datetime(2026, 11, 17, 12, tzinfo=datetime.UTC)),
        (
            {"date": "Tue, 17 Nov 2026 13:00:00 +0100"},
            datetime.datetime(2026, 11, 17, 12, tzinfo=datetime.UTC),
        ),
        ({}, None),
        ({"date": "yesterday"}, None),
        ({"date": "Tue, 17 Nov 2026 12:00:00 -0000"}, None),
    ],
)
def test_the_response_time_comes_only_from_the_date_header(
    headers: dict[str, str], expected: datetime.datetime | None
) -> None:
    answer = {
        "UserId": "AIDAEXAMPLE",
        "Account": ACCOUNT,
        "Arn": f"arn:aws:iam::{ACCOUNT}:user/jan",
        "ResponseMetadata": {"HTTPHeaders": headers},
    }
    assert caller_identity(answer).response_time == expected


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        ({"Version": "2012-10-17"}, {"Version": "2012-10-17"}),
        ("%7B%22Version%22%3A%222012-10-17%22%7D", {"Version": "2012-10-17"}),
        ("not json", {}),
        ("[1]", {}),
        (None, {}),
        ("[" * 100_000, {}),
    ],
)
def test_the_trust_policy_as_json(document: object, expected: dict[str, Any]) -> None:
    assert trust_policy(document) == expected


def test_an_unknown_exception_is_not_classified() -> None:
    assert classify(ValueError("x"), "caller") is None
    assert classify(RuntimeError("botocore changed"), "credentials") is None
    still = RuntimeError(
        "Credentials were refreshed, but the refreshed credentials are still expired."
    )
    assert classify(still, "credentials") == "credentials-expired"
