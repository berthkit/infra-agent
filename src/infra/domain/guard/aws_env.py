"""The AWS stage of a call and the rules on infra's own environment (plan Z1.2.4, D2, D4).

With the isolated configuration (variant A, H8) no variable from this list reaches botocore
or tofu: both get the allow-listed ``AWS_STAGE_ENV`` only. The rules here are checks of
intent: a person with ``AWS_ACCESS_KEY_ID`` set expects another identity, and one with a
proxy or an own CA gets an approval code (H3) instead of an unexplained network error.
Messages name variables, never their values; names are compared as in ``env_names``.

``GUARD-TLS-001`` and ``GUARD-TLS-002`` come from ``env_findings`` only, at most once each:
an AWS stage uses ``AWS_TLS``, and a Scaleway stage passes the sum of these lists and A2b's
(``scw_env.SCW_TLS``, with ``ALL_PROXY``) to the offline phase of its backend account
(plan Z1.2.5j, J2, W-R3).
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath, PureWindowsPath
from typing import Final

from infra.domain.context import BOOTSTRAP, PROFILE_CONFLICT, Context
from infra.domain.guard.env_names import listed as _names
from infra.domain.guard.env_names import present as _present
from infra.domain.guard.env_names import value as _value
from infra.domain.guard.env_names import with_prefix as _with_prefix
from infra.domain.results import Finding, Location, Severity
from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.ids import aws_partition

SOURCE: Final = "guard"
CONTEXT: Final = "GUARD-CONTEXT-001"
ENV_CREDENTIALS: Final = "GUARD-ENV-001"
ENV_HOME: Final = "GUARD-ENV-003"
REGION_VARIABLE: Final = "GUARD-REGION-002"
ENDPOINT: Final = "GUARD-ENDPOINT-001"
TLS_TRUST: Final = "GUARD-TLS-001"
TLS_PROXY: Final = "GUARD-TLS-002"
PROFILE_MISSING: Final = "GUARD-PROFILE-001"

# Variables that would give botocore or the Go SDK another identity than the profile (D2).
CREDENTIAL_VARIABLES: Final = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_CREDENTIAL_EXPIRATION",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CREDENTIAL_FILE",
    "BOTO_CONFIG",
)
CREDENTIAL_PREFIXES: Final = ("AWS_CONTAINER_AUTHORIZATION_TOKEN",)
ENDPOINT_PREFIXES: Final = ("AWS_ENDPOINT_URL",)
TRUST_VARIABLES: Final = (
    "AWS_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
)
# What Go's http.ProxyFromEnvironment reads (R4); ALL_PROXY and the system proxy reach
# neither tofu nor the guard (proxies={} in the subprocess), so they give no finding (N5).
PROXY_VARIABLES: Final = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
)
REGION_VARIABLES: Final = ("AWS_REGION", "AWS_DEFAULT_REGION")


@dataclass(frozen=True)
class TlsVariables:
    """The names behind ``GUARD-TLS-001`` (trust) and ``GUARD-TLS-002`` (proxy) of a stage."""

    trust: tuple[str, ...]
    proxy: tuple[str, ...]


AWS_TLS: Final = TlsVariables(TRUST_VARIABLES, PROXY_VARIABLES)


@dataclass(frozen=True)
class AwsStage:
    """The AWS account, region and partition of the stage of this call (D5, U4)."""

    account: str
    region: str
    partition: str


def _finding(severity: Severity, code: str, message: str, field: str | None = None) -> Finding:
    location = None if field is None else Location(field=field)
    return Finding(source=SOURCE, severity=severity, code=code, message=message, location=location)


def context_finding() -> Finding:
    """No stage for a cloud command (the same message since Z1.2.4)."""
    message = (
        "This command works on an AWS stage: run it in the directory of an environment"
        " with an aws block or of the project's bootstrap stage, or give --project and --env."
    )
    return _finding("error", CONTEXT, message)


def backend_stage(tenancy: Tenancy) -> AwsStage | Finding:
    """The backend account of the project (ADR-023), the AWS identity of a Scaleway stage
    (plan Z1.2.5a, D1, W-R18); only ``ScalewayAccountGuard`` asks for it."""
    backend = tenancy.project.backend
    partition = aws_partition(backend.region)
    if partition is None:
        return context_finding()
    return AwsStage(account=backend.account, region=backend.region, partition=partition)


def stage_of(context: Context, tenancy: Tenancy | None) -> AwsStage | Finding:
    """The AWS stage from the context and project.yaml, never from a string (U4, N6)."""
    account: str | None = None
    region: str | None = None
    if tenancy is not None and context.project is not None:
        project = tenancy.project
        if context.environment is not None:
            environment = project.environments.get(context.environment)
            if environment is not None and environment.aws is not None:
                account, region = environment.aws.account, environment.aws.region
        elif context.stage == BOOTSTRAP:
            account, region = project.backend.account, project.backend.region
    partition = None if region is None else aws_partition(region)
    if account is None or region is None or partition is None:
        return context_finding()
    return AwsStage(account=account, region=region, partition=partition)


def _home_finding(environ: Mapping[str, str], windows: bool) -> Finding | None:
    name = "USERPROFILE" if windows else "HOME"
    value = _value(environ, name, windows)
    absolute = bool(value) and (
        PureWindowsPath(value or "").is_absolute()
        if windows
        else PurePosixPath(value or "").is_absolute()
    )
    if absolute:
        return None
    message = (
        f"{name} is missing, empty or not an absolute path; the AWS SDKs find the SSO token"
        f" cache through it. Set {name} to your home directory."
    )
    return _finding("error", ENV_HOME, message, name)


def env_findings(
    environ: Mapping[str, str],
    context: Context,
    stage: AwsStage,
    windows: bool,
    *,
    tls: TlsVariables = AWS_TLS,
) -> list[Finding]:
    """Every rule on infra's own environment at once (D2, D4, D14 pkt 1); ``tls`` are the
    names of the two TLS findings, AWS's own unless a Scaleway stage gives its sum (J2)."""
    found: list[Finding] = []
    if context.aws_profile is None:
        message = (
            "No AWS profile is chosen: give --aws-profile or set AWS_PROFILE to the profile"
            " the tool should use."
        )
        found.append(_finding("error", PROFILE_MISSING, message, "--aws-profile"))
    credentials = sorted(
        {
            *_present(environ, CREDENTIAL_VARIABLES, windows),
            *_with_prefix(environ, CREDENTIAL_PREFIXES, windows),
        }
    )
    if credentials:
        message = (
            "Credential variables are set and would stand for another identity than the"
            f" profile: {_names(credentials)}. Unset them and use a profile"
            " (--aws-profile)."
        )
        found.append(_finding("blocked", ENV_CREDENTIALS, message))
    home = _home_finding(environ, windows)
    if home is not None:
        found.append(home)
    default = _value(environ, "AWS_DEFAULT_PROFILE", windows)
    chosen = None if context.aws_profile is None else context.aws_profile.name
    if default is not None and default != chosen:
        message = (
            "AWS_DEFAULT_PROFILE is set and differs from the chosen AWS profile; botocore and"
            " OpenTofu would use different profiles. Unset AWS_DEFAULT_PROFILE or give it the"
            " same value."
        )
        found.append(_finding("blocked", PROFILE_CONFLICT, message, "AWS_DEFAULT_PROFILE"))
    for name in REGION_VARIABLES:
        value = _value(environ, name, windows)
        if value and value != stage.region:
            message = (
                f"{name} differs from the stage's region; the tool ignores it and takes the"
                " region from project.yaml."
            )
            found.append(_finding("warning", REGION_VARIABLE, message, name))
    endpoints = _with_prefix(environ, ENDPOINT_PREFIXES, windows)
    if endpoints:
        message = (
            f"Endpoint redirections are set: {_names(endpoints)}. Unset them; the tool"
            " talks to the AWS endpoints only."
        )
        found.append(_finding("blocked", ENDPOINT, message))
    found.extend(tls_findings(environ, windows, tls.trust, tls.proxy))
    return found


def tls_findings(
    environ: Mapping[str, str],
    windows: bool,
    trust_variables: Iterable[str],
    proxy_variables: Iterable[str],
) -> list[Finding]:
    """``GUARD-TLS-001`` and ``GUARD-TLS-002``, each at most once, for the given names."""
    found: list[Finding] = []
    trust = [name for name in _present(environ, trust_variables, windows) if environ[name]]
    if trust:
        message = (
            f"A source of TLS trust is set: {_names(trust)}. Until approvals exist"
            " (ADR-043) unset it; later it needs an approval bound to its value."
        )
        found.append(_finding("approval_required", TLS_TRUST, message))
    proxies = [name for name in _present(environ, proxy_variables, windows) if environ[name]]
    if proxies:
        message = (
            f"A proxy is set: {_names(proxies)}. Until approvals exist (ADR-043) unset it;"
            " later it needs an approval bound to its value."
        )
        found.append(_finding("approval_required", TLS_PROXY, message))
    return found
