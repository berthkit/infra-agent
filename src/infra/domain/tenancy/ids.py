"""Identifiers, cloud account numbers and regions of client.yaml, project.yaml and spec.yaml.

Every pattern uses explicit ASCII classes, never ``\\d`` or ``\\w``: both match digits and
letters outside ASCII in Pydantic's regex engines (research Z1.2.1, F23). Error messages
never contain the input: they reach findings, and a value in a human's file may be a
secret (ADR-010; plan Z1.2.1, P7).

Identifiers and regions validate in an ``AfterValidator``, which gives a precise message.
The JSON schema gets a pattern and length limits from the same constants through
``json_schema_extra`` (ADR-045; plan Z1.3.1, D7). The schema pattern is the base form
only: ``--`` and Windows device names stay with the validator (no lookahead in schemas).
"""

import ipaddress
import re
from collections.abc import Callable
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import AfterValidator, Field, JsonValue
from pydantic.fields import FieldInfo

# --- identifiers (plan Z1.2.1, P5; plan Z1.3.1, D6) -------------------------------------

ID_PATTERN = re.compile(r"[a-z][a-z0-9-]*[a-z0-9]")
# The same pattern for the JSON schema, anchored: JSON Schema patterns are not.
ID_SCHEMA_PATTERN = "^" + ID_PATTERN.pattern + "$"
ID_MIN, ID_MAX = 2, 20
# bootstrap-<environment> must be a stage identifier too, so a stage may be as long as an
# environment plus the prefix (plan Z1.3.1, D6). Stage identifiers are not part of resource
# names (ADR-021), so the longer limit shortens no name.
BOOTSTRAP_PREFIX = "bootstrap-"
STAGE_MAX = len(BOOTSTRAP_PREFIX) + ID_MAX
# Stages whose identifier starts with this are derived by infra from project.yaml (ADR-006,
# ADR-033): bootstrap and bootstrap-<environment>. No spec.yaml may claim one, and the tags
# of a stage take no other such stage (plan Z1.3.6d, DC2): one source for both rules.
RESERVED_PREFIX = "bootstrap"
# The format's own limit, not a cloud's (plan Z1.3.1, D6, D14); the catalogue checks that
# the tags of the platform hold it (infra.domain.naming.tags, plan Z1.3.6d).
OWNER_MAX = 63
# The member of a resource name in place of the environment for resources of the project
# level, {client}-{project}-project-{component} (ADR-021 r4): no environment may take it,
# or its names would equal those of the project level (plan Z1.3.6, D7). One source for the
# reservation and for infra.domain.naming.
PROJECT_LEVEL = "project"
ENV_RESERVED = frozenset({PROJECT_LEVEL})
# Device names that Windows reserves for any file or directory name, also with an
# extension (research F42). Identifiers are ASCII, so the superscript forms cannot occur.
WINDOWS_RESERVED = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{n}" for n in range(1, 10)}
    | {f"lpt{n}" for n in range(1, 10)}
)


def id_problem(value: str, low: int = ID_MIN, high: int = ID_MAX) -> str | None:
    """Why ``value`` is not an identifier of ``low`` to ``high`` characters, or None.

    The reason never repeats the value.
    """
    if not low <= len(value) <= high:
        return f"must have {low} to {high} characters"
    if not ID_PATTERN.fullmatch(value):
        return (
            "must use lowercase ASCII letters, digits and '-', start with a letter "
            "and not end with '-'"
        )
    if "--" in value:
        return "must not contain '--'"
    if value in WINDOWS_RESERVED:
        return "is a device name that Windows reserves for files and directories"
    return None


def env_problem(value: str) -> str | None:
    """Why ``value`` is not an environment identifier, or None: an identifier that is not
    reserved (plan Z1.3.6, D7). The reason never repeats the value."""
    problem = id_problem(value)
    if problem is None and value in ENV_RESERVED:
        return (
            "is reserved for the resources of the project level (ADR-021); choose another "
            "name for the environment"
        )
    return problem


def stage_pair_problem(environment: object, stage: str) -> str | None:
    """Why the stage does not belong to the environment, or None (plan Z1.3.6d, DC2): one
    rule for the tags of a stage and the key of its state (plan Z1.5.3c, D7).

    ``bootstrap`` belongs to ``PROJECT_LEVEL``, ``bootstrap-<environment>`` to that
    environment, no other stage starts with ``RESERVED_PREFIX``, and any other stage takes
    an environment of ``env_problem``. The reason never repeats a value."""
    if not isinstance(environment, str):
        return "the environment must be an identifier"
    if stage == RESERVED_PREFIX:
        if environment != PROJECT_LEVEL:
            return "the stage bootstrap belongs to the project level only"
        return None
    if stage.startswith(BOOTSTRAP_PREFIX):
        if stage != BOOTSTRAP_PREFIX + environment or env_problem(environment) is not None:
            return "a stage bootstrap-<environment> belongs to that environment only"
        return None
    if stage.startswith(RESERVED_PREFIX):
        return "a stage starting with 'bootstrap' is bootstrap or bootstrap-<environment> only"
    if env_problem(environment) is not None:
        return "the environment must be an identifier of an environment"
    return None


def is_id(value: object) -> bool:
    return isinstance(value, str) and id_problem(value) is None


def _id_check(low: int, high: int) -> Callable[[str], str]:
    def check(value: str) -> str:
        problem = id_problem(value, low, high)
        if problem is not None:
            raise ValueError(problem)
        return value

    return check


def _id_schema(low: int, high: int) -> FieldInfo:
    extra: dict[str, JsonValue] = {
        "pattern": ID_SCHEMA_PATTERN,
        "minLength": low,
        "maxLength": high,
    }
    info: FieldInfo = Field(json_schema_extra=extra)
    return info


def _env_check(value: str) -> str:
    problem = env_problem(value)
    if problem is not None:
        raise ValueError(problem)
    return value


Identifier = Annotated[str, AfterValidator(_id_check(ID_MIN, ID_MAX)), _id_schema(ID_MIN, ID_MAX)]
ClientId = Identifier
ProjectId = Identifier
AgencyId = Identifier
# The reservation stays with the validator and the description, like '--' (decision 6 of
# 2026-11-26): the schema keeps the base form, without "not".
EnvId = Annotated[
    str,
    AfterValidator(_env_check),
    Field(
        description=(
            "Identifier of an environment; 'project' is reserved for the resources of the "
            "project level."
        ),
        json_schema_extra={"pattern": ID_SCHEMA_PATTERN, "minLength": ID_MIN, "maxLength": ID_MAX},
    ),
]
StageId = Annotated[
    str, AfterValidator(_id_check(ID_MIN, STAGE_MAX)), _id_schema(ID_MIN, STAGE_MAX)
]
OwnerId = Annotated[
    str, AfterValidator(_id_check(ID_MIN, OWNER_MAX)), _id_schema(ID_MIN, OWNER_MAX)
]

# --- cloud account numbers -------------------------------------------------------------

# 12 digits, may start with 0 (research F24); always a string in YAML.
AwsAccountId = Annotated[str, Field(pattern=r"^[0-9]{12}$")]
# GCP, Azure and Cloudflare identifiers left with those platforms (ADR-027; plan Z1.2.8a,
# D7); git history of Z1.2.8a keeps them for their return.

# --- regions ---------------------------------------------------------------------------

# regionRegex of every partition in botocore's partitions.json (commit a6d782aa7e46,
# 2026-11-06, read 2026-11-13; research F25), with \w and \d replaced by ASCII classes.
AWS_PARTITIONS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws", re.compile(r"(us|eu|ap|sa|ca|me|af|il|mx)-[a-z0-9]+-[0-9]+")),
    ("aws-cn", re.compile(r"cn-[a-z0-9]+-[0-9]+")),
    ("aws-eusc", re.compile(r"eusc-(de)-[a-z0-9]+-[0-9]+")),
    ("aws-iso", re.compile(r"us-iso-[a-z0-9]+-[0-9]+")),
    ("aws-iso-b", re.compile(r"us-isob-[a-z0-9]+-[0-9]+")),
    ("aws-iso-e", re.compile(r"eu-isoe-[a-z0-9]+-[0-9]+")),
    ("aws-iso-f", re.compile(r"us-isof-[a-z0-9]+-[0-9]+")),
    ("aws-us-gov", re.compile(r"us-gov-[a-z0-9]+-[0-9]+")),
)


def aws_partition(region: str) -> str | None:
    """The partition of an AWS region, or None. More specific partitions win: ``us-gov-…``
    also matches the ``aws`` pattern."""
    matches = [name for name, pattern in AWS_PARTITIONS if pattern.fullmatch(region)]
    if not matches:
        return None
    specific = [name for name in matches if name != "aws"]
    return specific[0] if specific else "aws"


def _check_aws_region(value: str) -> str:
    if aws_partition(value) is None:
        msg = "is not an AWS region of a known partition (e.g. eu-central-1)"
        raise ValueError(msg)
    return value


# Every partition's pattern in one, for the JSON schema; aws_partition() stays the check.
AWS_REGION_SCHEMA_PATTERN = (
    "^(?:" + "|".join(pattern.pattern for _, pattern in AWS_PARTITIONS) + ")$"
)
AwsRegion = Annotated[
    str,
    AfterValidator(_check_aws_region),
    Field(json_schema_extra={"pattern": AWS_REGION_SCHEMA_PATTERN}),
]

# --- AWS names -------------------------------------------------------------------------

# CreatePermissionSet, Name: 1-32 characters of [\w+=,.@-] (AWS API reference, read
# 2026-11-13). The AWS pattern's \w is taken as ASCII.
PermissionSetName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_+=,.@-]{1,32}$")]
_ROLE_NAME = re.compile(r"[A-Za-z0-9_+=,.@-]{1,64}")
_PATH_SEGMENT = re.compile(r"[A-Za-z0-9_+=,.@-]+")
_MAX_PATH = 512


def _check_role(value: str) -> str:
    # CreateRole: RoleName 1-64 characters of [\w+=,.@-]; Path up to 512 characters of
    # printable ASCII between slashes (AWS API reference, read 2026-11-13). Path segments
    # here use the RoleName characters only: '*' or '?' in a path would act as a
    # wildcard where the path reaches a policy.
    *path, name = value.split("/")
    if not _ROLE_NAME.fullmatch(name):
        msg = "role name must have 1 to 64 characters of A-Z a-z 0-9 _ + = , . @ -"
        raise ValueError(msg)
    if not all(_PATH_SEGMENT.fullmatch(segment) for segment in path):
        msg = "role path segments must use A-Z a-z 0-9 _ + = , . @ - and no empty segment"
        raise ValueError(msg)
    if len("/" + "/".join(path) + "/") > _MAX_PATH:
        msg = f"role path must have at most {_MAX_PATH} characters"
        raise ValueError(msg)
    return value


IamRoleName = Annotated[str, AfterValidator(_check_role)]


def matches_permission_set(role_name: str, permission_set: str) -> bool:
    """Whether an IAM role name is the role of ``permission_set`` (plan Z1.2.1, P4).

    The role is ``AWSReservedSSO_<permission set>_<suffix>`` (research F27). The suffix is
    assumed to have no ``_`` (plan P4; not confirmed by an AWS source on
    2026-11-13), so ``Infra`` does not match the role of ``Infra_Admin``. ``fullmatch``
    rejects a trailing newline, which ``$`` would let through.
    """
    pattern = "AWSReservedSSO_" + re.escape(permission_set) + "_[A-Za-z0-9]+"
    return re.fullmatch(pattern, role_name) is not None


# --- AWS access portal -------------------------------------------------------------------

# Forms in the AWS documentation (read 2026-11-13): https://<subdomain>.awsapps.com/start
# (also d-<id>.awsapps.com/start) and the dual-stack https://<instance>.portal.<region>.app.aws
# without a path.
_AWSAPPS_HOST = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.awsapps\.com")
_DUAL_STACK_HOST = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.portal\.([a-z0-9-]+)\.app\.aws")
_PORTAL_PATHS = frozenset({"", "/", "/start", "/start/"})


def _portal_host(host: str) -> bool:
    """Only the two documented hosts (implementation review r1); others can be added later
    as a compatible change."""
    if _AWSAPPS_HOST.fullmatch(host):
        return True
    dual = _DUAL_STACK_HOST.fullmatch(host)
    return dual is not None and aws_partition(dual.group(2)) is not None


def _check_start_url(value: str) -> str:
    # Printable ASCII only: urlsplit drops tabs and newlines before parsing, yet the model
    # keeps the original value (review r2, 1). infra never writes ~/.aws/config: the
    # operator pastes the value (plan Z1.2.2, D9; audit 2026-11-14, D2).
    if not all(" " < char <= "~" for char in value):
        msg = "must contain only printable ASCII characters, without spaces"
        raise ValueError(msg)
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        msg = "is not a valid URL"
        raise ValueError(msg) from None
    if parts.scheme != "https":
        msg = "must use https"
        raise ValueError(msg)
    if parts.username is not None or parts.password is not None or port is not None:
        msg = "must not contain a user, password or port"
        raise ValueError(msg)
    if not _portal_host(parts.hostname or ""):
        msg = (
            "host must be <subdomain>.awsapps.com or <instance>.portal.<region>.app.aws, "
            "the AWS access portal"
        )
        raise ValueError(msg)
    if parts.query or parts.fragment or "?" in value or "#" in value:
        msg = "must not contain a query or fragment"
        raise ValueError(msg)
    if parts.path not in _PORTAL_PATHS:
        msg = "path must be empty or /start"
        raise ValueError(msg)
    return value


StartUrl = Annotated[str, AfterValidator(_check_start_url)]

# --- the EU provider: Scaleway (plan Z1.2.8b, D6-D8) ---------------------------------------

# A UUID as the Scaleway API writes it: lowercase, 8-4-4-4-12, never converted (D7). The
# same pattern is the schema's.
UUID_PATTERN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _check_uuid(value: str) -> str:
    if not UUID_PATTERN.fullmatch(value):
        msg = "must be a UUID in canonical form: 8-4-4-4-12 lowercase hexadecimal digits"
        raise ValueError(msg)
    return value


Uuid = Annotated[
    str,
    AfterValidator(_check_uuid),
    Field(json_schema_extra={"pattern": "^" + UUID_PATTERN.pattern + "$"}),
]

# The region pattern of the Scaleway SDK (research F15); which regions the platform has is
# the catalogue's to say (D8).
SCALEWAY_REGION_PATTERN = re.compile(r"[a-z]{2}-[a-z]{3,7}")


def _check_scaleway_region(value: str) -> str:
    if not SCALEWAY_REGION_PATTERN.fullmatch(value):
        msg = "is not a Scaleway region (e.g. fr-par)"
        raise ValueError(msg)
    return value


ScalewayRegion = Annotated[
    str,
    AfterValidator(_check_scaleway_region),
    Field(json_schema_extra={"pattern": "^" + SCALEWAY_REGION_PATTERN.pattern + "$"}),
]

# A network in canonical form (D6, W1): what str(ip_network(value)) gives back, with a
# prefix above 0. Dots only in IPv4: an IPv6 network written with dots (mapped, NAT64) is
# refused whatever its canonical form, which depends on the version of Python. One fixed
# message: the value never reaches it, nor the text of ipaddress's error.
_CIDR_CHARS = frozenset("0123456789abcdef:./")
_CIDR_MESSAGE = (
    "must be an IPv4 or IPv6 network in canonical form with a prefix above 0, "
    "e.g. 203.0.113.0/24 or 2001:db8::/48"
)


def _check_cidr(value: str) -> str:
    if not value or not set(value) <= _CIDR_CHARS or (":" in value and "." in value):
        raise ValueError(_CIDR_MESSAGE)
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        raise ValueError(_CIDR_MESSAGE) from None
    if str(network) != value or network.prefixlen == 0:
        raise ValueError(_CIDR_MESSAGE)
    return value


SourceCidr = Annotated[
    str,
    AfterValidator(_check_cidr),
    Field(
        description=(
            "An IPv4 or IPv6 network in canonical form, e.g. 203.0.113.0/24; the check is "
            "syntactic only."
        ),
        json_schema_extra={"pattern": "^[0-9a-f:./]+$"},
    ),
]

# --- e-mail recipients of notifications (plan Z1.3.7, D2; ADR-045) ------------------------

# Lowercase ASCII only, so the allowed list compares byte for byte (D3) and no character
# that matters to HCL or a shell ('"', '\', '$', '{', '}', spaces) reaches the inputs of a
# plan (ADR-045). The local part starts with a letter or digit and has single dots between
# runs of [a-z0-9_+-]; a domain has two labels or more, the last of letters or an IDN
# label (xn--). No lookahead, so the schema takes the same pattern; the limits of the
# parts (64, 253) stay with the validator (review r1, condition 4).
_EMAIL_LOCAL = r"[a-z0-9][a-z0-9_+-]*(?:\.[a-z0-9_+-]+)*"
_EMAIL_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_EMAIL_TLD = r"(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)"
EMAIL_DOMAIN_PATTERN = re.compile(rf"(?:{_EMAIL_LABEL}\.)+{_EMAIL_TLD}")
EMAIL_ADDRESS_PATTERN = re.compile(rf"{_EMAIL_LOCAL}@{EMAIL_DOMAIN_PATTERN.pattern}")
EMAIL_LOCAL_MAX, EMAIL_DOMAIN_MAX, EMAIL_ADDRESS_MAX = 64, 253, 254
_EMAIL_FORM = (
    "lowercase ASCII letters, digits, '.', '_', '+' and '-' before '@', a domain of two "
    "labels or more, an internationalised domain written as xn--"
)
_DOMAIN_MESSAGE = (
    f"must be a domain of at most {EMAIL_DOMAIN_MAX} characters: lowercase ASCII letters, "
    "digits and '-', two labels or more, an internationalised domain written as xn--"
)
_ADDRESS_MESSAGE = (
    f"must be an e-mail address of at most {EMAIL_ADDRESS_MAX} characters, at most "
    f"{EMAIL_LOCAL_MAX} before '@': {_EMAIL_FORM}"
)


def _check_email_domain(value: str) -> str:
    if len(value) > EMAIL_DOMAIN_MAX or not EMAIL_DOMAIN_PATTERN.fullmatch(value):
        raise ValueError(_DOMAIN_MESSAGE)
    return value


def _check_email_address(value: str) -> str:
    local, _, domain = value.partition("@")
    if (
        len(value) > EMAIL_ADDRESS_MAX
        or len(local) > EMAIL_LOCAL_MAX
        or len(domain) > EMAIL_DOMAIN_MAX
        or not EMAIL_ADDRESS_PATTERN.fullmatch(value)
    ):
        raise ValueError(_ADDRESS_MESSAGE)
    return value


EmailDomain = Annotated[
    str,
    AfterValidator(_check_email_domain),
    Field(
        description=(
            "A domain of e-mail addresses, compared exactly: no subdomains. Lowercase ASCII; "
            "an internationalised domain is written as xn--."
        ),
        json_schema_extra={
            "pattern": "^" + EMAIL_DOMAIN_PATTERN.pattern + "$",
            "maxLength": EMAIL_DOMAIN_MAX,
        },
    ),
]
EmailAddress = Annotated[
    str,
    AfterValidator(_check_email_address),
    Field(
        description=(
            "An e-mail address in lowercase ASCII; an internationalised domain is written as "
            f"xn--. The validator also holds the part before '@' to {EMAIL_LOCAL_MAX} "
            f"characters and the domain to {EMAIL_DOMAIN_MAX}."
        ),
        json_schema_extra={
            "pattern": "^" + EMAIL_ADDRESS_PATTERN.pattern + "$",
            "maxLength": EMAIL_ADDRESS_MAX,
        },
    ),
]
