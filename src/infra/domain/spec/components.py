"""Components of a stage: network, postgres and bucket (plan Z1.3.2, D1-D7).

One union for every platform: a field means the same on AWS and at the EU provider, and the
EU provider's variant of ``spec`` takes the same ``Components`` (invariant 6).
Differences of what a platform supports belong to the catalogue (``src/infra/catalog/``,
plan Z1.3.4, ADR-038), checked by ``platform.py``.

No field has a default (plan Z1.3.2, D3): every field of a component is about security or
cost, so a file states each one, and "none" is an explicit ``null`` where a field allows
it. Numbers and booleans are strict: ``"14"``, ``14.0`` and ``true`` are not 14, and
``"true"`` and ``1`` are not true. Encryption, blocked public access, deletion protection,
TLS only and flow logs are always on in the modules and are not fields (D7).

Limits that are the format's own (``storageGb``, ``lifecycle``) are wide on purpose: a
platform's narrower limits come from the catalogue (plan Z1.3.4), because narrowing the format
later is an incompatible change and widening it a compatible one. Messages never repeat
the value (ADR-010).
"""

import ipaddress
import re
from typing import Annotated, Literal

from pydantic import AfterValidator, Field, StrictBool, StrictInt

from infra.domain.catalog.sizes import SIZES
from infra.domain.spec.base import _SpecModel
from infra.domain.spec.refs import Ref
from infra.domain.tenancy.ids import Identifier

# The identifier of a component in its stage: it names the module (module.<name>, ADR-045)
# and the resources ({client}-{project}-{environment}-{name}, ADR-021), so it has the rules
# and the 2-20 characters of the other identifiers (plan Z1.3.2, D2).
ComponentId = Identifier

# --- network.cidr (plan Z1.3.2, D4; decision 1 of 2026-11-25) ---------------------------

# /20 is the largest Private Network at Scaleway (research F24); /24 leaves AWS room for
# 4-6 subnets of vpc-baseline (review r1, the size of an AWS subnet). Widening the range
# below /24 after the module's design (Z1.4.4) is a compatible change.
CIDR_PREFIX_MIN, CIDR_PREFIX_MAX = 20, 24
PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(block) for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
# ASCII digits without leading zeros and any prefix: the form, checked before the rules.
_CIDR_FORM = re.compile(rf"{_OCTET}\.{_OCTET}\.{_OCTET}\.{_OCTET}/(?:3[0-2]|[12][0-9]|[0-9])")
_PREFIXES = "|".join(str(p) for p in range(CIDR_PREFIX_MIN, CIDR_PREFIX_MAX + 1))
# The schema pattern takes RFC 1918 and the prefixes too; the bits after the prefix stay
# with the validator.
CIDR_SCHEMA_PATTERN = (
    rf"^(?:10\.{_OCTET}\.{_OCTET}\.{_OCTET}"
    rf"|172\.(?:1[6-9]|2[0-9]|3[01])\.{_OCTET}\.{_OCTET}"
    rf"|192\.168\.{_OCTET}\.{_OCTET})/(?:{_PREFIXES})$"
)
CIDR_FORM = (
    "must be an IPv4 network in CIDR form, with ASCII digits and no leading zeros, e.g. 10.0.0.0/20"
)
CIDR_PREFIX = f"must have a prefix from /{CIDR_PREFIX_MIN} to /{CIDR_PREFIX_MAX}"
CIDR_PRIVATE = (
    "must be a private network of RFC 1918: within 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16"
)
CIDR_HOST_BITS = "must be the first address of the network: the bits after the prefix must be zero"


def _check_cidr(value: str) -> str:
    # The messages are fixed: ipaddress puts the input into its own (plan Z1.3.2, P4).
    if not _CIDR_FORM.fullmatch(value):
        raise ValueError(CIDR_FORM)
    try:
        network = ipaddress.IPv4Network(value, strict=False)
        address = ipaddress.IPv4Address(value.partition("/")[0])
    except ValueError:
        raise ValueError(CIDR_FORM) from None
    if not CIDR_PREFIX_MIN <= network.prefixlen <= CIDR_PREFIX_MAX:
        raise ValueError(CIDR_PREFIX)
    if not any(network.subnet_of(block) for block in PRIVATE_NETWORKS):
        raise ValueError(CIDR_PRIVATE)
    if address != network.network_address:
        raise ValueError(CIDR_HOST_BITS)
    return value


Ipv4PrivateCidr = Annotated[
    str,
    AfterValidator(_check_cidr),
    Field(json_schema_extra={"pattern": CIDR_SCHEMA_PATTERN}),
]

# --- postgres -----------------------------------------------------------------------------

# A major version as text: AWS takes the prefix "16", Scaleway "PostgreSQL-16" (research
# F16, F17); the versions of each platform come from the catalogue (Z1.3.4).
_MAJOR = re.compile(r"[1-9][0-9]")
MAJOR_SCHEMA_PATTERN = "^" + _MAJOR.pattern + "$"
MAJOR_FORMAT = 'must be a major version of two digits, in quotes, e.g. "16"'


def _check_major(value: str) -> str:
    if not _MAJOR.fullmatch(value):
        raise ValueError(MAJOR_FORMAT)
    return value


PostgresMajor = Annotated[
    str, AfterValidator(_check_major), Field(json_schema_extra={"pattern": MAJOR_SCHEMA_PATTERN})
]

# The compute size: its neutral meaning is SIZES, and the node class of each platform comes
# from the catalogue (plan Z1.3.4, D7). A test ties Size to SIZES.
Size = Literal["small", "medium", "large"]
_SIZE = (
    "Compute size: "
    + ", ".join(
        f"'{name}' {size.vcpu} vCPU and at least {size.memory_gb} GB of memory"
        for name, size in SIZES.items()
    )
    + ", each without CPU credits; the node class of each platform comes from the catalogue."
)

# The format's own limits of the disk (plan Z1.3.2, D5; decision 2 of 2026-11-25): a
# multiple of 5, which Scaleway needs for volumes other than lssd (research F16) and AWS
# takes as any number of GiB; each platform's limits come from the catalogue (Z1.3.4).
STORAGE_GB_MIN, STORAGE_GB_MAX, STORAGE_GB_STEP = 5, 100_000, 5
# 35 days is the most AWS keeps automated backups (research F17); 0 would turn them off.
RETENTION_MIN, RETENTION_MAX = 1, 35
# The least retention in an environment with production: true (SPEC-BACKUP-001, plan
# Z1.3.5, D6): the default backupRetentionMinimum of AWS Security Hub RDS.11, read
# 2026-11-25 (https://docs.aws.amazon.com/securityhub/latest/userguide/rds-controls.html).
# The same threshold on every platform: a rule of the format, not of the catalogue.
PRODUCTION_RETENTION_MIN = 7

StorageGb = Annotated[
    StrictInt, Field(ge=STORAGE_GB_MIN, le=STORAGE_GB_MAX, multiple_of=STORAGE_GB_STEP)
]
RetentionDays = Annotated[StrictInt, Field(ge=RETENTION_MIN, le=RETENTION_MAX)]

# --- bucket ------------------------------------------------------------------------------

# The format's own limits of expiry: one day to a hundred years; null is no expiry.
EXPIRE_MIN, EXPIRE_MAX = 1, 36_500
ExpireDays = Annotated[StrictInt, Field(ge=EXPIRE_MIN, le=EXPIRE_MAX)]


# --- models ------------------------------------------------------------------------------

_NAME = (
    "Identifier of the component within the stage; it names the module and the resources, "
    "so it never changes after the first apply."
)


class Network(_SpecModel):
    """A private network of the stage: one block of addresses and its way out."""

    type: Literal["network"]
    name: ComponentId = Field(description=_NAME)
    cidr: Ipv4PrivateCidr = Field(
        description=(
            "Private IPv4 block (RFC 1918) of the network, its first address, with a prefix "
            f"from /{CIDR_PREFIX_MIN} to /{CIDR_PREFIX_MAX}; never changes after the first "
            "apply (the platforms replace the network)."
        )
    )
    egress: Literal["nat", "none"] = Field(
        description=(
            "'nat': private resources reach the internet through a gateway with a fixed "
            "hourly cost and, depending on the platform, a charge for data; 'none': no way "
            "out to the internet."
        )
    )


class PostgresBackup(_SpecModel):
    retention_days: RetentionDays = Field(
        alias="retentionDays",
        description=(
            f"Days the platform keeps automated backups, {RETENTION_MIN} to {RETENTION_MAX}."
        ),
    )


class Postgres(_SpecModel):
    """A managed PostgreSQL database, always encrypted and protected from deletion."""

    type: Literal["postgres"]
    name: ComponentId = Field(description=_NAME)
    # Always bound to a private network, with no variant "without a network": the EU
    # provider's database gets a public endpoint without one (plan Z1.3.3, D2; decision 2).
    network: Ref = Field(
        description=(
            "The private network of the database: the output privateNetwork of a network "
            'component of this stage or of a stage in dependsOn, e.g. {ref: "stage.net.main.'
            'privateNetwork"} or {ref: "component.main.privateNetwork"}. The database has no '
            "public endpoint."
        )
    )
    version: PostgresMajor = Field(
        description=(
            'Major version of PostgreSQL as text, e.g. "16"; the versions of each platform '
            "come from the catalogue."
        )
    )
    size: Size = Field(description=_SIZE)
    storage_gb: StorageGb = Field(
        alias="storageGb",
        description=(
            f"Allocated disk of at least this many GB, a multiple of {STORAGE_GB_STEP}; the "
            "limits of each platform come from the catalogue."
        ),
    )
    high_availability: StrictBool = Field(
        alias="highAvailability",
        description="A standby with automatic failover, managed by the platform.",
    )
    backup: PostgresBackup


class BucketLifecycle(_SpecModel):
    expire_after_days: ExpireDays | None = Field(
        alias="expireAfterDays",
        description=(
            "Days after which current objects are deleted; null: they never expire. Adding or "
            "shortening it deletes data."
        ),
    )
    noncurrent_expire_after_days: ExpireDays | None = Field(
        alias="noncurrentExpireAfterDays",
        description=(
            "Days after which previous versions of objects are deleted; null: they never expire."
        ),
    )


class Bucket(_SpecModel):
    """An object storage bucket; always private, encrypted and reached over TLS only."""

    type: Literal["bucket"]
    name: ComponentId = Field(description=_NAME)
    versioning: StrictBool = Field(
        description=(
            "Keep previous versions of objects. Once on, it can only be suspended, never "
            "turned off again."
        )
    )
    lifecycle: BucketLifecycle


def _non_empty[T](values: tuple[T, ...]) -> tuple[T, ...]:
    # A validator rather than min_length: min_length also fires when an item is invalid.
    if not values:
        msg = "must have at least one component"
        raise ValueError(msg)
    return values


Component = Annotated[Network | Postgres | Bucket, Field(discriminator="type")]
# A list in the order written (it counts in spec_hash, plan Z1.3.2, D14); names are unique
# in a stage by the rule SPEC-COMPONENT-001 (D12), which JSON Schema cannot express.
Components = Annotated[
    tuple[Component, ...],
    AfterValidator(_non_empty),
    Field(json_schema_extra={"minItems": 1}),
]
# Every model within a component; Ref gives the field names network and ref (plan Z1.3.3).
COMPONENT_MODELS = (Network, Postgres, PostgresBackup, Bucket, BucketLifecycle, Ref)

__all__ = [
    "CIDR_FORM",
    "CIDR_HOST_BITS",
    "CIDR_PREFIX",
    "CIDR_PREFIX_MAX",
    "CIDR_PREFIX_MIN",
    "CIDR_PRIVATE",
    "COMPONENT_MODELS",
    "EXPIRE_MAX",
    "EXPIRE_MIN",
    "MAJOR_FORMAT",
    "PRODUCTION_RETENTION_MIN",
    "RETENTION_MAX",
    "RETENTION_MIN",
    "STORAGE_GB_MAX",
    "STORAGE_GB_MIN",
    "STORAGE_GB_STEP",
    "Bucket",
    "BucketLifecycle",
    "Component",
    "ComponentId",
    "Components",
    "Ipv4PrivateCidr",
    "Network",
    "Postgres",
    "PostgresBackup",
    "PostgresMajor",
    "Size",
]
