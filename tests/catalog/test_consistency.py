"""The test of consistency: the criterion of Z1.3.4 (plan Z1.3.4, "Cel i kryterium akceptacji").

"A type declared for a cloud has an entry in the catalogue; a field a cloud does not
support gives an error of validation, not a silent gap." Here the first half and its
ground: every type of the union has an entry in every catalogue, every entry with a
module assesses every leaf field of its model (both ways) with a kind that fits the
field, and the data hold their sources (invariant 4). The second half, the rule, is
``tests/spec/test_platform.py``.

The leaf fields are walked here on their own, not taken from the code under test.
"""

import datetime as dt
import re
from collections.abc import Iterable, Iterator, Mapping
from importlib.metadata import version as installed_version
from pathlib import Path
from typing import Annotated, Any, get_args, get_origin

import pytest
from pydantic import BaseModel

from catalog.catalog_data import AWS_ALLOWED, SCALEWAY_BUCKET_ALLOWED, data
from infra.adapters.catalog import load_catalogs
from infra.domain.catalog.allowed_types import TYPE_MODES
from infra.domain.catalog.models import (
    AWS_SERVICES,
    PARAMETERS,
    PROTECTION_PARAMETERS,
    AspectEffect,
    AwsService,
    Catalog,
    DifferenceBoundary,
    DifferenceFact,
    EquivalentOption,
    FieldAny,
    FieldRange,
    FieldSizes,
    FieldUnsupported,
    FieldValues,
    FieldVersions,
    ModuleSupport,
    ParameterState,
    PlannedSupport,
    ProtectionEffect,
    RegionList,
    RegionsAny,
)
from infra.domain.catalog.sizes import GB, SIZES
from infra.domain.spec.components import Bucket, Network, Postgres, Size
from infra.domain.spec.models import DataClass
from infra.domain.spec.platform import LEAVES, catalog_problems
from infra.domain.tenancy.ids import aws_partition

MODELS: dict[str, type[BaseModel]] = {"network": Network, "postgres": Postgres, "bucket": Bucket}
CATALOGS = load_catalogs()
# Decision 7 of 2026-11-25: the regions of AWS in states of the EU (sources: plan Z1.3.5, D5).
PERSONAL_AWS = ("eu-central-1", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-3")
SCALEWAY_REGIONS = ("fr-par", "it-mil", "nl-ams", "pl-waw")


def _inner(annotation: Any) -> Any:
    args = [arg for arg in get_args(annotation) if arg is not type(None)]
    if args and get_origin(annotation) is not Annotated and len(args) == 1:
        annotation = args[0]
    while get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    return annotation


def _leaf_paths(model: type[BaseModel], here: tuple[str, ...] = ()) -> Iterator[str]:
    for name, info in model.model_fields.items():
        alias = info.alias or name
        if not here and alias in {"type", "name"}:
            continue
        annotation = _inner(info.annotation)
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            yield from _leaf_paths(annotation, (*here, alias))
        else:
            yield ".".join((*here, alias))


def _modules() -> Iterator[tuple[str, str, ModuleSupport]]:
    for platform, catalog in CATALOGS.items():
        for kind, entry in catalog.components.items():
            if isinstance(entry.supported, ModuleSupport):
                yield platform, kind, entry.supported


MODULES = list(_modules())


def test_the_models_are_the_union() -> None:
    assert set(MODELS) == set(LEAVES)
    for kind, model in MODELS.items():
        assert [leaf.key for leaf in LEAVES[kind]] == list(_leaf_paths(model))


@pytest.mark.parametrize("platform", sorted(CATALOGS))
def test_every_type_has_an_entry(platform: str) -> None:
    assert set(CATALOGS[platform].components) == set(MODELS)


def test_there_are_entries_with_modules() -> None:
    assert {(platform, kind) for platform, kind, _ in MODULES} == {
        ("aws", "network"),
        ("aws", "postgres"),
        ("aws", "bucket"),
        ("scaleway", "bucket"),
    }


@pytest.mark.parametrize(("platform", "kind", "supported"), MODULES, ids=lambda v: str(v)[:20])
def test_an_entry_with_a_module_assesses_every_field_both_ways(
    platform: str, kind: str, supported: ModuleSupport
) -> None:
    assert set(supported.fields) == set(_leaf_paths(MODELS[kind])), (platform, kind)


@pytest.mark.parametrize("platform", sorted(CATALOGS))
def test_the_kinds_fit_the_fields(platform: str) -> None:
    assert catalog_problems(CATALOGS[platform]) == []


def test_the_kinds_fit_the_fields_in_aws() -> None:
    """D9, D10: ranges on whole numbers, sizes on size, versions on version."""
    aws = CATALOGS["aws"].components["postgres"].supported
    assert isinstance(aws, ModuleSupport)
    kinds = {key: field.kind for key, field in aws.fields.items()}
    assert kinds == {
        "network.ref": "any",
        "version": "versions",
        "size": "sizes",
        "storageGb": "range",
        "highAvailability": "any",
        "backup.retentionDays": "range",
    }
    storage, retention = aws.fields["storageGb"], aws.fields["backup.retentionDays"]
    assert isinstance(storage, FieldRange)
    assert isinstance(retention, FieldRange)
    assert (storage.min, storage.max, storage.unit) == (20, 65536, "GiB")
    assert (retention.min, retention.max, retention.unit) == (0, 35, "days")


def test_the_modules_of_aws() -> None:
    """D6: the type to its module of M1.4; D5: minToolVersion 0.1.0."""
    modules = {kind: s.module for platform, kind, s in MODULES if platform == "aws"}
    assert modules == {
        "network": "aws/vpc-baseline",
        "postgres": "aws/rds-postgres",
        "bucket": "aws/s3-bucket",
    }


def _base(text: str) -> tuple[int, int, int]:
    match = re.match(r"(\d+)\.(\d+)\.(\d+)", text)
    assert match is not None, text
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def test_min_tool_version_is_not_after_this_version() -> None:
    """D5: 0.1.0.dev0 is before 0.1.0 in PEP 440, so the base version counts."""
    base = _base(installed_version("berthkit"))
    for _, _, supported in MODULES:
        assert _base(supported.min_tool_version) <= base


# --- sizes and versions (D7, D8) -----------------------------------------------------------


def test_the_neutral_sizes_are_the_sizes_of_the_spec() -> None:
    assert tuple(SIZES) == get_args(Size)
    assert [(s.vcpu, s.memory_gb, s.burstable) for s in SIZES.values()] == [
        (2, 8, False),
        (4, 16, False),
        (8, 32, False),
    ]
    # Condition 9: each size's memory ends where the next one begins; large has a bound.
    bounds = [s.memory_below_gb for s in SIZES.values()]
    assert bounds == [16, 32, 64]


def _sizes() -> Iterator[tuple[str, FieldSizes]]:
    for platform, _, supported in MODULES:
        for field in supported.fields.values():
            if isinstance(field, FieldSizes):
                yield platform, field


@pytest.mark.parametrize(("platform", "field"), list(_sizes()), ids=lambda v: str(v)[:12])
def test_every_class_carries_its_neutral_size(platform: str, field: FieldSizes) -> None:
    assert list(field.sizes) == list(SIZES), platform
    for size, node in field.sizes.items():
        neutral = SIZES[size]
        assert node.vcpu == neutral.vcpu
        assert neutral.memory_gb * GB <= node.memory_bytes() < neutral.memory_below_gb * GB
        assert node.burstable is False  # decision P2(b): no class with CPU credits


def test_the_classes_of_aws() -> None:
    """Decision P2(b) of 2026-11-25 and G2: db.m7g, 2/8, 4/16 and 8/32 GiB."""
    (field,) = (f for p, f in _sizes() if p == "aws")
    assert {size: (n.name, n.vcpu, n.memory, n.memory_unit) for size, n in field.sizes.items()} == {
        "small": ("db.m7g.large", 2, 8, "GiB"),
        "medium": ("db.m7g.xlarge", 4, 16, "GiB"),
        "large": ("db.m7g.2xlarge", 8, 32, "GiB"),
    }


def _versions() -> Iterator[tuple[str, Catalog, ModuleSupport, FieldVersions]]:
    for platform, _, supported in MODULES:
        for field in supported.fields.values():
            if isinstance(field, FieldVersions):
                yield platform, CATALOGS[platform], supported, field


def test_the_versions_of_aws() -> None:
    """Decision P1(a): 15, 16 and 17 now; 18 after a source gives it for the classes."""
    ((_, _, _, field),) = list(_versions())
    ends = {major: str(entry.standard_support_end) for major, entry in field.versions.items()}
    assert ends == {"15": "2028-02-29", "16": "2029-02-28", "17": "2030-02-28"}


@pytest.mark.parametrize(
    ("platform", "catalog", "supported", "field"), list(_versions()), ids=lambda v: str(v)[:12]
)
def test_every_class_supports_every_version_by_its_source(
    platform: str, catalog: Catalog, supported: ModuleSupport, field: FieldVersions
) -> None:
    """Review r1, condition 2: the data of the class, not a table in this test."""
    for sizes in supported.fields.values():
        if isinstance(sizes, FieldSizes):
            for node in sizes.sizes.values():
                assert set(field.versions) <= set(node.versions), (platform, node.name)


@pytest.mark.parametrize(
    ("platform", "catalog", "supported", "field"), list(_versions()), ids=lambda v: str(v)[:12]
)
def test_support_ends_after_the_source_was_read(
    platform: str, catalog: Catalog, supported: ModuleSupport, field: FieldVersions
) -> None:
    """Review r1, condition 1(a): deterministic, no clock; the clock is weekly.yml's."""
    for source in field.sources:
        read = catalog.sources[source].read
        for major, entry in field.versions.items():
            assert entry.standard_support_end > read, (platform, major)


# --- sources, regions, cost (invariant 4; D11, D12, D13) ------------------------------------


@pytest.mark.parametrize("platform", sorted(CATALOGS))
def test_every_assessment_names_its_sources(platform: str) -> None:
    catalog = CATALOGS[platform]
    for entry in catalog.components.values():
        if isinstance(entry.supported, ModuleSupport):
            for field in entry.supported.fields.values():
                if not isinstance(field, FieldUnsupported):
                    assert field.sources
                    assert all(catalog.sources[s].read.year >= 2026 for s in field.sources)
    assert set(catalog.used_sources()) == set(catalog.sources)


def test_the_regions_of_aws() -> None:
    regions = CATALOGS["aws"].regions
    assert isinstance(regions.known, RegionsAny)
    assert isinstance(regions.data_classes["internal"], RegionsAny)
    personal = regions.data_classes["personal"]
    assert isinstance(personal, RegionList)
    assert personal.regions == PERSONAL_AWS
    assert all(aws_partition(region) == "aws" for region in personal.regions)
    assert set(regions.data_classes) == set(get_args(DataClass))


def test_the_sources_of_the_regions_of_aws() -> None:
    """Plan Z1.3.5, D5: the country of each region and the states of the EU, read with a
    date, besides the names of the partition; sorted like the other lists of sources."""
    catalog = CATALOGS["aws"]
    sources = catalog.regions.sources
    assert sources == ("aws-regions", "botocore-partitions", "eu-countries")
    assert list(sources) == sorted(sources)
    # aws-regions read again on 2026-11-26 for Bahrain and UAE (plan Z1.3.6, condition 10).
    for source, read in (("aws-regions", 26), ("eu-countries", 25)):
        assert catalog.sources[source].read == dt.date(2026, 11, read)
        assert catalog.sources[source].ref.startswith("https://")


def test_the_regions_of_scaleway() -> None:
    regions = CATALOGS["scaleway"].regions
    assert isinstance(regions.known, RegionList)
    assert regions.known.regions == SCALEWAY_REGIONS
    for data_class in get_args(DataClass):
        listed = regions.data_classes[data_class]
        assert isinstance(listed, RegionList)
        assert listed.regions == SCALEWAY_REGIONS


def test_the_cost_of_each_platform() -> None:
    """D12: Infracost for AWS; unknown (exit code 3 until Z2.6.1) for the EU provider."""
    assert CATALOGS["aws"].cost.source == "infracost"
    assert CATALOGS["scaleway"].cost.source == "unknown"


def test_the_planned_types_of_the_eu_provider() -> None:
    """Plan Z1.3.4b, D1: the bucket has a module; postgres and the network wait for Z5.9.1."""
    planned = {
        kind: entry.supported.milestone
        for kind, entry in CATALOGS["scaleway"].components.items()
        if isinstance(entry.supported, PlannedSupport)
    }
    assert planned == {"network": "MD.6", "postgres": "MD.6"}


def test_no_values_assessment_yet() -> None:
    """FieldValues exists for the fields of a platform with a closed list of values; no
    packaged entry uses it yet."""
    for _, _, supported in MODULES:
        assert not any(isinstance(f, FieldValues) for f in supported.fields.values())


# --- the lists of allowed types (plan Z1.3.3b, D1, D6; review r1, conditions 9, 12) -------


@pytest.mark.parametrize("platform", sorted(CATALOGS))
def test_every_module_of_the_axis_supported_has_a_list(platform: str) -> None:
    """The criterion: a module without a list of allowed types is an error of the catalogue."""
    catalog = CATALOGS[platform]
    modules = {s.module for p, _, s in MODULES if p == platform}
    assert modules <= set(catalog.modules)
    for module in modules:
        assert any(True for _ in catalog.modules[module].types()), module


def test_the_lists_of_aws() -> None:
    """D6: the predicted lists, pinned in full (58 entries, 45 pairs (mode, type))."""
    lists = {
        module: {mode: list(allowed.of(mode)) for mode in TYPE_MODES}
        for module, allowed in CATALOGS["aws"].modules.items()
    }
    assert lists == AWS_ALLOWED
    entries = [pair for allowed in CATALOGS["aws"].modules.values() for pair in allowed.types()]
    assert (len(entries), len(set(entries))) == (58, 45)
    for allowed in CATALOGS["aws"].modules.values():
        assert allowed.sources[0] == "tf-aws-types"
        assert allowed.note is not None
        assert "Predicted" in allowed.note


@pytest.mark.parametrize("platform", sorted(CATALOGS))
def test_no_ephemeral_type_yet(platform: str) -> None:
    """Condition 9 (O9): an ephemeral list waits for an addendum to ADR-045."""
    for module, allowed in CATALOGS[platform].modules.items():
        assert allowed.ephemeral == (), module


def test_the_lists_of_scaleway() -> None:
    """Plan Z1.3.4b, D2 (review r1, condition 9): the smallest predicted list of the bucket,
    pinned in full; postgres and the network get theirs with Z5.9.1."""
    modules = CATALOGS["scaleway"].modules
    assert list(modules) == ["scaleway/bucket"]
    allowed = modules["scaleway/bucket"]
    assert {mode: list(allowed.of(mode)) for mode in TYPE_MODES} == SCALEWAY_BUCKET_ALLOWED
    assert allowed.sources == ("tf-scw-types", "tf-scw-bucket-destroy")
    assert allowed.note is not None
    assert "Predicted" in allowed.note


@pytest.mark.parametrize(
    ("platform", "source", "ref", "version", "read"),
    [
        (
            "aws",
            "tf-aws-types",
            "hashicorp/terraform-provider-aws@v6.74.0:website/docs",
            "6.74.0",
            25,
        ),
        (
            "scaleway",
            "tf-scw-types",
            "scaleway/terraform-provider-scaleway@v2.92.1:docs/resources",
            "2.92.1",
            3,
        ),
    ],
)
def test_the_source_of_the_types_names_the_provider_and_its_version(
    platform: str, source: str, ref: str, version: str, read: int
) -> None:
    """Condition 3: the source of the lists is the provider at its tag, with a date; for
    Scaleway the lowest provider of ADR-029 (A4)."""
    found = CATALOGS[platform].sources[source]
    assert found.ref == ref
    assert version in found.title
    assert found.read == (dt.date(2026, 11, read) if platform == "aws" else dt.date(2026, 12, read))


# --- the types with data (plan Z1.8.1, D6, D7; review r1, C14) ------------------------------

# Types that surely keep data (ADR-035), written here on their own: one of them in managed of
# a module without being in its withData fails this net, also for a module that comes later
# (e.g. postgres of the EU provider with Z5.9.1).
KEEP_DATA = frozenset(
    {
        "aws_db_instance",
        "aws_dynamodb_table",
        "aws_ebs_volume",
        "aws_efs_file_system",
        "aws_kms_key",
        "aws_rds_cluster",
        "aws_s3_bucket",
        "scaleway_block_volume",
        "scaleway_key_manager_key",
        "scaleway_object_bucket",
        "scaleway_rdb_instance",
    }
)
WITH_DATA = {
    "aws/rds-postgres": ("aws_db_instance", "aws_kms_key"),
    "aws/s3-bucket": ("aws_s3_bucket",),
    "aws/vpc-baseline": (),
    "scaleway/bucket": ("scaleway_object_bucket",),
}


def _unprotected(catalog: Catalog) -> list[str]:
    return [
        f"{module} {name}"
        for module, allowed in catalog.modules.items()
        for name in allowed.managed
        if name in KEEP_DATA and name not in allowed.with_data
    ]


def test_the_types_with_data_of_the_modules() -> None:
    """D7: pinned in full, each with its sources besides the one of the types."""
    found = {
        module: allowed.with_data
        for catalog in CATALOGS.values()
        for module, allowed in catalog.modules.items()
    }
    assert found == WITH_DATA
    for platform, catalog in CATALOGS.items():
        assert _unprotected(catalog) == [], platform
        for module, allowed in catalog.modules.items():
            assert len(allowed.sources) == 1 + len(allowed.with_data), module
            for source in allowed.sources[1:]:
                assert catalog.sources[source].read == dt.date(2026, 12, 21), source
                assert re.fullmatch(PINNED_REF, catalog.sources[source].ref), source


def test_the_net_finds_a_type_with_data_left_out() -> None:
    """C14: a module that keeps data with withData empty is caught, though the model loads it."""
    value = data("scaleway")
    value["modules"]["scaleway/bucket"]["withData"] = []
    value["modules"]["scaleway/bucket"]["sources"] = ["tf-scw-types"]
    del value["sources"]["tf-scw-bucket-destroy"]
    assert _unprotected(Catalog.model_validate(value)) == ["scaleway/bucket scaleway_object_bucket"]


# --- the bucket of the EU provider (plan Z1.3.4b, criterion) ------------------------------

# A file of a repository at a tag (vX.Y.Z) or a commit: its content never changes.
PINNED_REF = r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+@(?:v[0-9]+\.[0-9]+\.[0-9]+|[0-9a-f]{12,40}):\S+$"


def test_every_field_of_the_eu_bucket_has_a_sourced_assessment() -> None:
    """The criterion: each field of bucket has at the EU provider an assessment other than
    unsupported, with sources read on a day and pinned to a tag or a commit."""
    scaleway = CATALOGS["scaleway"]
    supported = scaleway.components["bucket"].supported
    assert isinstance(supported, ModuleSupport)
    assert (supported.module, supported.min_tool_version) == ("scaleway/bucket", "0.1.0")
    assert list(supported.fields) == [leaf.key for leaf in LEAVES["bucket"]]
    for key, field in supported.fields.items():
        assert not isinstance(field, FieldUnsupported), key
        assert field.sources, key
        for source in field.sources:
            assert re.fullmatch(PINNED_REF, scaleway.sources[source].ref), source
            assert scaleway.sources[source].read == dt.date(2026, 12, 3)


def test_the_notes_of_the_eu_bucket() -> None:
    """Review r1, conditions 1 and 2: a note says only what its sources say, and the rule
    with noncurrentExpireAfterDays alone waits for the sandbox of Z1.4.8."""
    supported = CATALOGS["scaleway"].components["bucket"].supported
    assert isinstance(supported, ModuleSupport)
    notes = {key: f.note for key, f in supported.fields.items() if isinstance(f, FieldAny)}
    assert list(notes) == list(supported.fields)  # D3: any, as on AWS
    noncurrent = notes["lifecycle.noncurrentExpireAfterDays"]
    assert noncurrent is not None
    assert "Z1.4.8" in noncurrent
    assert "AWS" not in str(notes["lifecycle.expireAfterDays"])
    assert "suspend" not in str(notes["versioning"])  # bucket.go says "never return" only


# The differences of Scaleway (plan Z1.3.4b, D5): ten of ADR-029 A3, secretRef (ADR-018),
# monitoring.routes (ADR-008) and the tags of a bucket (decision of Z1.3.6). Written here on
# their own: a new entry, such as one of Z1.4.10, changes this test in the same pull request.
SCALEWAY_DIFFERENCES = {
    "bucket-always-private": ("boundary", "bucket"),
    "bucket-tags-map": ("fact", "bucket"),
    "dedicated-organization": ("boundary", "platform"),
    "default-project-unchecked": ("boundary", "platform"),
    "no-access-for-other-identities": ("boundary", "bucket"),
    "no-monitoring-routes": ("boundary", "platform"),
    "no-policy-change-alarm": ("fact", "bucket"),
    "no-secret-ref": ("boundary", "platform"),
    "no-sse-kms": ("boundary", "bucket"),
    "no-stolen-key-read-detection": ("fact", "bucket"),
    "object-acl-checked-by-policy": ("boundary", "bucket"),
    "public-access-by-policy": ("fact", "bucket"),
    "totp-only": ("boundary", "platform"),
}
SERVERLESS: AwsService = "aurora-postgresql-serverless-v2"
# Plan Z2.7b.1: the differences added with the axis equivalent, by scope. All of them are
# facts: the kind decides the value of an option (D4, condition S28).
EQUIVALENT_FACTS = {
    "bucket": {
        "bucket-encryption-opt-in",
        "bucket-limits",
        "bucket-multi-az-by-region",
        "bucket-no-event-notifications",
        "bucket-no-replication",
        "bucket-policy-allow-only",
        "bucket-private-access-by-vpc",
        "bucket-request-logs-without-identity",
    },
    "ecs": {
        "container-amd64-only",
        "container-http-only",
        "container-logs-and-audit",
        "container-namespace-access",
        "container-network-filtering",
        "container-no-disk-encryption",
        "container-no-fixed-egress",
        "container-no-rollback",
        "container-no-workload-identity",
        "container-secrets-as-values",
        "container-single",
        "container-size-limit",
        "container-stateless",
        "kapsule-audit-logs-dedicated",
        "kapsule-control-plane-one-zone",
        "kapsule-kubernetes-api",
        "kapsule-no-udp-load-balancer",
        "kapsule-node-pools",
        "kapsule-public-addresses",
        "kapsule-static-api-key",
        "kapsule-user-updates",
        "kapsule-volumes-one-zone",
    },
    "network": {
        "network-acl-between-networks",
        "network-gateway-limits",
        "network-gateway-zonal",
        "network-no-flow-logs",
        "network-no-public-access-block",
        "network-peering-one-region",
        "network-quotas",
        "network-security-group-rules",
        "network-security-groups-instances-only",
    },
    "postgres": {
        "postgres-aws-extensions",
        "postgres-connections",
        "postgres-daily-backups",
        "postgres-fixed-compute",
        "postgres-ha-one-data-centre",
        "postgres-iops-limit",
        "postgres-logs",
        "postgres-migration",
        "postgres-no-deletion-protection",
        "postgres-no-point-in-time-restore",
        "postgres-no-private-filter",
        "postgres-node-limit",
        "postgres-password-only",
        "postgres-platform-key",
        "postgres-public-by-default",
        "postgres-read-replicas",
        "postgres-storage-limit",
        "postgres-versions",
    },
    SERVERLESS: {
        "serverless-sql-api-key-password",
        "serverless-sql-backups",
        "serverless-sql-extensions",
        "serverless-sql-idle",
        "serverless-sql-migration",
        "serverless-sql-one-region",
        "serverless-sql-public-access",
        "serverless-sql-scaling",
        "serverless-sql-session-features",
    },
}
SCALEWAY_DIFFERENCES |= {
    key: ("fact", scope) for scope, keys in EQUIVALENT_FACTS.items() for key in keys
}
# Plan Z2.7b.1b: the parameters each fact concerns; every other fact concerns none of them.
CONCERNS = {
    "bucket-encryption-opt-in": ("encryption",),
    "bucket-limits": ("limits",),
    "bucket-multi-az-by-region": ("high-availability",),
    "bucket-no-replication": ("backups",),
    "bucket-private-access-by-vpc": ("private-network",),
    "container-network-filtering": ("private-network",),
    "container-no-disk-encryption": ("encryption",),
    "container-no-fixed-egress": ("private-network",),
    "container-size-limit": ("limits", "size"),
    "kapsule-control-plane-one-zone": ("high-availability",),
    "kapsule-node-pools": ("size",),
    "kapsule-public-addresses": ("private-network",),
    "network-acl-between-networks": ("private-network",),
    "network-gateway-limits": ("limits",),
    "network-gateway-zonal": ("high-availability",),
    "network-no-public-access-block": ("private-network",),
    "network-quotas": ("limits",),
    "network-security-group-rules": ("private-network",),
    "network-security-groups-instances-only": ("private-network",),
    "postgres-aws-extensions": ("versions",),
    "postgres-connections": ("limits",),
    "postgres-daily-backups": ("backups",),
    "postgres-fixed-compute": ("size",),
    "postgres-ha-one-data-centre": ("high-availability",),
    "postgres-iops-limit": ("limits",),
    "postgres-no-point-in-time-restore": ("backups",),
    "postgres-no-private-filter": ("private-network",),
    "postgres-node-limit": ("size",),
    "postgres-platform-key": ("encryption",),
    "postgres-public-by-default": ("private-network",),
    "postgres-read-replicas": ("limits",),
    "postgres-storage-limit": ("limits",),
    "postgres-versions": ("versions",),
    "serverless-sql-backups": ("backups",),
    "serverless-sql-extensions": ("versions",),
    "serverless-sql-idle": ("size",),
    "serverless-sql-public-access": ("private-network",),
    "serverless-sql-scaling": ("limits", "size"),
}
DOCS = Path(__file__).resolve().parents[2] / "docs" / "catalog.md"


def test_the_differences_of_scaleway() -> None:
    """The criterion: the set of identifiers, each with its kind and scope; AWS has none; the
    keys of every packaged file are sorted (invariant 11)."""
    differences = CATALOGS["scaleway"].differences
    assert {key: (d.kind, d.scope) for key, d in differences.items()} == SCALEWAY_DIFFERENCES
    concerns = {k: d.concerns for k, d in differences.items() if isinstance(d, DifferenceFact)}
    assert {key: found for key, found in concerns.items() if found} == CONCERNS
    assert dict(CATALOGS["aws"].differences) == {}
    for platform, catalog in CATALOGS.items():
        assert list(catalog.differences) == sorted(catalog.differences), platform


def test_every_boundary_names_its_adr() -> None:
    """Review r1, condition 7: a boundary rests on an accepted ADR its text names and holds
    no number, limit or claim about the API (that would be a fact with a source)."""
    for key, difference in CATALOGS["scaleway"].differences.items():
        if isinstance(difference, DifferenceBoundary):
            assert re.search(r"\(ADR-[0-9]{3}\)\.$", difference.text), key
            rest = re.sub(r"\(ADR-[0-9]{3}\)", "", difference.text)
            assert not re.search(r"[0-9]", rest), key


def test_every_difference_is_in_the_docs() -> None:
    """Review r1, condition 11: the table of docs/catalog.md has every identifier with the
    same kind and scope, and a fact with its text word for word, without the number of the ADR."""
    text = DOCS.read_text(encoding="utf-8")
    section = text.split("## Platform differences", 1)[1].split("\n## ", 1)[0]
    rows = re.findall(
        r"^\| `([a-z0-9-]+)` \| (fact|boundary) \| `?([a-z0-9-]+)`? \|", section, re.M
    )
    assert {key: (kind, scope) for key, kind, scope in rows} == SCALEWAY_DIFFERENCES
    assert len(rows) == len(SCALEWAY_DIFFERENCES)
    texts = re.findall(r"^\| `([a-z0-9-]+)` \| fact \| [^|]+ \| ([^|]+) \|", section, re.M)
    facts = [(k, d) for k, d in CATALOGS["scaleway"].differences.items() if d.kind == "fact"]
    assert texts == [(key, re.sub(r" \(ADR-[0-9]{3}\)", "", fact.text)) for key, fact in facts]


def test_each_source_of_scaleway_names_what_it_says() -> None:
    """Review r1, condition 3: a source of an absence names what the page does not hold."""
    titles = {key: source.title for key, source in CATALOGS["scaleway"].sources.items()}
    for key, words in {
        "scw-s3-api": ("all available", "PublicAccessBlock", "Logging"),
        "scw-audit-trail": ("Object Storage", "Container Registry", "Not integrated yet"),
        "scw-bucket-ops": ("PutBucketTagging", "without limits"),
        "scw-lifecycle": ("Expiration", "NoncurrentVersionExpiration"),
        "tf-scw-bucket": ("2.92.1", "never return", "noncurrent_days", "map"),
        "scw-s3-notifications": ("none with Replication",),
        "scw-storage-classes": ("3 Availability Zones", "varies by region"),
        "scw-container-limits": ("6000 mvCPU", "12228 MB", "60 minutes"),
        "aws-fargate-tasks": ("32 vCPU", "244 GB"),
        "scw-k8s-service": ("within 30 days",),
        "aws-fargate-storage": ("1.4.0 or later",),
        "aws-fargate-network": ("up to 5 security groups",),
        "aws-vpc-peering": ("can be in different regions",),
    }.items():
        for word in words:
            assert word in titles[key], (key, word)


# --- the axis equivalent (plan Z2.7b.1, criterion and conditions 1-8, 13-15, A18) ------

EQUIVALENTS = CATALOGS["scaleway"].equivalents
# Each option in its order: id, target, value, component, milestone and the scope whose
# differences it names. A change of an option changes this table in the same pull request.
MANAGED = ("managed-postgres", "Managed Database for PostgreSQL", "partial", "postgres", "MD.6")
OPTIONS: dict[AwsService, list[tuple[str | None, ...]]] = {
    "s3": [("object-storage", "Object Storage", "partial", "bucket", "MD.3")],
    "rds-postgresql": [MANAGED],
    "aurora-postgresql": [MANAGED],
    SERVERLESS: [MANAGED, ("serverless-sql", "Serverless SQL Database", "partial", None, None)],
    "vpc": [("vpc", "VPC, Private Networks and Public Gateway", "partial", "network", "MD.6")],
    "ecs": [
        ("serverless-containers", "Serverless Containers", "partial", None, "M5.9"),
        ("kapsule", "Kubernetes Kapsule", "partial", None, None),
    ],
}
# The state of every parameter of every option, in the order of PARAMETERS (condition S34):
# d differs, a absent, n not-assessed, s same, - does not apply.
STATES = {
    ("s3", "object-storage"): "-dddd-d",
    ("rds-postgresql", "managed-postgres"): "ddddddd",
    ("aurora-postgresql", "managed-postgres"): "ddddddd",
    (SERVERLESS, "managed-postgres"): "ddddddd",
    (SERVERLESS, "serverless-sql"): "dndnddd",
    ("vpc", "vpc"): "-d--d-d",
    ("ecs", "serverless-containers"): "dn-ad-d",
    ("ecs", "kapsule"): "dd-nd-n",
}
# The only differences an option leaves out though they have its scope (D5), with the reason.
LEFT_OUT = {
    # The AWS service has a fixed class of instance too.
    "rds-postgresql": {"postgres-fixed-compute"},
    "aurora-postgresql": {"postgres-fixed-compute"},
}


@pytest.mark.parametrize("service", sorted(OPTIONS))
def test_the_options_of_a_service(service: AwsService) -> None:
    """Conditions 13 and A18, D5: the options in their order, each with every difference of
    its component, or of the service when it has no component."""
    options = EQUIVALENTS[service].options
    found = [(o.id, o.target, o.value, o.component, o.milestone) for o in options]
    assert found == OPTIONS[service]
    for option in options:
        scope = option.component or service
        expected = {key for key, (_, of) in SCALEWAY_DIFFERENCES.items() if of == scope}
        if service == "ecs":  # two options of one scope
            own = "kapsule-" if option.id == "kapsule" else "container-"
            expected = {key for key in expected if key.startswith(own)}
        assert set(option.differences) == expected - LEFT_OUT.get(service, set()), option.id


def test_the_services_of_the_axis_equivalent() -> None:
    assert set(EQUIVALENTS) == set(OPTIONS) == set(AWS_SERVICES)
    assert dict(CATALOGS["aws"].equivalents) == {}


def test_every_option_is_in_the_docs() -> None:
    """Condition 14: the table of docs/catalog.md, with the facts that decide each value."""
    section = (
        DOCS.read_text(encoding="utf-8").split("\n## Equivalents\n", 1)[1].split("\n### ", 1)[0]
    )
    rows = [row.split(" | ") for row in re.findall(r"^\| (`[a-z0-9-]+` \| `.*) \|$", section, re.M)]
    expected = [
        [f"`{service}`", f"`{o.id}`", o.target, o.value]
        + [f"`{cell}`" if cell else "\u2013" for cell in (o.component, o.milestone)]
        + [", ".join(f"`{k}`" for k in o.differences if SCALEWAY_DIFFERENCES[k][0] == "fact")]
        for service, equivalent in EQUIVALENTS.items()
        for o in equivalent.options
    ]
    assert rows == expected


def test_the_state_of_every_parameter() -> None:
    """The criterion of Z2.7b.1b, condition S34: a full map, equal to the table of the docs."""
    shown = {"d": "differs", "a": "absent", "n": "not-assessed", "s": "same", "-": "\u2013"}
    expected = {key: [shown[letter] for letter in row] for key, row in STATES.items()}
    found = {
        (service, o.id): [
            o.parameters[p].state if p in o.parameters else "\u2013" for p in PARAMETERS
        ]
        for service, equivalent in EQUIVALENTS.items()
        for o in equivalent.options
        if o.parameters is not None
    }
    assert found == expected
    section = DOCS.read_text(encoding="utf-8").split("\n### Parameters\n", 1)[1].split("\n##", 1)[0]
    head = "| AWS service | Option | " + " | ".join(f"`{p}`" for p in PARAMETERS) + " |\n"
    rows = [row.strip("| ").split(" | ") for row in section.split(head, 1)[1].splitlines()[1:]]
    assert [(row[0].strip("`"), row[1].strip("`"), row[2:]) for row in rows] == [
        (*key, states) for key, states in expected.items()
    ]


def _both_sides(refs: Iterable[str]) -> bool:
    """Condition S30: a page of the platform pinned to a commit, and a page of AWS."""
    refs = list(refs)
    return any(re.match(r"scaleway/[a-z-]+@[0-9a-f]{12}:", ref) for ref in refs) and any(
        ref.startswith("https://docs.aws.amazon.com/") for ref in refs
    )


def test_the_proof_and_the_reason_of_a_state() -> None:
    """Conditions S30 and Bb3: same has a source of each side; a reason is shown to a
    reader later, without the names of tasks and milestones."""
    sources = CATALOGS["scaleway"].sources
    aws, eu = (sources[key].ref for key in ("aws-s3-encryption", "scw-sse-one"))
    assert (_both_sides([aws, eu]), _both_sides([aws]), _both_sides([eu])) == (True, False, False)
    for (service, option), parameter, state in _states():
        if state.state == "same":
            assert _both_sides(sources[key].ref for key in state.sources), (service, option)
        found = re.search(r"\bZ[0-9]|\bM[D0-9]|\binfra\b", state.reason or "")
        assert found is None, (service, option, parameter)


def _states() -> Iterator[tuple[tuple[str, str | None], str, ParameterState]]:
    for service, equivalent in EQUIVALENTS.items():
        for option in equivalent.options:
            for parameter, state in (option.parameters or {}).items():
                yield (service, option.id), parameter, state


def _equivalent_sources() -> set[str]:
    """The sources of every option and of every difference added with them."""
    catalog = CATALOGS["scaleway"]
    found = {s for e in EQUIVALENTS.values() for o in e.options for s in o.sources}
    found.update(s for _, _, entry in _aspects() for s in entry.sources)
    for key in set().union(*EQUIVALENT_FACTS.values()):
        difference = catalog.differences[key]
        assert isinstance(difference, DifferenceFact), key
        found.update(difference.sources)
    return found


def test_every_equivalent_has_dated_sources() -> None:
    """The criterion of Z2.7b.1: a page of Scaleway is pinned to a commit, a page of AWS has no
    version, so the day it was read is all it has."""
    for key in _equivalent_sources() - {"scw-s3-api"}:
        source = CATALOGS["scaleway"].sources[key]
        assert source.read in {dt.date(2026, 12, 22), dt.date(2026, 12, 23)}, key
        pattern = PINNED_REF if key.startswith("scw-") else r"^https://docs\.aws\.amazon\.com/\S+$"
        assert re.fullmatch(pattern, source.ref), key


REPOSITORIES = {
    "boto/botocore",
    "hashicorp/terraform-provider-aws",
    "infracost/infracost",
    "scaleway/docs-content",
    "scaleway/scaleway-sdk-go",
    "scaleway/terraform-provider-scaleway",
}


def test_the_links_of_the_sources() -> None:
    """Condition 8: a closed list of hosts and of repositories, and no character that ends a
    link: a source of another owner could lead a reader to a page of theirs."""
    refs = [s.ref for c in CATALOGS.values() for s in c.sources.values()]
    links = [ref for ref in refs if ref.startswith("https://")]
    hosts = {ref.split("/")[2] for ref in links}
    assert hosts == {"aws.amazon.com", "docs.aws.amazon.com", "european-union.europa.eu"}
    assert {ref.split("@")[0] for ref in refs if ref not in links} == REPOSITORIES
    assert [ref for ref in links if re.search(r"""["'<>@`\s]""", ref)] == []


# What belongs to the work on the tool and not in a text a reader sees.
INTERNAL = r"\bZ\d+\.\d+|\bdemo\b|docs/0|pilot"


def test_the_texts_of_the_axis_equivalent() -> None:
    """Conditions 7 and 15: no character of HTML or of a table, no price, no name of a task."""
    catalog = CATALOGS["scaleway"]
    facts = [d for d in catalog.differences.values() if isinstance(d, DifferenceFact)]
    texts = [fact.text for fact in facts]
    named = _equivalent_sources().union(*(fact.sources for fact in facts))
    texts += [catalog.sources[key].title for key in named]
    texts += [o.note for e in EQUIVALENTS.values() for o in e.options if o.note is not None]
    texts += [state.reason for _, _, state in _states() if state.reason is not None]
    profile = [entry.text for _, _, entry in _aspects() if isinstance(entry, AspectEffect)]
    # Condition S24: a profile neither speaks of a price nor praises.
    words = r"\b(free|cost|cheap|saving|discount|tier|better|best|easier|simpler)|%|\u20ac"
    assert [text for text in profile if re.search(words, text, re.I)] == []
    texts += profile
    for text in texts:
        assert not re.search(r"""[<>&"|`]""", text), text
        assert not re.search(r"\b(EUR|USD|euros?)\b|[$]|[0-9] per (hour|month)", text), text
        assert not re.search(INTERNAL, text, re.I), text
    for text in ("Z1.4.8 tests them", "for a Demo", "docs/03-plan", "a pilot"):
        assert re.search(INTERNAL, text, re.I), text


# Texts on protection, word for word (conditions 1-3, S18): a change says more or less than the
# source, so it changes this table too. Every protective fact is here: a sentence turned round can
# keep its key words, so words pin only the facts that protect nothing.
PINNED_TEXTS = {
    "bucket-request-logs-without-identity": (
        "According to the documentation, Cockpit logs each request to a bucket with the operation, "
        "the path (the names of objects), the status and the source address. The documented fields "
        "hold no identity and no access key. The logs are kept for 7 days by default, a setting "
        "from 1 to 1825 days."
    ),
    "no-stolen-key-read-detection": (
        "infra does not detect a read of data with a stolen key. According to the documentation, "
        "the request logs, kept for 7 days by default, hold no identity and no access key, so "
        "these fields do not link a read to a key, and Object Storage is not in Audit Trail "
        "(ADR-029)."
    ),
    "no-policy-change-alarm": (
        "infra has no alarm on a change of the bucket policy. Object Storage is not in Audit "
        "Trail, so an alert of Audit Trail does not cover the change, and infra has no other alarm "
        "for it (ADR-029)."
    ),
    "postgres-platform-key": (
        "Encryption at rest is an option of an instance: it is activated for the instance, also "
        "after its creation, and cannot be disabled afterwards. Scaleway manages the key; the "
        "documentation does not describe the use of your own key. Encryption of logical backups "
        "is not available."
    ),
    "bucket-encryption-opt-in": (  # S31
        "According to the documentation, encryption at rest (SSE-ONE) is enabled for a bucket, and "
        "objects uploaded before that remain unencrypted; it can be disabled again. Amazon S3 "
        "encrypts every new object by default."
    ),
    "container-no-disk-encryption": (  # S32
        "According to the documentation, the filesystem of a container has no encryption at rest. "
        "Fargate encrypts the ephemeral storage of Linux tasks on the platform version 1.4.0 or "
        "later, launched since 28 May 2020."
    ),
    "container-size-limit": (
        "A container has at most 6 vCPU and 12,228 MB of memory, and a request lasts at most 60 "
        "minutes. A Linux task on Fargate has at most 32 vCPU and 244 GB of memory."
    ),
    "bucket-multi-az-by-region": (
        "The class Standard Multi-AZ keeps data in three Availability Zones of a region, but the "
        "availability of storage classes varies by region. S3 Standard keeps data in at least "
        "three Availability Zones."
    ),
    "bucket-no-replication": (
        "Versioning and object lock are available, but the list of all available S3 requests has "
        "none for the replication of a bucket. Amazon S3 can replicate objects to another bucket "
        "or region automatically."
    ),
    "bucket-private-access-by-vpc": (
        "Private access, enabled on a VPC for chosen Private Networks, covers every bucket of the "
        "region and restricts nothing at the bucket: a client of the public endpoint still uses "
        "the internet. A bucket policy can limit access to a VPC, not one Private Network. On AWS "
        "it can also name one VPC endpoint."
    ),
    "container-network-filtering": (
        "A container joins one Private Network. Its private endpoint, when enabled, takes traffic "
        "from resources on the Private Networks of the same VPC, and its public endpoint has to be "
        "disabled separately. The API has no field for filter rules. A Fargate task can take up to "
        "5 security groups."
    ),
    "container-stateless": (
        "A container has no persistent local storage, and Block Storage cannot be attached to it. "
        "Tasks of Amazon ECS can use persistent Amazon EFS volumes."
    ),
    "kapsule-control-plane-one-zone": (
        "Node pools can run in several zones, but the control plane is reached through a Load "
        "Balancer in the primary zone of the region: when that zone fails, the control plane "
        "cannot be reached, even for a cluster that spans several zones."
    ),
    "kapsule-public-addresses": (
        "New clusters are in a Private Network, but by default the nodes also have public IP "
        "addresses for outgoing traffic. Nodes without them are an option that needs a Public "
        "Gateway. A control plane without a public IP address is not possible."
    ),
    "kapsule-user-updates": (
        "Scaleway manages the control plane and provides the images of the nodes. The user is "
        "expected to apply patches and security updates to the cluster regularly and advised to "
        "replace each node within 30 days. AWS maintains the infrastructure under Fargate tasks."
    ),
    "kapsule-volumes-one-zone": (
        "According to the documentation, a persistent volume is limited to its Availability Zone, "
        "and an application must replicate its data between volumes in different zones. An Amazon "
        "EFS file system can be accessed from several zones of a region."
    ),
    "network-acl-between-networks": (
        "The network ACL of a VPC has stateless rules and filters only between Private Networks. "
        "It has no rules at first, so that traffic flows freely. For traffic inside one Private "
        "Network the documentation names security groups, for Instances only."
    ),
    "network-gateway-zonal": (
        "A Public Gateway belongs to one zone and does not serve other zones when that zone fails. "
        "Several gateways can share a Private Network, but which one a resource uses depends on "
        "its operating system, and the pages differ on it. AWS also has NAT gateways that expand "
        "across zones."
    ),
    "network-no-flow-logs": (
        "The documentation does not describe flow logs of a VPC, and in Cockpit the VPC and "
        "Domains and DNS have no logs. Amazon VPC has flow logs of the traffic of network "
        "interfaces."
    ),
    "postgres-daily-backups": (
        "Automatic backups run once a day and are kept for 7 days by default; both are settings. A "
        "manual snapshot expires after 7 days by default too, while manual snapshots of RDS and "
        "Aurora do not expire."
    ),
    "postgres-ha-one-data-centre": (
        "Both nodes of a high-availability cluster are in the same data centre, in separate racks."
        " RDS Multi-AZ keeps the standby in a different Availability Zone, and Aurora keeps copies"
        " of the data across three."
    ),
    "postgres-no-private-filter": (
        "Access to a database on a Private Network cannot be limited by address. The list of "
        "allowed IPs applies only to the public endpoint, and by default it allows any address."
    ),
    "public-access-by-policy": (
        "The list of all available S3 requests and the settings of a bucket have none to block "
        "public access. The bucket stays private by a bucket policy without the principal *, which "
        "a person applies from the package (ADR-029)."
    ),
    "serverless-sql-backups": (
        "A backup runs automatically once a day and is kept for 7 days. The documentation does not"
        " describe a longer retention or a restore to any point in time, which Aurora offers "
        "within its retention period."
    ),
    "serverless-sql-one-region": (
        "The list of regions in the SDK of the platform holds only fr-par (Paris) for Serverless "
        "SQL Databases."
    ),
    "serverless-sql-public-access": (
        "Access can be limited by address with a condition of an IAM policy, and the condition "
        "supports only public IP addresses."
    ),
    "bucket-policy-allow-only": (
        "According to the documentation, a policy of version 2023-04-17 only allows: Deny "
        "statements are useless, and an unlisted principal loses access. IAM must allow the "
        "request too. A principal is a user or an application of Scaleway, or *. On AWS, IAM and "
        "bucket policies of one account add up."
    ),
    "container-no-fixed-egress": (
        "According to the documentation, it is not possible to guarantee static IP addresses for a "
        "container, and an external service has to allow all IP prefixes of Scaleway instead. A "
        "task of Amazon ECS can use the fixed address of a NAT gateway."
    ),
    "container-no-rollback": (
        "Versions and automatic rollback are not supported. After a failed deployment the previous "
        "container serves requests for up to 24 hours; then no requests are served until a "
        "deployment succeeds. Amazon ECS has an option that rolls a failed deployment back "
        "automatically."
    ),
    "container-no-workload-identity": (
        "The API has no field that gives the code of a container an identity, so access to other "
        "services needs an API key. An API key does not expire by default; a maximum duration of "
        "the organization applies to new keys only. A task role of Amazon ECS gives credentials to "
        "the containers of a task."
    ),
    "container-secrets-as-values": (
        "According to the documentation, secrets are environment variables with a value entered "
        "for the container or its namespace, not linked with Secret Manager yet. Amazon ECS can "
        "reference secrets in AWS Secrets Manager."
    ),
    "container-namespace-access": (
        "A private container is called with an IAM API key in a header, and a condition of the "
        "policy names a namespace, not one container. Creating a namespace also creates an IAM "
        "application with full access to Container Registry and to Messaging and Queuing."
    ),
    "container-logs-and-audit": (
        "The logs of a container go to Cockpit and are kept for 7 days by default, a setting from "
        "1 to 1825 days. According to the documentation, Serverless Containers is integrated with "
        "Audit Trail, but Container Registry is not yet."
    ),
    "kapsule-audit-logs-dedicated": (
        "The audit logs of the Kubernetes API are only available for a cluster with a dedicated "
        "control plane, and a downgrade to a shared one disables them."
    ),
    "kapsule-static-api-key": (
        "To read secrets from Secret Manager in a cluster, the documentation stores an API key of "
        "Scaleway in a secret of the cluster. An API key does not expire by default; a maximum "
        "duration of the organization applies to new keys only."
    ),
    "postgres-no-point-in-time-restore": (
        "The public API has no operation that restores a database to a point in time: it returns "
        "to a backup or snapshot that is still kept, by default one per day. RDS and Aurora "
        "restore to any point in time within the retention period."
    ),
    "postgres-migration": (  # it protects nothing here, but it says how the source is reached
        "Data comes in with a dump and restore, with downtime, or with logical replication into "
        "PostgreSQL 16 or higher. The replication reaches the source database through a public "
        "interface, even when the target has a private endpoint."
    ),
    "postgres-public-by-default": (
        "According to the OpenTofu provider, an instance gets a public endpoint when no Private "
        "Network is given, and a clone or a restore from a snapshot first gets one too. By default "
        "it allows any address."
    ),
    "postgres-password-only": (
        "A user of a database has a name and a password. The public API has no field for a login "
        "with IAM or Kerberos, for an automatic rotation of the password or for a link to Secret "
        "Manager. RDS and Aurora also have a login with IAM."
    ),
    "postgres-no-deletion-protection": (
        "The public API has no field that protects an instance against deletion. According to the "
        "documentation, backups and snapshots remain after the instance is deleted, until they "
        "expire or are deleted too. RDS refuses to delete an instance, and Aurora a cluster, with "
        "deletion protection turned on."
    ),
    "postgres-logs": (
        "According to the documentation, the parameter log_statement is set to none, and the "
        "extension pgaudit can record more. Logs are in Cockpit and are kept for 7 days by "
        "default, a setting from 1 to 1825 days."
    ),
    "serverless-sql-api-key-password": (
        "The login of a database is the identifier of an IAM user or application and the password "
        "is its secret API key."
    ),
    "network-security-groups-instances-only": (
        "Security groups are for Instances and belong to one zone. An Instance detached from its "
        "group returns to the default group of the zone, which is stateless when Scaleway creates "
        "it. On AWS a security group can also protect a database of RDS."
    ),
    "network-security-group-rules": (
        "A rule of a security group names a range of IP addresses; the API has no field for "
        "another security group, as AWS has. A Private Network interface takes one stateful group, "
        "which is set with the API or the CLI, not in the console."
    ),
    "network-no-public-access-block": (
        "The public API of VPC has no setting that blocks access from the internet, and a database "
        "can have a public and a private endpoint at once. AWS has VPC Block Public Access for the "
        "VPCs of an account."
    ),
    "network-peering-one-region": (
        "Two VPCs can only be peered in the same region. AWS also peers VPCs across regions."
    ),
}


def test_the_texts_on_protection_say_what_the_source_says() -> None:
    differences = CATALOGS["scaleway"].differences
    for key, words in {
        "bucket-tags-map": ("at most 10 per bucket", "50 tags"),
        "bucket-limits": (
            "at most 5 TB",
            "1,000 parts",
            "100 buckets",
            "3,000 GET or HEAD",
            "1,000 other",
            "48.8 TiB",
            "10,000 parts and 10,000 buckets",
        ),
        "container-single": ("one image", "no field for a second one"),
        "kapsule-no-udp-load-balancer": ("does not support UDP",),
        "postgres-storage-limit": (
            "15 TB",
            "17 September 2026 (fr-par) gives 10,000 GB",
            "64 TiB",
            "256 TiB",
        ),
        "postgres-iops-limit": ("5,000 or 15,000 IOPS",),
        "postgres-node-limit": (
            "17 September 2026",
            "48 vCPU and 256 GB",
            "of memory and requires high availability",
            "32 vCPU and 128 GB",
            "192 vCPU and 1,536 GiB",
        ),
        "postgres-connections": (
            "100 by default, from 50 to 10,000",
            "needs a restart",
            "17 September 2026",
            "up to 5,000",
        ),
        "postgres-read-replicas": (
            "at most 3 read replicas",
            "promoted by hand",
            "15 read replicas",
            "15 Aurora Replicas",
        ),
        "postgres-versions": (
            "14 (end of life on 12 November 2026)",
            "15, 16 and 17",
            "not 18",
            "17 September 2026",
        ),
        "network-gateway-limits": (
            "10 Gbps",
            "100,000 packets",
            "only IPv4",
            "100 Gbps and 10 million",
        ),
        "network-quotas": (
            "100 Private Networks",
            "255",
            "512 Instances",
            "50 DNS requests",
            "200 subnets",
            "per network interface, 1,024 packets",
            "No limit of custom routes is given.",
        ),
    }.items():
        assert [word for word in words if word not in differences[key].text] == [], key
    assert {key: differences[key].text for key in PINNED_TEXTS} == PINNED_TEXTS
    for key in ("bucket-request-logs-without-identity", "no-stolen-key-read-detection"):
        entry = differences[key]
        assert isinstance(entry, DifferenceFact)
        assert {"scw-bucket-logs", "scw-log-retention"} <= set(entry.sources)


def _protective(concerns: Mapping[str, tuple[str, ...]], outside: Mapping[str, str]) -> set[str]:
    """The facts about a parameter of a protective aspect, or with such an aspect by name."""
    parameters = frozenset().union(*PROTECTION_PARAMETERS.values())
    found = {key for key, concerned in concerns.items() if parameters & set(concerned)}
    return found | {key for key, place in outside.items() if place in PROTECTION_PARAMETERS}


def test_every_protective_fact_is_pinned_word_for_word() -> None:
    """The tables CONCERNS and OUTSIDE equal the catalogue in tests of their own."""
    hit = _protective({"a": ("backups", "size"), "b": ("limits",)}, {"c": "security", "d": "tags"})
    assert hit == {"a", "c"}
    assert _protective(CONCERNS, OUTSIDE) - set(PINNED_TEXTS) == set()


# The effects of a profile in the order of its aspects (n neutral, l loss, u unknown). There is no
# gain: a gain needs a reason with a source here, and no fact about the aspect (S22).
PROFILES = {
    (SERVERLESS, "managed-postgres"): "nnnllll",
    (SERVERLESS, "serverless-sql"): "llnnlll",
    ("ecs", "serverless-containers"): "lnnnlll",
    ("ecs", "kapsule"): "lllllll",
}
FIT = (
    "container-amd64-only, container-http-only, container-no-fixed-egress, container-single, "
    "container-size-limit, container-stateless"
)
LESS = "availability, durability, outside-infra, security"
# Aspects, conditions and weaker of each option chosen from several (S21, S29, P4).
RECOMMENDED = [
    [
        SERVERLESS,
        "fewest-changes",
        "managed-postgres",
        "compatibility, migration",
        "postgres-node-limit",
        "-",
    ],
    [
        SERVERLESS,
        "most-managed",
        "serverless-sql",
        "operations, scaling",
        "serverless-sql-scaling",
        LESS,
    ],
    ["ecs", "fewest-changes", "serverless-containers", "migration", FIT, "-"],
    ["ecs", "most-managed", "serverless-containers", "operations, scaling", FIT, "-"],
]
# Every fact outside the parameters: its protective aspect, or why it protects nothing. A new one
# joins one of them (S36 and condition 5 of the security review of part b).
OUTSIDE = {
    "bucket-policy-allow-only": "security",
    "bucket-request-logs-without-identity": "security",
    "container-logs-and-audit": "security",
    "container-namespace-access": "security",
    "container-no-rollback": "availability",
    "container-no-workload-identity": "security",
    "container-secrets-as-values": "security",
    "container-stateless": "durability",
    "kapsule-audit-logs-dedicated": "security",
    "kapsule-static-api-key": "security",
    "kapsule-user-updates": "security",
    "kapsule-volumes-one-zone": "durability",
    "network-no-flow-logs": "security",
    "network-peering-one-region": "availability",
    "no-policy-change-alarm": "security",
    "no-stolen-key-read-detection": "security",
    "postgres-logs": "security",
    "postgres-no-deletion-protection": "durability",
    "postgres-password-only": "security",
    "public-access-by-policy": "security",
    "serverless-sql-api-key-password": "security",
    "serverless-sql-one-region": "availability",
    "bucket-no-event-notifications": "notifications",
    "bucket-tags-map": "tags",
    "container-amd64-only": "architecture of the image",
    "container-http-only": "protocol",
    "container-single": "deployment",
    "kapsule-kubernetes-api": "deployment",
    "kapsule-no-udp-load-balancer": "protocol",
    "postgres-migration": "migration",
    "serverless-sql-migration": "migration",
    "serverless-sql-session-features": "features of a session",
}
# The text of every aspect that is not protective, word for word: a reader sees it next to a
# recommendation, and a sentence turned round can keep its key words.
PROFILE_TEXTS = {
    ("managed-postgres", "compatibility"): (
        "For strict compatibility with all features of PostgreSQL the documentation names this "
        "service instead of Serverless SQL Databases. Features of AWS alone, such as its "
        "extensions, are listed with the differences."
    ),
    ("managed-postgres", "migration"): (
        "Data comes in with a dump and restore, or without downtime with logical replication "
        "into PostgreSQL 16 or higher."
    ),
    ("managed-postgres", "operations"): (
        "A managed service: Scaleway provisions the database and handles its high availability "
        "and automated backups."
    ),
    ("managed-postgres", "scaling"): (
        "The node type is changed by hand, with several seconds of unavailability. Aurora "
        "serverless scales and pauses by itself."
    ),
    ("serverless-sql", "compatibility"): (
        "Temporary tables and PREPARE TRANSACTION are not supported. LISTEN, NOTIFY and advisory "
        "locks work without a guarantee, so code that relies on them has to change."
    ),
    ("serverless-sql", "migration"): (
        "Subscriptions cannot be created, so logical replication cannot bring the data in. The "
        "methods described use pg_dump and pg_restore and suit databases below about 100 GB."
    ),
    ("serverless-sql", "operations"): (
        "A fully managed database that scales its storage and compute; backups run automatically "
        "every day."
    ),
    ("serverless-sql", "scaling"): (
        "Compute follows the load by itself and stops when no query comes, as Aurora serverless "
        "does. The maximum is lower: 15 vCPU with 4 GB of memory each."
    ),
    ("serverless-containers", "compatibility"): (
        "The service must be one container of at most 6 vCPU and 12,228 MB, handle requests over "
        "HTTP, HTTP/2, WebSockets or gRPC, need no persistent local storage and no fixed "
        "outgoing address, and have an image for linux/amd64."
    ),
    ("serverless-containers", "migration"): (
        "The task definition is not used: its values, such as the port and memory, have to be "
        "entered again as settings of the container. An image that meets the conditions is used "
        "as it is, from Container Registry in the same project or from a public registry. There "
        "is no server to provision."
    ),
    ("serverless-containers", "operations"): (
        "There are no servers to provision, scale or maintain, as with Fargate."
    ),
    ("serverless-containers", "scaling"): (
        "The platform starts and stops instances of the container with the load. Amazon ECS "
        "changes the number of tasks automatically by scaling policies."
    ),
    ("kapsule", "compatibility"): (
        "A Load Balancer service takes TCP traffic but not UDP. A cluster may have ARM nodes, "
        "and a stateful application can use persistent volumes."
    ),
    ("kapsule", "migration"): (
        "The task definition has to be written again for Kubernetes, and a cluster with its node "
        "pools has to be created first."
    ),
    ("kapsule", "operations"): (
        "Scaleway manages the control plane, but the user applies the patches and updates of the "
        "cluster and replaces its nodes. Fargate has no servers to maintain."
    ),
    ("kapsule", "scaling"): (
        "The user chooses the type and number of the nodes of a pool, or the minimum and maximum "
        "for its autoscaling. Fargate has no servers to choose or scale."
    ),
}


def _aspects() -> Iterator[tuple[EquivalentOption, str, AspectEffect | ProtectionEffect]]:
    for option in (option for e in EQUIVALENTS.values() for option in e.options):
        yield from ((option, aspect, entry) for aspect, entry in option.profile or ())


def test_the_profiles_and_the_recommendations() -> None:
    """The criterion of Z2.7b.1c: every recommendation, equal to the tables of the docs."""
    chosen, effects = [], {}
    for service, equivalent in EQUIVALENTS.items():
        for option in equivalent.options:
            if option.profile is not None:
                effects[service, option.id] = "".join(e.effect[0] for _, e in option.profile)
        for priority, entry in equivalent.recommended.items():
            assert entry is not None, (service, priority)
            lists = (entry.aspects, entry.conditions, entry.weaker)
            row = [service, priority, entry.option, *(", ".join(x) or "-" for x in lists)]
            if len(equivalent.options) > 1:
                chosen.append(row)
            else:  # no choice: no reason, no condition and nothing weaker
                assert row[2:] == [equivalent.options[0].id, "-", "-", "-"], service
    assert (effects, chosen) == (PROFILES, RECOMMENDED)
    texts = {(o.id, aspect): e.text for o, aspect, e in _aspects() if isinstance(e, AspectEffect)}
    assert texts == PROFILE_TEXTS
    table = DOCS.read_text(encoding="utf-8").split("| AWS service | Priority |", 1)[1]
    rows = table.split("\n\n", 1)[0].replace("`", "").replace("\u2013", "-").splitlines()[2:]
    assert [row.strip("| ").split(" | ") for row in rows] == chosen


def test_every_fact_outside_the_parameters_has_its_place() -> None:
    differences = CATALOGS["scaleway"].differences
    facts = {k for k, d in differences.items() if isinstance(d, DifferenceFact) and not d.concerns}
    assert facts == set(OUTSIDE)
    reasons = {"migration", "tags", "notifications", "architecture of the image", "protocol"}
    reasons |= {"deployment", "features of a session"}  # the only ones that protect nothing
    assert set(OUTSIDE.values()) <= reasons | set(PROTECTION_PARAMETERS)
    for option, aspect, entry in _aspects():
        if isinstance(entry, ProtectionEffect):
            belong = {key for key in option.differences if OUTSIDE.get(key) == aspect}
            assert set(entry.differences) & facts == belong, (option.id, aspect)


# The rows about logs, by name. The one about the audit logs of a cluster is not here: they are its
# subject.
LOG_ROWS = (
    "bucket-request-logs-without-identity",
    "container-logs-and-audit",
    "network-no-flow-logs",
    "no-policy-change-alarm",
    "no-stolen-key-read-detection",
    "postgres-logs",
)


def test_the_prose_of_the_docs() -> None:
    """Conditions 1 and 14: the rows about logs promise and deny no more than the catalogue; the
    number of entries and the rule of full are the ones of the data."""
    docs = DOCS.read_text(encoding="utf-8")
    assert f"({len(SCALEWAY_DIFFERENCES)} entries)" in docs
    assert "of the scope `platform`; every [parameter](#parameters) is `same`;" in docs
    for key in LOG_ROWS:
        (row,) = re.findall(rf"^\| `{key}` .*$", docs, re.M)
        # pgaudit is the name of an extension, not a promise of audit logs.
        words = r"(?<!pg)audit(?! trail)|immutable|complete|cannot be detected|access logs|later"
        row = row.replace(f"`{key}`", "").replace("scw-audit-trail", "")
        assert not re.search(words, row, re.I), key
    # Condition Bb2 and the reasons of the parameters that do not apply.
    for sentence in (
        "It does not say what `infra` sets,",
        "for `s3` the size of an object, the parts of an upload, the number of buckets and the "
        "rate of requests;",
        "for the databases the storage and its IOPS, the connections and the read replicas;",
        "for `vpc` the numbers of networks, routes, rules of a network ACL and resources in a "
        "network, the throughput and packets of the gateway and the DNS requests;",
        "for `ecs` the vCPU and memory of a task and the duration of a request.",
        "| `s3`: a bucket has no size to choose; `vpc`: a network has no class |",
        "| `vpc`: holds no data; `ecs`: the data of a service lie in other services |",
        "| encryption at rest and its key | `vpc`: holds no data |",
        "| `s3`, `vpc`, `ecs`: no engine with versions to choose |",
        "`milestone` and `parameters` equal to `null` |",
        # Conditions S27, S37 and Ac7.
        "are an assessment of the authors of the catalogue**: they weigh only the aspects below, "
        "and they are not an assessment of compliance with any regulation. The catalogue has no "
        "prices",
        "that the **first** option does not have. It says that a loss is another one, not that it "
        "is larger, and an empty list does not mean that nothing is lost",
        "a limit of the tool and not a fault of the option",
        "`fewest-changes` means the fewest changes in the code, the queries and the definition",
        "The protective aspects are never a `gain` and never a reason. `security` covers the "
        "parameters `encryption` and `private-network`, and also logs, public access and",
        "When the first option has `loss` or `unknown` and another one has `neutral`, the "
        "catalogue does not load.",
        "`conditions` are facts a service must fit before the recommendation holds",
        "`durability` covers `backups`, the durability of data, such as local storage and volumes, "
        "and the protection of an instance against deletion;",
        "with a `loss` of `compatibility` cannot be recommended for `fewest-changes` without them",
    ):
        assert sentence in docs, sentence
    # Encryption of a database is an option: the title says no more than the text.
    assert CATALOGS["scaleway"].sources["scw-rdb-concepts"].title == (
        "Scaleway Managed Databases concepts: allowed IPs only for public endpoints, open to any "
        "address by default; encryption at rest an option activated per instance, never disabled "
        "again, with a key Scaleway manages; no encryption of logical backups; Block Storage with "
        "5,000 and 15,000 IOPS"
    )
