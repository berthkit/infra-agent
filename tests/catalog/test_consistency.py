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
from collections.abc import Iterator
from importlib.metadata import version as installed_version
from pathlib import Path
from typing import Annotated, Any, get_args, get_origin

import pytest
from pydantic import BaseModel

from catalog.catalog_data import AWS_ALLOWED, SCALEWAY_BUCKET_ALLOWED, data
from infra.adapters.catalog import load_catalogs
from infra.domain.catalog.allowed_types import TYPE_MODES
from infra.domain.catalog.models import (
    Catalog,
    DifferenceBoundary,
    FieldAny,
    FieldRange,
    FieldSizes,
    FieldUnsupported,
    FieldValues,
    FieldVersions,
    ModuleSupport,
    PlannedSupport,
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
DOCS = Path(__file__).resolve().parents[2] / "docs" / "catalog.md"


def test_the_differences_of_scaleway() -> None:
    """The criterion: the set of identifiers, each with its kind and scope; AWS has none; the
    keys of every packaged file are sorted (invariant 11)."""
    differences = CATALOGS["scaleway"].differences
    assert {key: (d.kind, d.scope) for key, d in differences.items()} == SCALEWAY_DIFFERENCES
    assert len(SCALEWAY_DIFFERENCES) == 13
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
    same kind and scope."""
    text = DOCS.read_text(encoding="utf-8")
    section = text.split("## Platform differences", 1)[1].split("\n## ", 1)[0]
    rows = re.findall(r"^\| `([a-z0-9-]+)` \| (fact|boundary) \| `?([a-z]+)`? \|", section, re.M)
    assert {key: (kind, scope) for key, kind, scope in rows} == SCALEWAY_DIFFERENCES
    assert len(rows) == len(SCALEWAY_DIFFERENCES)


def test_each_source_of_scaleway_names_what_it_says() -> None:
    """Review r1, condition 3: a source of an absence names what the page does not hold."""
    titles = {key: source.title for key, source in CATALOGS["scaleway"].sources.items()}
    for key, words in {
        "scw-s3-api": ("all available", "PublicAccessBlock", "Logging"),
        "scw-audit-trail": ("Object Storage", "Not integrated yet"),
        "scw-bucket-ops": ("PutBucketTagging", "without limits"),
        "scw-lifecycle": ("Expiration", "NoncurrentVersionExpiration"),
        "tf-scw-bucket": ("2.92.1", "never return", "noncurrent_days", "map"),
    }.items():
        for word in words:
            assert word in titles[key], (key, word)
