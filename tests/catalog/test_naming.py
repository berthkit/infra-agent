"""The section naming of a catalogue (plan Z1.3.6, D2, D4, D10; review r1, conditions 9, 10;
plan Z1.3.4c, D2-D4).

Hits are edits of the packaged data that the model or ``catalog_problems`` rejects; misses
are the packaged files and edits they accept.
"""

import json
from collections.abc import Callable
from importlib.metadata import version as installed_version
from importlib.resources import files
from typing import Any

import pytest
from pydantic import ValidationError

from catalog.catalog_data import catalog, data
from infra.adapters.catalog import load_catalogs
from infra.domain.catalog.models import NAME_KINDS, Naming
from infra.domain.naming import MIN_LOGICAL, logical_limits
from infra.domain.spec.platform import COMPONENT_TYPES, catalog_problems

Edit = Callable[[Any], None]
CATALOGS = load_catalogs()


def _naming(value: Any) -> Any:
    return value["naming"]


def _hit(edit: Edit) -> Any:
    value = data()
    edit(value)
    return value


REJECTED: dict[str, Edit] = {
    "an unknown field of a kind": lambda v: _naming(v)["kinds"]["base"].update(extra=1),
    "an unknown kind": lambda v: _naming(v)["kinds"].update(other=_naming(v)["kinds"]["base"]),
    "a kind of a component outside the kinds": lambda v: _naming(v)["components"].update(
        network=["base", "vpc"]
    ),
    "a repeated kind of a component": lambda v: _naming(v)["components"].update(
        network=["base", "base"]
    ),
    "a region on both lists": lambda v: _naming(v)["bucketNamespace"]["unsupported"].append(
        "eu-central-1"
    ),
    "a repeated unsupported region": lambda v: _naming(v)["bucketNamespace"].update(
        unsupported=["me-south-1", "me-south-1"]
    ),
    "another default namespace": lambda v: _naming(v)["bucketNamespace"].update(default="global"),
    "a source not in sources": lambda v: _naming(v)["kinds"]["role"].update(sources=["nowhere"]),
    "an unused source": lambda v: _naming(v)["kinds"]["role"].update(sources=["cw-dashboard"]),
    "a length as text": lambda v: _naming(v)["kinds"]["role"].update(maxLength="64"),
    "a reserved prefix with a capital": lambda v: _naming(v)["kinds"]["bucket"].update(
        reservedPrefixes=["Sthree-"]
    ),
    "no section at all": lambda v: v.pop("naming"),
    "another suffix of buckets": lambda v: _naming(v).update(bucketSuffix="project-id-6"),
    "no bucketSuffix": lambda v: _naming(v).pop("bucketSuffix"),
}


@pytest.mark.parametrize("name", REJECTED)
def test_the_model_rejects(name: str) -> None:
    with pytest.raises(ValidationError):
        catalog(_hit(REJECTED[name]))


def test_the_packaged_files_load_with_rules() -> None:
    """Plan Z1.3.4c: both platforms have rules; the EU provider only for the bucket, its one
    type with a module, and with the suffix of the project instead of a namespace."""
    aws, eu = CATALOGS["aws"].naming, CATALOGS["scaleway"].naming
    assert aws is not None and eu is not None
    assert tuple(aws.kinds) == NAME_KINDS
    assert (aws.bucket_namespace is not None, aws.bucket_suffix) == (True, None)
    assert tuple(eu.kinds) == ("bucket",)
    assert dict(eu.components) == {"bucket": ("bucket",)}
    assert (eu.bucket_namespace, eu.bucket_suffix) == (None, "project-id-8")
    assert eu.kinds["bucket"].within == "platform"
    for platform in ("aws", "scaleway"):
        assert catalog_problems(CATALOGS[platform]) == []


def _without_namespace(value: Any) -> None:
    _naming(value)["bucketNamespace"] = None
    for unused in ("s3-namespaces", "tf-aws-changelog"):
        del value["sources"][unused]


def test_a_platform_without_a_namespace_of_buckets() -> None:
    """Review r1, condition 9: the model takes rules of names without bucketNamespace; a
    bucket unique on the platform then needs the suffix of the project (plan Z1.3.4c, D4)."""
    value = _hit(_without_namespace)
    _naming(value)["bucketSuffix"] = "project-id-8"
    assert catalog(value).naming is not None
    assert catalog_problems(catalog(value)) == []
    naming = catalog(value).naming
    assert naming is not None
    assert logical_limits(naming)["bucket"] == 63 - 9


def test_a_planned_type_may_have_kinds_of_names_or_not() -> None:
    """Plan Z1.3.4c, D4 (a): only a type with a module needs them."""
    value = data("scaleway")
    assert catalog_problems(catalog(value)) == []
    _naming(value)["components"]["network"] = ["bucket"]
    assert catalog_problems(catalog(value)) == []


def _drop_database(value: Any) -> None:
    del _naming(value)["kinds"]["database"]
    del value["sources"]["rds-instance-id"]


PROBLEMS: dict[str, tuple[Edit, str]] = {
    "a type with a module without kinds": (
        lambda v: _naming(v)["components"].pop("bucket"),
        "aws naming bucket: a type with a module has no kinds of names",
    ),
    "a type outside the types": (
        lambda v: _naming(v)["components"].update(queue=["base"]),
        "aws naming queue: not a type of component",
    ),
    "the namespace and the suffix of buckets": (
        lambda v: _naming(v).update(bucketSuffix="project-id-8"),
        "aws naming: bucketNamespace and bucketSuffix exclude each other",
    ),
    "a bucket of the platform without either": (
        _without_namespace,
        "aws naming bucket: unique on the whole platform, so it needs bucketNamespace or "
        "bucketSuffix (ADR-021)",
    ),
    "a kind without rules": (
        _drop_database,
        "aws naming postgres: the kind database has no rules",
    ),
    "too little room for a bucket": (
        # 44 - len("-123456789012-ap-northeast-1-an") = 13 < 14
        lambda v: _naming(v)["kinds"]["bucket"].update(maxLength=44),
        "aws naming bucket: room for 13 characters of the logical part, fewer than the 14 a "
        "shortened name needs",
    ),
    "too little room for a role": (
        lambda v: _naming(v)["kinds"]["role"].update(maxLength=13),
        "aws naming role: room for 13 characters of the logical part, fewer than the 14 a "
        "shortened name needs",
    ),
}


@pytest.mark.parametrize("name", PROBLEMS)
def test_catalog_problems_of_naming(name: str) -> None:
    edit, problem = PROBLEMS[name]
    assert catalog_problems(catalog(_hit(edit))) == [problem]


def test_the_least_room_loads() -> None:
    """The boundary of D10: 45 leaves 14 for a bucket in a region of 14 characters."""
    value = _hit(lambda v: _naming(v)["kinds"]["bucket"].update(maxLength=45))
    assert catalog_problems(catalog(value)) == []
    naming = catalog(value).naming
    assert naming is not None
    assert logical_limits(naming)["bucket"] == MIN_LOGICAL == 14


def test_too_little_room_for_a_bucket_with_the_suffix_of_the_project() -> None:
    """Plan Z1.3.4c, review r1, condition 7: 22 - len("-<8 characters>") = 13 < 14."""
    value = data("scaleway")
    _naming(value)["kinds"]["bucket"]["maxLength"] = 22
    assert catalog_problems(catalog(value)) == [
        "scaleway naming bucket: room for 13 characters of the logical part, fewer than the 14 "
        "a shortened name needs"
    ]
    _naming(value)["kinds"]["bucket"]["maxLength"] = 23
    assert catalog_problems(catalog(value)) == []


def test_the_room_of_the_bucket_on_the_eu_provider() -> None:
    """Plan Z1.3.4c, D1: 63 - len("-<8 characters>") = 54."""
    naming = CATALOGS["scaleway"].naming
    assert naming is not None
    assert logical_limits(naming) == {"bucket": 54}


def test_the_eu_bucket_limit_is_an_assumption() -> None:
    """The criterion of Z1.3.4c, "the assumed limit" (D3): 63 with the FAQ as its source and
    a note that says it is assumed and tested in Z1.4.8 (invariant 4)."""
    eu = CATALOGS["scaleway"]
    assert eu.naming is not None
    bucket = eu.naming.kinds["bucket"]
    assert bucket.max_length == 63
    assert bucket.sources == ("scw-bucket-names",)
    assert "assumed" in (bucket.note or "") and "Z1.4.8" in (bucket.note or "")
    assert eu.sources["scw-bucket-names"].ref.endswith(":pages/object-storage/faq.mdx")
    assert "no length given" in eu.sources["scw-bucket-names"].title


def test_the_room_of_each_kind_on_aws() -> None:
    """Research F7: 63 - len("-<12 digits>-<14 characters>-an") = 32 for a bucket."""
    naming = CATALOGS["aws"].naming
    assert naming is not None
    assert logical_limits(naming) == {"base": 63, "bucket": 32, "database": 63, "role": 64}


def test_the_kinds_of_each_type_on_aws() -> None:
    """D2, DC4: one base name per component, a role only where the module has one."""
    naming = CATALOGS["aws"].naming
    assert naming is not None
    assert set(naming.components) == set(COMPONENT_TYPES)
    assert dict(naming.components) == {
        "network": ("base", "role"),
        "postgres": ("base", "database", "role"),
        "bucket": ("base", "bucket"),
    }
    limits = {kind: rules.max_length for kind, rules in naming.kinds.items()}
    assert limits == {"base": 63, "bucket": 63, "database": 63, "role": 64}
    scopes = {kind: rules.within for kind, rules in naming.kinds.items()}
    assert scopes == {
        "base": "account",
        "bucket": "platform",
        "database": "account-region",
        "role": "account",
    }


def _aws_partition() -> set[str]:
    """The regions of the partition aws in the botocore of uv.lock, without pseudo-regions."""
    text = files("botocore").joinpath("data", "partitions.json").read_text(encoding="utf-8")
    (aws,) = [p for p in json.loads(text)["partitions"] if p["id"] == "aws"]
    return {region for region in aws["regions"] if not region.endswith("-global")}


def test_the_regions_of_the_namespace_are_the_partition_aws() -> None:
    """Review r1, condition 10: disjoint lists whose union is the partition aws of botocore
    1.43.127; Bahrain and UAE are the unsupported ones (s3-namespaces)."""
    assert installed_version("botocore") == "1.43.127"
    naming = CATALOGS["aws"].naming
    assert naming is not None and naming.bucket_namespace is not None
    space = naming.bucket_namespace
    assert not set(space.regions) & set(space.unsupported)
    assert set(space.regions) | set(space.unsupported) == _aws_partition()
    assert space.unsupported == ("me-central-1", "me-south-1")
    assert list(space.regions) == sorted(space.regions)


def test_the_sources_of_the_unsupported_regions() -> None:
    """Review r1, condition 10: the source of the namespace and the sources that tie Bahrain
    and UAE to the codes of their regions."""
    aws = CATALOGS["aws"]
    naming = aws.naming
    assert naming is not None and naming.bucket_namespace is not None
    sources = naming.bucket_namespace.sources
    assert {"s3-namespaces", "aws-regions", "botocore-partitions"} <= set(sources)
    assert "except Bahrain and UAE" in aws.sources["s3-namespaces"].title
    regions = aws.sources["aws-regions"].title
    assert "me-south-1 Bahrain" in regions
    assert "me-central-1 United Arab Emirates" in regions
    note = naming.bucket_namespace.note or ""
    assert "botocore 1.43.127" in note
    assert "6.37.0" in note


def test_the_notes_of_the_kinds() -> None:
    """Decision 5 of 2026-11-26 and review r1, condition 16."""
    naming = CATALOGS["aws"].naming
    assert naming is not None
    base = naming.kinds["base"].note or ""
    assert "at most 37 characters" in base
    assert "never the bare base name" in base
    assert "the same number of parts" in base
    assert "frozen name" in (naming.kinds["bucket"].note or "")


def test_naming_is_read_only() -> None:
    naming = CATALOGS["aws"].naming
    assert isinstance(naming, Naming)
    with pytest.raises(TypeError):
        naming.kinds["other"] = naming.kinds["base"]  # type: ignore[index]
