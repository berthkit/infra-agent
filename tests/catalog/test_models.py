"""The models of a catalogue file (plan Z1.3.4, D2, D3, D5; review r1, conditions 2, 8, 13, 15).

Each rule of the model has a hit (an edit of the packaged data that it rejects) and a
miss (the packaged data and edits it accepts). The data are the real files, so a rule
that would reject them fails here first.
"""

import datetime as dt
from collections.abc import Callable
from types import MappingProxyType
from typing import Any

import pytest
from pydantic import ValidationError

from catalog.catalog_data import catalog, data, postgres_fields, text
from infra.domain.catalog.models import (
    DIFFERENCE_PLATFORM,
    Catalog,
    FieldRange,
    FieldSizes,
    FieldVersions,
    ModuleSupport,
)
from infra.domain.catalog.parse import parse_catalog
from infra.domain.spec.platform import COMPONENT_TYPES, catalog_problems

Edit = Callable[[Any], None]


def _set(path: tuple[str | int, ...], value: object) -> Edit:
    def edit(value_of: Any) -> None:
        node = value_of
        for step in path[:-1]:
            node = node[step]
        node[path[-1]] = value

    return edit


def _drop(path: tuple[str | int, ...]) -> Edit:
    def edit(value_of: Any) -> None:
        node = value_of
        for step in path[:-1]:
            node = node[step]
        del node[path[-1]]

    return edit


PG = ("components", "postgres", "supported", "fields")
SIZE = (*PG, "size", "sizes", "small")
VERSIONS = (*PG, "version", "versions")
SCW = ("regions",)


def _add_version_18(value: Any) -> None:
    postgres_fields(value)["version"]["versions"]["18"] = {
        "standardSupportEnd": dt.date(2031, 2, 28)
    }


def _add_version_18_to_every_class(value: Any) -> None:
    _add_version_18(value)
    for node in postgres_fields(value)["size"]["sizes"].values():
        node["versions"] = [*node["versions"], "18"]


REJECTED: dict[str, Edit] = {
    "unknown top-level key": _set(("budget",), 1),
    "unknown key in an assessment": _set((*PG, "storageGb", "step"), 5),
    # Review r1, condition 15: the axis equivalent comes with Z2.7b.1.
    "the axis equivalent before Z2.7b.1": _set(
        ("components", "bucket", "equivalent"), {"kind": "full"}
    ),
    "a note without a value is not a default": _drop((*PG, "version", "note")),
    "planned with fields": _set(
        ("components", "bucket", "supported"),
        {"status": "planned", "milestone": "MD.3", "fields": {}},
    ),
    "planned without a milestone": _set(
        ("components", "bucket", "supported"), {"status": "planned"}
    ),
    "a milestone of another form": _set(
        ("components", "bucket", "supported"), {"status": "planned", "milestone": "Z1.3"}
    ),
    "a source that does not exist": _set((*PG, "storageGb", "sources"), ["rds-ghost"]),
    "an unused source": _set(
        ("sources", "unused"),
        {"title": "Unused", "ref": "https://example.com/unused", "read": dt.date(2026, 11, 25)},
    ),
    "an assessment without sources": _set((*PG, "storageGb", "sources"), []),
    "a repeated source": _set((*PG, "storageGb", "sources"), ["rds-storage", "rds-storage"]),
    "min greater than max": _set((*PG, "storageGb", "min"), 70000),
    "min as text": _set((*PG, "storageGb", "min"), "20"),
    "a unit outside the list": _set((*PG, "storageGb", "unit"), "TB"),
    "a module of another platform": _set(
        ("components", "postgres", "supported", "module"), "scaleway/rds-postgres"
    ),
    "a module without a platform": _set(
        ("components", "postgres", "supported", "module"), "rds-postgres"
    ),
    "a tool version of another form": _set(
        ("components", "postgres", "supported", "minToolVersion"), "0.1"
    ),
    "vcpu as text": _set((*SIZE, "vcpu"), "2"),
    "burstable as text": _set((*SIZE, "burstable"), "false"),
    "a class version as a number": _set((*SIZE, "versions"), [15, 16, 17]),
    "a repeated class version": _set((*SIZE, "versions"), ["15", "15", "16", "17"]),
    # Review r1, condition 2: 18 without a source for the classes fails the load.
    "a version no class supports": _add_version_18,
    "a support end as text": _set((*VERSIONS, "15", "standardSupportEnd"), "2028-02-29"),
    "a support end with a time": _set(
        (*VERSIONS, "15", "standardSupportEnd"), dt.datetime(2028, 2, 29, tzinfo=dt.UTC)
    ),
    "a note that is not ASCII": _set((*PG, "storageGb", "note"), "Dysk w GiB, więcej niż GB."),
    "a note with a line break": _set((*PG, "storageGb", "note"), "one\ntwo"),
    "a note longer than 300 characters": _set((*PG, "storageGb", "note"), "x" * 301),
    "a source with a space": _set(("sources", "rds-storage", "ref"), "https://docs.aws/a b"),
    "a source over plain http": _set(("sources", "rds-storage", "ref"), "http://docs.aws/a"),
    "a read date as text": _set(("sources", "rds-storage", "read"), "2026-11-25"),
    "an empty component map": _set(("components",), {}),
    "a platform outside the list": _set(("platform",), "gcp"),
    "an unknown cost source": _set(("cost", "source"), "free"),
}


@pytest.mark.parametrize("name", sorted(REJECTED))
def test_the_model_rejects(name: str) -> None:
    value = data()
    REJECTED[name](value)
    with pytest.raises(ValidationError):
        catalog(value)


def _planned_bucket(value: Any) -> None:
    value["components"]["bucket"]["supported"] = {"status": "planned", "milestone": "M5.9"}
    for source in ("tf-aws-s3-versioning", "tf-aws-s3-lifecycle"):
        del value["sources"][source]


ACCEPTED: dict[str, Edit] = {
    "the packaged data": lambda value: None,
    "min equal to max": _set((*PG, "storageGb", "min"), 65536),
    "18 with a source for every class": _add_version_18_to_every_class,
    "a planned type": _planned_bucket,
    "a source at a repository tag": _set(
        ("sources", "rds-storage", "ref"), "owner/repo@v1.2.3:path/to/file.md"
    ),
}


@pytest.mark.parametrize("name", sorted(ACCEPTED))
def test_the_model_accepts(name: str) -> None:
    value = data()
    ACCEPTED[name](value)
    assert isinstance(catalog(value), Catalog)


def _scaleway_region(value: Any) -> None:
    value["regions"]["dataClasses"]["personal"]["regions"] = ["fr-par", "eu-west-1"]


def _scaleway_any_class(value: Any) -> None:
    value["regions"]["dataClasses"]["internal"] = {"kind": "any"}


@pytest.mark.parametrize("edit", [_scaleway_region, _scaleway_any_class])
def test_a_class_of_data_lists_known_regions_only(edit: Edit) -> None:
    value = data("scaleway")
    edit(value)
    with pytest.raises(ValidationError):
        catalog(value)
    assert isinstance(catalog(data("scaleway")), Catalog)


# --- Regions.allows (plan Z1.3.5, D4; review r1, condition 6) ----------------------------


def test_allows_on_the_regions_of_aws() -> None:
    regions = catalog(data()).regions
    assert regions.allows("internal", "us-east-2")  # any
    assert regions.allows("personal", "eu-west-1")  # on the list
    assert not regions.allows("personal", "eu-west-2")  # London: not a state of the EU
    assert not regions.allows("personal", "eu-central-2")  # Zurich
    assert not regions.allows("secret", "eu-west-1")  # no entry: fail-closed


def test_allows_on_the_regions_of_the_eu_provider() -> None:
    """The decision the EU variant of spec.cloud reads (SPEC-REGION-002, plan Z1.2.8c)."""
    regions = catalog(data("scaleway")).regions
    for region in ("fr-par", "it-mil", "nl-ams", "pl-waw"):
        assert regions.allows("personal", region)
        assert regions.allows("internal", region)
    assert not regions.allows("personal", "eu-west-1")
    value = data("scaleway")
    del value["regions"]["dataClasses"]["personal"]
    assert not catalog(value).regions.allows("personal", "fr-par")


# --- the text of a file -------------------------------------------------------------------


def _replace_once(old: str, new: str) -> str:
    source = text("aws")
    assert old in source, old
    return source.replace(old, new, 1)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # Condition 8: one form of a date; a quoted date and a time are errors.
        ("read: 2026-11-25", 'read: "2026-11-25"'),
        ("read: 2026-11-25", "read: 2026-11-25 10:00:00"),
        ("standardSupportEnd: 2028-02-29", 'standardSupportEnd: "2028-02-29"'),
        # A version key without quotes is a number.
        ('"15":\n', "15:\n"),
        # Condition 13: a repeated key is an error, not the last value.
        ('platform: "aws"\n', 'platform: "aws"\nplatform: "aws"\n'),
        # Not YAML at all.
        ('kind: "Catalog"\n', 'kind: "Catalog\n'),
    ],
    ids=["quoted read", "read with a time", "quoted end", "version as number", "repeat", "yaml"],
)
def test_the_text_of_a_file_has_one_form(old: str, new: str) -> None:
    with pytest.raises(ValueError):  # ValidationError and the YAML error alike
        parse_catalog(_replace_once(old, new))


def test_the_packaged_texts_parse() -> None:
    for platform in ("aws", "scaleway"):
        assert parse_catalog(text(platform)).platform == platform


# --- immutability (condition 6) ------------------------------------------------------------


def test_the_mappings_of_a_catalogue_are_read_only() -> None:
    aws = catalog(data())
    supported = aws.components["postgres"].supported
    assert isinstance(supported, ModuleSupport)
    size = supported.fields["size"]
    version = supported.fields["version"]
    assert isinstance(size, FieldSizes)
    assert isinstance(version, FieldVersions)
    for mapping in (
        aws.sources,
        aws.components,
        aws.regions.data_classes,
        supported.fields,
        size.sizes,
        version.versions,
    ):
        assert isinstance(mapping, MappingProxyType)
        with pytest.raises(TypeError):
            mapping["x"] = None  # type: ignore[index]
    with pytest.raises(ValidationError):
        aws.platform = "scaleway"  # type: ignore[misc]
    storage = supported.fields["storageGb"]
    assert isinstance(storage, FieldRange)
    assert isinstance(storage.sources, tuple)


# --- the lists of allowed types (plan Z1.3.3b, D1; review r1, conditions 4, 5) ------------

MODULES = ("modules",)
BUCKET_LIST = (*MODULES, "aws/s3-bucket")


def _entry(**lists: list[str]) -> dict[str, Any]:
    return {
        "managed": lists.get("managed", []),
        "data": lists.get("data", []),
        "ephemeral": lists.get("ephemeral", []),
        "withData": lists.get("withData", []),
        "sources": ["tf-aws-types"],
        "note": None,
    }


def _bucket_in_postgres(*, with_data: bool) -> Edit:
    """aws_s3_bucket also in the module of postgres, with data there or not (plan Z1.8.1, D6)."""

    def edit(value: Any) -> None:
        node = value["modules"]["aws/rds-postgres"]
        node["managed"] = sorted([*node["managed"], "aws_s3_bucket"])
        if with_data:
            node["withData"] = sorted([*node["withData"], "aws_s3_bucket"])

    return edit


def _reversed(mode: str) -> Edit:
    def edit(value: Any) -> None:
        node = value["modules"]["aws/s3-bucket"]
        node[mode] = list(reversed(node[mode]))

    return edit


def _lists_from_another_source(value: Any) -> None:
    for entry in value["modules"].values():
        entry["sources"] = ["vpc-cidr"]  # tf-aws-types is then used by nothing


LIST_REJECTED: dict[str, Edit] = {
    # Condition 5: no default, the section is required.
    "no section modules": _drop(MODULES),
    "modules as a list": _set(MODULES, []),
    # The criterion: a module of the axis supported without a list.
    "a module without its list": _drop((*MODULES, "aws/rds-postgres")),
    "another module without its list": _drop((*MODULES, "aws/vpc-baseline")),
    "an entry without any type": _set(BUCKET_LIST, _entry()),
    "a list of another platform": _set((*MODULES, "scaleway/object-bucket"), _entry(managed=["x"])),
    "a key that is not a module": _set(
        (*MODULES, "s3-bucket"), _entry(managed=["aws_s3_bucket"], withData=["aws_s3_bucket"])
    ),
    "an unsorted list": _reversed("managed"),
    "an unsorted data list": _reversed("data"),
    "a repeated type": _set(
        (*BUCKET_LIST, "data"), ["aws_caller_identity", "aws_caller_identity", "aws_region"]
    ),
    "a wildcard": _set((*BUCKET_LIST, "managed"), ["aws_*"]),
    "a capital": _set((*BUCKET_LIST, "managed"), ["Aws_s3_bucket"]),
    "a dot": _set((*BUCKET_LIST, "managed"), ["aws.s3_bucket"]),
    "a leading digit": _set((*BUCKET_LIST, "managed"), ["3s_bucket"]),
    "a double underscore": _set((*BUCKET_LIST, "managed"), ["aws__s3_bucket"]),
    "a trailing underscore": _set((*BUCKET_LIST, "managed"), ["aws_s3_bucket_"]),
    "an empty name": _set((*BUCKET_LIST, "managed"), [""]),
    "a name of 129 characters": _set((*BUCKET_LIST, "managed"), ["a" * 129]),
    "a list as text": _set((*BUCKET_LIST, "managed"), "aws_s3_bucket"),
    "a type as a number": _set((*BUCKET_LIST, "managed"), [1]),
    "a mode named resource": _set((*BUCKET_LIST, "resource"), ["aws_s3_bucket"]),
    "a list without sources": _set((*BUCKET_LIST, "sources"), []),
    "a list with an unknown source": _set((*BUCKET_LIST, "sources"), ["tf-aws-ghost"]),
    "the source of the lists unused": _lists_from_another_source,
    "a note that is not ASCII": _set((*BUCKET_LIST, "note"), "Lista przewidziana, poprawią ją."),
    # Plan Z1.8.1, D6, C14: withData is a subset of managed, the same in every module.
    "withData outside managed": _set((*BUCKET_LIST, "withData"), ["aws_db_instance"]),
    "withData of a data source": _set((*BUCKET_LIST, "withData"), ["aws_caller_identity"]),
    "withData as text": _set((*BUCKET_LIST, "withData"), "aws_s3_bucket"),
    "withData repeated": _set((*BUCKET_LIST, "withData"), ["aws_s3_bucket", "aws_s3_bucket"]),
    "withData as null": _set((*BUCKET_LIST, "withData"), None),
    "a type with data in one module only": _bucket_in_postgres(with_data=False),
    **{
        f"an entry without {key}": _drop((*BUCKET_LIST, key))
        for key in ("managed", "data", "ephemeral", "withData", "sources", "note")
    },
}


@pytest.mark.parametrize("name", sorted(LIST_REJECTED))
def test_the_model_rejects_a_list(name: str) -> None:
    value = data()
    LIST_REJECTED[name](value)
    with pytest.raises(ValidationError):
        catalog(value)


LIST_ACCEPTED: dict[str, Edit] = {
    # D1: a module outside the components, such as one of bootstrap (O3).
    "a module outside the components": _set(
        (*MODULES, "aws/state-backend"),
        _entry(managed=["aws_s3_bucket"], withData=["aws_s3_bucket"]),
    ),
    # Condition 4: one empty mode is allowed, as long as the entry allows a type.
    "an empty mode": _set((*BUCKET_LIST, "data"), []),
    "a module with data sources only": _set(
        (*MODULES, "aws/lookup"), _entry(data=["aws_caller_identity"])
    ),
    # ADR-002: an ephemeral type is a list entry like any other.
    "an ephemeral type": _set((*BUCKET_LIST, "ephemeral"), ["aws_secretsmanager_secret_version"]),
    "a type planned again keeps its list": _planned_bucket,
    # Plan Z1.8.1, D6: a type with data in two modules, with data in both.
    "a type with data in two modules": _bucket_in_postgres(with_data=True),
    "a module without types with data": _set((*BUCKET_LIST, "withData"), []),
}


def test_a_type_with_data_in_one_module_only_is_named() -> None:
    value = data()
    _bucket_in_postgres(with_data=False)(value)
    with pytest.raises(ValidationError, match="withData of every module") as caught:
        catalog(value)
    assert "aws/rds-postgres aws_s3_bucket" in str(caught.value)


@pytest.mark.parametrize("name", sorted(LIST_ACCEPTED))
def test_the_model_accepts_a_list(name: str) -> None:
    value = data()
    LIST_ACCEPTED[name](value)
    assert isinstance(catalog(value), Catalog)


def test_the_message_names_the_module_without_a_list() -> None:
    value = data()
    del value["modules"]["aws/rds-postgres"]
    for source in ("tf-aws-db-delete", "tf-aws-kms-delete"):
        del value["sources"][source]
    with pytest.raises(
        ValidationError, match=r"without a list of allowed types in modules: aws/rds-postgres"
    ):
        catalog(value)


def test_the_eu_bucket_asks_for_its_list() -> None:
    """O8: the bucket of the EU provider has status module (Z1.3.4b), so neither the section
    modules nor its list may go."""
    value = data("scaleway")
    del value["modules"]
    with pytest.raises(ValidationError):
        catalog(value)
    value = data("scaleway")
    del value["modules"]["scaleway/bucket"]
    del value["sources"]["tf-scw-types"]
    del value["sources"]["tf-scw-bucket-destroy"]
    with pytest.raises(ValidationError, match="in modules: scaleway/bucket"):
        catalog(value)


def test_the_eu_provider_with_only_planned_types() -> None:
    """Condition 5: modules: {} is explicit and loads while every type is planned."""
    value = data("scaleway")
    value["components"]["bucket"]["supported"] = {"status": "planned", "milestone": "MD.3"}
    value["modules"] = {}
    for source in ("tf-scw-types", "scw-lifecycle", "tf-scw-bucket-destroy"):
        del value["sources"][source]
    assert dict(catalog(value).modules) == {}


# --- differences of the platform (plan Z1.3.4b, D4; review r1, condition 8) ---------------

DIFFS = ("differences",)
FACT = {"kind": "fact", "scope": "bucket", "text": "A fact.", "sources": ["vpc-cidr"]}
BOUNDARY = {"kind": "boundary", "scope": "platform", "text": "A boundary (ADR-029)."}


def _with(key: str, entry: dict[str, Any]) -> Edit:
    return _set((*DIFFS, key), entry)


DIFFERENCE_REJECTED: dict[str, Edit] = {
    "no section differences": _drop(DIFFS),
    "differences as a list": _set(DIFFS, []),
    "a fact without sources": _with("x-fact", {k: v for k, v in FACT.items() if k != "sources"}),
    "a fact with empty sources": _with("x-fact", {**FACT, "sources": []}),
    "a fact with a source that does not exist": _with("x-fact", {**FACT, "sources": ["ghost"]}),
    "a boundary with sources": _with("x-boundary", {**BOUNDARY, "sources": ["vpc-cidr"]}),
    "an unknown kind": _with("x-other", {**BOUNDARY, "kind": "gap"}),
    "an identifier with a capital": _with("X-boundary", BOUNDARY),
    "an identifier with an underscore": _with("x_boundary", BOUNDARY),
    "a text that is not ASCII": _with("x-boundary", {**BOUNDARY, "text": "Granica narzędzia."}),
    "a text longer than 300 characters": _with("x-boundary", {**BOUNDARY, "text": "x" * 301}),
    "a scope outside its pattern": _with("x-boundary", {**BOUNDARY, "scope": "Bucket"}),
    "an entry without a scope": _with(
        "x-boundary", {k: v for k, v in BOUNDARY.items() if k != "scope"}
    ),
}


@pytest.mark.parametrize("name", sorted(DIFFERENCE_REJECTED))
def test_the_model_rejects_a_difference(name: str) -> None:
    value = data()
    DIFFERENCE_REJECTED[name](value)
    with pytest.raises(ValidationError):
        catalog(value)


def test_a_source_only_a_fact_used_must_go_with_it() -> None:
    """The sources of a fact count as used: without the facts that name scw-s3-api the
    source is unused, and the catalogue does not load."""
    value = data("scaleway")
    for key in ("public-access-by-policy", "no-stolen-key-read-detection"):
        del value["differences"][key]
    with pytest.raises(ValidationError, match="every entry of sources must be used"):
        catalog(value)
    del value["sources"]["scw-s3-api"]
    assert isinstance(catalog(value), Catalog)


def test_the_model_accepts_differences() -> None:
    assert dict(catalog(data()).differences) == {}
    value = data()
    value["differences"] = {"x-boundary": BOUNDARY, "x-fact": FACT}
    differences = catalog(value).differences
    assert isinstance(differences, MappingProxyType)
    assert [d.kind for d in differences.values()] == ["boundary", "fact"]


@pytest.mark.parametrize(
    ("scope", "problem"),
    [
        ("platform", False),
        ("network", False),
        ("postgres", False),
        ("bucket", False),
        ("public", True),
    ],
)
def test_the_scope_of_a_difference(scope: str, problem: bool) -> None:
    """The scope is the platform or a type of spec.yaml; anything else fails the load."""
    value = data()
    value["differences"] = {"x-boundary": {**BOUNDARY, "scope": scope}}
    expected = (
        ["aws differences x-boundary: the scope public is neither platform nor a type of component"]
        if problem
        else []
    )
    assert catalog_problems(catalog(value)) == expected


def test_platform_is_not_a_type_of_component() -> None:
    """Review r1, condition 8: the reserved word never collides with a type."""
    assert DIFFERENCE_PLATFORM not in COMPONENT_TYPES


def test_the_lists_are_read_only() -> None:
    aws = catalog(data())
    assert isinstance(aws.modules, MappingProxyType)
    with pytest.raises(TypeError):
        aws.modules["aws/x"] = aws.modules["aws/s3-bucket"]  # type: ignore[index]
    bucket = aws.modules["aws/s3-bucket"]
    assert isinstance(bucket.managed, tuple)
    assert bucket.of("data") == bucket.data
    assert next(iter(bucket.types())) == ("managed", "aws_cloudwatch_dashboard")
    with pytest.raises(ValidationError):
        bucket.managed = ()
