"""The catalogue of one platform: what it supports for each type of component (plan Z1.3.4).

One file per platform (``src/infra/catalog/<platform>.yaml``, D1), read by the adapter
``infra.adapters.catalog`` and parsed here (``parse.py``). An entry of a type is an object
with one key, the axis ``supported`` of ADR-038: a module with the lowest version of infra
that carries it, or the milestone that plans it (D2, D5). The other axis, ``equivalent``, is
the section ``equivalents`` (below). The assessment of each field lies **within**
``supported``, because the rule of validation reads that axis only (ADR-038).

Every number, version, date, class and region has sources, and every source has the date
it was read (invariant 4). The models know nothing of the spec: whether the assessed
fields are the fields of the models of components is ``catalog_problems`` in
``infra.domain.spec.platform`` (D3). No field has a default: "none" is an explicit
``null``.

The models are strict (``"16"`` and ``16`` differ, a date is a YAML date without quotes)
and their mappings are read-only, so a catalogue loaded once stays the same (review r1 of
the plan, condition 6).

From Z1.3.3b the section ``modules``: for each module, the types of OpenTofu it may use in
each mode (ADR-002, ADR-045). Every module of the axis ``supported`` has an entry, a module
outside the components (bootstrap) may have one, and no entry holds a forbidden type
(``allowed_types.py``). A module without a list is an error of the catalogue, not a gap.

From Z1.3.6 the section ``naming``: the rules of each neutral kind of name, the kinds of
each type of component and the namespace of buckets (``infra.domain.naming``), or an
explicit ``null`` for a platform without them.

From Z1.3.6d the section ``tags``: the limits, characters and reserved prefixes of tags on
the platform, or an explicit ``null``; whether the tags ``infra:*`` fit them is
``catalog_problems`` (plan Z1.3.6d, D4).

From Z1.3.4b the section ``differences``: what the platform does differently from the others
beyond the assessment of a field (invariant 6), each entry under a fixed identifier. A
``fact`` of the platform has public sources; a ``boundary`` of infra in this phase comes from
an accepted ADR and has none. The scope is ``platform``, a type of component or an AWS
service of ``equivalents``, which ``catalog_problems`` checks (plan Z1.3.4b, D4).

From Z2.7b.1 the section ``equivalents``: for each AWS service of a closed list, what the
platform offers in its place, as one or more options in the order of their fit. The value of
an option follows from its differences and never from what infra deploys: ``full`` names no
fact, ``partial`` at least one, and ``none`` means no managed service of this kind.
Validation does not read the section.

From Z2.7b.1b each option gives the state of every parameter that applies to its service
(``SERVICE_PARAMETERS``), and each ``fact`` the parameters it ``concerns``. So ``full`` rests
on a proof for each parameter, not on a lack of differences.

From Z2.7b.1c a service with several options gives each a ``profile`` and recommends one of
them for each selection priority, an assessment of the authors of the catalogue.
``catalog_problems`` ties the protective aspects and ``weaker`` to the differences and states.

The section ``switches`` goes one level lower: for one setting of an AWS service, the state of
each option with a fact and its sources. It holds facts only: what a client loses is an
assessment and no key here, so an unknown key fails the load. Validation does not read it.
"""

import datetime as dt
from collections.abc import Iterator, Mapping
from types import MappingProxyType
from typing import Annotated, Literal, Self, get_args

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    Strict,
    StrictBool,
    model_validator,
)

from infra.domain.catalog.allowed_types import TYPE_MODES, TypeMode, TypeName, forbidden_reason

# The platforms with a catalogue: the key of a catalogue is the value of spec.cloud of
# its platform (assumption 1 of the plan; a test holds it to the tags of spec's variants).
Platform = Literal["aws", "scaleway"]
PLATFORMS: tuple[Platform, ...] = get_args(Platform)

SOURCE_ID_PATTERN = r"^[a-z0-9][a-z0-9-]{1,39}$"
MILESTONE_PATTERN = r"^(M[0-9]+\.[0-9]+[a-z]?|MD\.[0-9]+)$"
MODULE_PATTERN = r"^[a-z0-9]+/[a-z0-9][a-z0-9-]{1,62}$"
TOOL_VERSION_PATTERN = r"^[0-9]+\.[0-9]+\.[0-9]+$"
# Printable ASCII for every text of the catalogue; reasons and the values of an assessment
# go into messages (review r1, condition 12).
NOTE_PATTERN = r"^[\x20-\x7e]{1,300}$"
# A page (https://…) or a file of a repository at a tag or commit
# (<owner>/<repo>@<tag>:<path>), without spaces.
SOURCE_REF_PATTERN = (
    r"^(?:https://[\x21-\x7e]+|[A-Za-z0-9._-]+/[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:[\x21-\x7e]+)$"
)
CLASS_PATTERN = r"^[a-z0-9][a-z0-9.-]{1,63}$"
REGION_PATTERN = r"^[a-z]{2}(?:-[a-z0-9]+)+$"
# A major version as spec.yaml writes it; catalog_problems ties it to the spec's form.
MAJOR_PATTERN = r"^[1-9][0-9]$"


def _unique[T](values: tuple[T, ...]) -> tuple[T, ...]:
    if not values:
        msg = "must have at least one item"
        raise ValueError(msg)
    if len(set(values)) != len(values):
        msg = "must not repeat an item"
        raise ValueError(msg)
    return values


def _sorted_unique[T: str](values: tuple[T, ...]) -> tuple[T, ...]:
    # Empty is allowed (plan Z1.3.3b, review r1, condition 4): one mode of a module may
    # have no type; the entry as a whole may not.
    if list(values) != sorted(set(values)):
        msg = "must be sorted and must not repeat an item"
        raise ValueError(msg)
    return values


def _distinct[T](values: tuple[T, ...]) -> tuple[T, ...]:
    # Empty is allowed, unlike _unique (plan Z1.3.6d, review r1, condition 15).
    if len(set(values)) != len(values):
        msg = "must not repeat an item"
        raise ValueError(msg)
    return values


def _not_empty[K, V](value: Mapping[K, V]) -> Mapping[K, V]:
    if not value:
        msg = "must have at least one entry"
        raise ValueError(msg)
    return value


def _frozen[K, V](value: Mapping[K, V]) -> Mapping[K, V]:
    return MappingProxyType(dict(value))


def _date_only(value: dt.date) -> dt.date:
    # A YAML timestamp with a time is a datetime, a subclass of date: one form only.
    if isinstance(value, dt.datetime):
        msg = "must be a date without a time, e.g. 2026-11-25"
        raise ValueError(msg)
    return value


SourceId = Annotated[str, Field(pattern=SOURCE_ID_PATTERN)]
Milestone = Annotated[str, Field(pattern=MILESTONE_PATTERN)]
ModuleRef = Annotated[str, Field(pattern=MODULE_PATTERN)]
ToolVersion = Annotated[str, Field(pattern=TOOL_VERSION_PATTERN)]
Note = Annotated[str, Field(pattern=NOTE_PATTERN)]
Region = Annotated[str, Field(pattern=REGION_PATTERN)]
Major = Annotated[str, Field(pattern=MAJOR_PATTERN)]
Day = Annotated[dt.date, AfterValidator(_date_only)]
SourceIds = Annotated[tuple[SourceId, ...], Strict(False), AfterValidator(_unique)]
TypeNames = Annotated[tuple[TypeName, ...], Strict(False), AfterValidator(_sorted_unique)]


class _CatalogModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Source(_CatalogModel):
    """Where a value comes from and the day it was read (invariant 4)."""

    title: Note
    ref: Annotated[str, Field(pattern=SOURCE_REF_PATTERN)]
    read: Day


class _Assessed(_CatalogModel):
    sources: SourceIds
    note: Note | None


class FieldAny(_Assessed):
    """Any value the format takes is supported."""

    kind: Literal["any"]


class FieldRange(_Assessed):
    """A whole number from ``min`` to ``max``, both included."""

    kind: Literal["range"]
    min: int
    max: int
    unit: Literal["GB", "GiB", "days"]

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.min > self.max:
            msg = "min must not be greater than max"
            raise ValueError(msg)
        return self


class FieldValues(_Assessed):
    """Only these texts, in this order: a subset of what the format takes."""

    kind: Literal["values"]
    values: Annotated[tuple[Note, ...], Strict(False), AfterValidator(_unique)]


class NodeClass(_CatalogModel):
    """The node class of a neutral size, with what its sources say of it."""

    name: Annotated[str, Field(pattern=CLASS_PATTERN)]
    vcpu: Annotated[int, Field(ge=1)]
    memory: Annotated[int, Field(ge=1)]
    memory_unit: Literal["GB", "GiB"] = Field(alias="memoryUnit")
    burstable: StrictBool
    # The major versions the class supports by the sources of the field (review r1,
    # condition 2): each version the component offers must be among them.
    versions: Annotated[tuple[Major, ...], Strict(False), AfterValidator(_unique)]

    def memory_bytes(self) -> int:
        return self.memory * (2**30 if self.memory_unit == "GiB" else 10**9)


class FieldSizes(_Assessed):
    """A neutral size (``small``, ``medium``, ``large``) to a node class of the platform."""

    kind: Literal["sizes"]
    sizes: Annotated[Mapping[str, NodeClass], AfterValidator(_not_empty), AfterValidator(_frozen)]


class VersionEntry(_CatalogModel):
    standard_support_end: Day = Field(alias="standardSupportEnd")


class FieldVersions(_Assessed):
    """The major versions offered, each with the end of its standard support."""

    kind: Literal["versions"]
    versions: Annotated[
        Mapping[Major, VersionEntry], AfterValidator(_not_empty), AfterValidator(_frozen)
    ]


class FieldUnsupported(_CatalogModel):
    """Not supported on the platform: any value but ``null`` is an error of validation."""

    kind: Literal["unsupported"]
    reason: Note
    milestone: Milestone | None


FieldSupport = Annotated[
    FieldAny | FieldRange | FieldValues | FieldSizes | FieldVersions | FieldUnsupported,
    Field(discriminator="kind"),
]


class ModuleSupport(_CatalogModel):
    """A module carries the type from ``minToolVersion`` on (D5)."""

    status: Literal["module"]
    module: ModuleRef
    min_tool_version: ToolVersion = Field(alias="minToolVersion")
    fields: Annotated[Mapping[str, FieldSupport], AfterValidator(_frozen)]

    @model_validator(mode="after")
    def _classes_take_every_version(self) -> Self:
        """Review r1, condition 2: a version no source gives for a class is an error."""
        offered = {
            version
            for field in self.fields.values()
            if isinstance(field, FieldVersions)
            for version in field.versions
        }
        for field in self.fields.values():
            if isinstance(field, FieldSizes):
                for node in field.sizes.values():
                    if not offered <= set(node.versions):
                        msg = "every node class must support every version offered"
                        raise ValueError(msg)
        return self


class PlannedSupport(_CatalogModel):
    """Planned for a milestone: for validation, not supported (ADR-038)."""

    status: Literal["planned"]
    milestone: Milestone


class ComponentEntry(_CatalogModel):
    # The axis equivalent is not a key here but Catalog.equivalents (plan Z2.7b.1, D1).
    supported: Annotated[ModuleSupport | PlannedSupport, Field(discriminator="status")]


class RegionsAny(_CatalogModel):
    kind: Literal["any"]


class RegionList(_CatalogModel):
    kind: Literal["list"]
    regions: Annotated[tuple[Region, ...], Strict(False), AfterValidator(_unique)]


RegionSet = Annotated[RegionsAny | RegionList, Field(discriminator="kind")]


class Regions(_CatalogModel):
    """The regions of the platform and those allowed for each class of data (D11)."""

    known: RegionSet
    data_classes: Annotated[Mapping[str, RegionSet], AfterValidator(_frozen)] = Field(
        alias="dataClasses"
    )
    sources: SourceIds

    def allows(self, data_class: str, region: str) -> bool:
        """Whether data of ``data_class`` may be kept in ``region`` (plan Z1.3.5, D4): any
        region for ``any``, the listed ones for a list, and none for a class without an
        entry (fail-closed). One decision for the rule of spec.yaml (SPEC-REGION-002) on every
        platform and for migration (ADR-053)."""
        regions = self.data_classes.get(data_class)
        if regions is None:
            return False
        return isinstance(regions, RegionsAny) or region in regions.regions

    @model_validator(mode="after")
    def _within_known(self) -> Self:
        if isinstance(self.known, RegionList):
            known = set(self.known.regions)
            for regions in self.data_classes.values():
                if not isinstance(regions, RegionList) or not set(regions.regions) <= known:
                    msg = "the regions of a class of data must be listed and known"
                    raise ValueError(msg)
        return self


class Cost(_CatalogModel):
    """Where the cost of the platform comes from (D12, ADR-037)."""

    source: Literal["infracost", "unknown"]
    note: Note | None
    sources: SourceIds


class AllowedTypes(_CatalogModel):
    """The types of OpenTofu a module may use, by mode (plan Z1.3.3b, D1, D2).

    ``managed`` is the block ``resource``; the names of the modes are those of the JSON of
    OpenTofu. Each list is sorted and without repeats and may be empty, but the entry
    allows at least one type, and none of them is forbidden (D3, D5).

    ``with_data`` (plan Z1.8.1, D6): the types of ``managed`` whose delete or replacement
    destroys data (ADR-035), for the policy ``stateful-protection``. Required, without a
    default: a module that keeps data and forgot the key does not load (C14).
    """

    managed: TypeNames
    data: TypeNames
    ephemeral: TypeNames
    with_data: TypeNames = Field(alias="withData")
    sources: SourceIds
    note: Note | None

    def of(self, mode: TypeMode) -> tuple[str, ...]:
        """The list of ``mode``."""
        lists: dict[TypeMode, tuple[str, ...]] = {
            "managed": self.managed,
            "data": self.data,
            "ephemeral": self.ephemeral,
        }
        return lists[mode]

    def types(self) -> Iterator[tuple[TypeMode, str]]:
        """Every allowed pair (mode, type), mode by mode."""
        for mode in TYPE_MODES:
            for name in self.of(mode):
                yield mode, name

    @model_validator(mode="after")
    def _allowed(self) -> Self:
        if not any(self.of(mode) for mode in TYPE_MODES):
            msg = "a module must allow at least one type: a module without a list is an error"
            raise ValueError(msg)
        forbidden = [
            f"{mode} {name}: {reason}"
            for mode, name in self.types()
            if (reason := forbidden_reason(mode, name)) is not None
        ]
        if forbidden:
            msg = "forbidden types: " + "; ".join(forbidden)
            raise ValueError(msg)
        outside = sorted(set(self.with_data) - set(self.managed))
        if outside:
            msg = "withData must list types of managed only: " + ", ".join(outside)
            raise ValueError(msg)
        return self


# --- names of resources (plan Z1.3.6, D2, D4, D10) ------------------------------------------

# The neutral kinds of names: the base name of a component (its modules add fixed suffixes),
# a bucket, the identifier of a database instance and the role of the component. Each
# platform's catalogue gives the rules of every kind; infra.domain.naming builds the names.
NameKind = Literal["base", "bucket", "database", "role"]
NAME_KINDS: tuple[NameKind, ...] = get_args(NameKind)
# Where a name must be unique: in the account, in the account and region, or on the whole
# platform (a bucket's name in the account-regional namespace holds account and region).
NameScope = Literal["account", "account-region", "platform"]

Affix = Annotated[str, Field(pattern=r"^[a-z0-9.-]{1,20}$")]
Affixes = Annotated[tuple[Affix, ...], Strict(False)]


class NameKindRules(_CatalogModel):
    """The rules of one kind of name on the platform."""

    max_length: Annotated[int, Field(ge=1)] = Field(alias="maxLength")
    within: NameScope
    reserved_prefixes: Affixes = Field(alias="reservedPrefixes")
    reserved_suffixes: Affixes = Field(alias="reservedSuffixes")
    sources: SourceIds
    note: Note | None


class BucketNamespace(_CatalogModel):
    """The account-regional namespace of buckets (S3): new buckets take it in ``regions``;
    a region of ``unsupported`` has none, and a region on neither list has an unknown
    support (fail-closed, plan Z1.3.6, D4)."""

    default: Literal["account-regional"]
    regions: Annotated[tuple[Region, ...], Strict(False), AfterValidator(_unique)]
    unsupported: Annotated[tuple[Region, ...], Strict(False)]
    sources: SourceIds
    note: Note | None

    @model_validator(mode="after")
    def _disjoint(self) -> Self:
        if len(set(self.unsupported)) != len(self.unsupported) or set(self.regions) & set(
            self.unsupported
        ):
            msg = "a region must be on one list only, once"
            raise ValueError(msg)
        return self


# --- tags (plan Z1.3.6b, D10; plan Z1.3.6d, D3) ---------------------------------------------

# Printable ASCII without a space; a tag's prefix may have ':' (aws:), a name's affix not.
TagPrefix = Annotated[str, Field(pattern=r"^[\x21-\x7e]{1,20}$")]
# Printable ASCII other than letters, digits and the space.
_PUNCTUATION_PATTERN = r"^[\x21-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]{1,32}$"


class TagRules(_CatalogModel):
    """The rules of tags on the platform, the strictest of its sources: lengths in
    characters, the characters allowed beside letters, digits and spaces, and the prefixes
    that neither a key nor a value may take."""

    key_max_length: Annotated[int, Field(ge=1)] = Field(alias="keyMaxLength")
    value_min_length: Annotated[int, Field(ge=0)] = Field(alias="valueMinLength")
    value_max_length: Annotated[int, Field(ge=1)] = Field(alias="valueMaxLength")
    punctuation: Annotated[str, Field(pattern=_PUNCTUATION_PATTERN)]
    reserved_prefixes: Annotated[
        tuple[TagPrefix, ...], Strict(False), AfterValidator(_distinct)
    ] = Field(alias="reservedPrefixes")
    sources: SourceIds
    note: Note | None

    @model_validator(mode="after")
    def _valid(self) -> Self:
        if self.value_min_length > self.value_max_length:
            msg = "valueMinLength must not be greater than valueMaxLength"
            raise ValueError(msg)
        if len(set(self.punctuation)) != len(self.punctuation):
            msg = "punctuation must not repeat a character"
            raise ValueError(msg)
        return self


# The suffix of the project in the name of a bucket (plan Z1.3.4c, D1, D2): ``-`` and the
# first 8 characters of the platform's project identifier (``Placement.account``), counted
# within ``maxLength``. One form only: another form is a new value with its golden names.
BucketSuffix = Literal["project-id-8"]


class Naming(_CatalogModel):
    """The rules of names: every kind, the kinds of each type of component and, where the
    platform has one, the namespace of buckets or the suffix of the project in the name of a
    bucket (``null`` where it has none; ``catalog_problems`` forbids both at once)."""

    kinds: Annotated[Mapping[NameKind, NameKindRules], AfterValidator(_frozen)]
    components: Annotated[
        Mapping[str, Annotated[tuple[NameKind, ...], Strict(False), AfterValidator(_unique)]],
        AfterValidator(_frozen),
    ]
    bucket_namespace: BucketNamespace | None = Field(alias="bucketNamespace")
    bucket_suffix: BucketSuffix | None = Field(alias="bucketSuffix")

    def used_sources(self) -> Iterator[str]:
        for rules in self.kinds.values():
            yield from rules.sources
        if self.bucket_namespace is not None:
            yield from self.bucket_namespace.sources


# --- differences of the platform (plan Z1.3.4b, D4, D5) -------------------------------------

DifferenceId = Annotated[str, Field(pattern=SOURCE_ID_PATTERN)]
# "platform", a type of component or an AwsService; catalog_problems checks which.
DIFFERENCE_PLATFORM = "platform"
Scope = Annotated[str, Field(pattern=r"^[a-z][a-z0-9-]{0,39}$")]


# What a service of AWS is compared by (plan Z2.7b.1b, docs/catalog.md): a closed list.
Parameter = Literal[
    "size", "high-availability", "backups", "encryption", "private-network", "versions", "limits"
]
PARAMETERS: tuple[Parameter, ...] = get_args(Parameter)


class DifferenceFact(_CatalogModel):
    """A fact of the platform, with public sources (invariant 4) and the parameters it
    ``concerns``, or an explicit ``[]``."""

    kind: Literal["fact"]
    scope: Scope
    concerns: Annotated[tuple[Parameter, ...], Strict(False), AfterValidator(_sorted_unique)]
    text: Note
    sources: SourceIds


class DifferenceBoundary(_CatalogModel):
    """What infra does not support, or does otherwise, in this phase by an accepted ADR,
    named in the text; no sources (``extra="forbid"`` keeps the two kinds apart)."""

    kind: Literal["boundary"]
    scope: Scope
    text: Note


Difference = Annotated[DifferenceFact | DifferenceBoundary, Field(discriminator="kind")]


# --- equivalents of AWS services (plan Z2.7b.1, D1, D2, D4, D7) -----------------------------

# The AWS services the section assesses: a closed list.
AwsService = Literal[
    "s3",
    "rds-postgresql",
    "aurora-postgresql",
    "aurora-postgresql-serverless-v2",
    "vpc",
    "ecs",
]
AWS_SERVICES: tuple[AwsService, ...] = get_args(AwsService)
_ALL = frozenset(PARAMETERS)
# The parameters that apply to each service; docs/catalog.md gives the reason for the others.
SERVICE_PARAMETERS: Mapping[AwsService, frozenset[Parameter]] = MappingProxyType(
    {
        "s3": _ALL - {"size", "versions"},
        "rds-postgresql": _ALL,
        "aurora-postgresql": _ALL,
        "aurora-postgresql-serverless-v2": _ALL,
        "vpc": frozenset({"high-availability", "limits", "private-network"}),
        "ecs": _ALL - {"backups", "versions"},
    }
)
OptionId = Annotated[str, Field(pattern=SOURCE_ID_PATTERN)]
# Narrower than Note: a name of a product, which other formats show later.
Target = Annotated[str, Field(pattern=r"^[A-Za-z0-9 ,.()/+-]{1,80}$")]
# A Note without the characters of HTML and of a table: " & < > ` |
OptionNote = Annotated[
    str, Field(pattern=r"^[\x20\x21\x23-\x25\x27-\x3b\x3d\x3f-\x5f\x61-\x7b\x7d\x7e]{1,300}$")
]


class ParameterState(_CatalogModel):
    """Whether the platform can give what a parameter means on AWS, not what infra sets.
    ``same`` rests on sources of its own; ``differs`` and ``absent`` on the facts that concern
    the parameter; ``not-assessed`` says why, since a page that is silent proves nothing."""

    state: Literal["same", "differs", "absent", "not-assessed"]
    sources: Annotated[tuple[SourceId, ...], Strict(False), AfterValidator(_distinct)]
    reason: OptionNote | None

    @model_validator(mode="after")
    def _proof(self) -> Self:
        if (self.state == "same") != bool(self.sources):
            msg = "same needs sources and any other state takes none"
            raise ValueError(msg)
        if (self.state == "not-assessed") != (self.reason is not None):
            msg = "not-assessed needs a reason and any other state takes null"
            raise ValueError(msg)
        return self


# --- the profile of an option and the recommendation (plan Z2.7b.1c) ----------------------

# The aspects that can justify an option for each selection priority; the lowest cost is none.
Priority = Literal["fewest-changes", "most-managed"]
Aspect = Literal["compatibility", "migration", "operations", "scaling"]
PRIORITY_ASPECTS: Mapping[Priority, tuple[Aspect, ...]] = MappingProxyType(
    {"fewest-changes": ("compatibility", "migration"), "most-managed": ("operations", "scaling")}
)
# The protective aspects, each with the parameters that decide it. A fact outside every
# parameter (logs, regions, the durability of data) joins an aspect by name.
Protection = Literal["availability", "durability", "security"]
PROTECTION_PARAMETERS: Mapping[Protection, frozenset[Parameter]] = MappingProxyType(
    {
        "availability": frozenset({"high-availability"}),
        "durability": frozenset({"backups"}),
        "security": frozenset({"encryption", "private-network"}),
    }
)
# A protective aspect, or an option without a component where another one has it.
Weaker = Literal["availability", "durability", "outside-infra", "security"]
_EFFECTS = ("loss", "neutral", "gain")  # from the worst


class AspectEffect(_CatalogModel):
    """An aspect compared with the AWS service, with the reason and its sources."""

    effect: Literal["gain", "neutral", "loss"]
    text: OptionNote
    sources: SourceIds


class ProtectionEffect(_CatalogModel):
    """A protective aspect compared with the AWS service: never a gain. The differences carry
    a ``loss``, sources of its own a ``neutral``, and ``unknown`` has neither."""

    effect: Literal["loss", "neutral", "unknown"]
    differences: Annotated[tuple[DifferenceId, ...], Strict(False), AfterValidator(_sorted_unique)]
    sources: Annotated[tuple[SourceId, ...], Strict(False), AfterValidator(_distinct)]

    @model_validator(mode="after")
    def _carried(self) -> Self:
        carried = (self.effect == "loss", self.effect == "neutral")
        if carried != (bool(self.differences), bool(self.sources)):
            msg = "loss needs differences and no sources, neutral the reverse, unknown neither"
            raise ValueError(msg)
        return self


class Profile(_CatalogModel):
    """What an option gives up or keeps; every aspect is required."""

    compatibility: AspectEffect
    migration: AspectEffect
    operations: AspectEffect
    scaling: AspectEffect
    security: ProtectionEffect
    durability: ProtectionEffect
    availability: ProtectionEffect

    def protection(self, aspect: Protection) -> ProtectionEffect:
        entry: ProtectionEffect = getattr(self, aspect)
        return entry


class Recommendation(_CatalogModel):
    """The option for a priority: ``aspects`` are the reason, ``conditions`` the facts a service
    must fit first, ``weaker`` what the first option protects better (``catalog_problems``)."""

    option: OptionId
    aspects: Annotated[tuple[Aspect, ...], Strict(False), AfterValidator(_sorted_unique)]
    conditions: Annotated[tuple[DifferenceId, ...], Strict(False), AfterValidator(_sorted_unique)]
    weaker: Annotated[tuple[Weaker, ...], Strict(False), AfterValidator(_sorted_unique)]


class Recommended(_CatalogModel):
    """The recommendation for each selection priority, or an explicit ``null``."""

    fewest_changes: Recommendation | None = Field(alias="fewest-changes")
    most_managed: Recommendation | None = Field(alias="most-managed")

    def items(self) -> tuple[tuple[Priority, Recommendation | None], ...]:
        return ("fewest-changes", self.fewest_changes), ("most-managed", self.most_managed)


class EquivalentOption(_CatalogModel):
    """One service of the platform in the place of an AWS service. ``component`` is the type
    of spec.yaml that deploys it and ``milestone`` the version it comes with, or ``null``.
    ``parameters`` is ``null`` only for the value ``none``, and ``profile`` for an only option."""

    id: OptionId | None
    target: Target | None
    value: Literal["full", "partial", "none"]
    component: Scope | None
    milestone: Milestone | None
    differences: Annotated[tuple[DifferenceId, ...], Strict(False), AfterValidator(_sorted_unique)]
    sources: SourceIds
    note: OptionNote | None
    parameters: Annotated[Mapping[Parameter, ParameterState], AfterValidator(_frozen)] | None
    profile: Profile | None

    @model_validator(mode="after")
    def _none_names_nothing(self) -> Self:
        if self.value == "none":
            named = (self.id, self.target, self.component, self.milestone, self.parameters)
            if named != (None,) * 5:
                msg = "the value none takes null as id, target, component, milestone, parameters"
                raise ValueError(msg)
        elif self.id is None or self.target is None:
            msg = "an option other than none needs an id and a target"
            raise ValueError(msg)
        elif self.parameters is None:
            msg = "an option other than none needs parameters"
            raise ValueError(msg)
        return self


class Equivalent(_CatalogModel):
    """The options for one AWS service; the first one stands when nobody chose another."""

    recommended: Recommended
    options: Annotated[tuple[EquivalentOption, ...], Strict(False), Field(min_length=1)]

    @model_validator(mode="after")
    def _distinct_options(self) -> Self:
        if len(self.options) > 1 and any(option.value == "none" for option in self.options):
            msg = "the value none must be the only option"
            raise ValueError(msg)
        _distinct(tuple(option.id for option in self.options))
        _distinct(tuple(option.target for option in self.options))
        full = [option.value == "full" for option in self.options]
        if full != sorted(full, reverse=True):
            msg = "an option full must stand before the others"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _reasoned(self) -> Self:
        several = len(self.options) > 1
        if any((option.profile is not None) != several for option in self.options):
            msg = "every one of several options needs a profile and an only option takes null"
            raise ValueError(msg)
        for priority, chosen in self.recommended.items():
            if problem := self._recommendation_problem(priority, chosen):
                msg = f"{priority}: {problem}"
                raise ValueError(msg)
        return self

    def _recommendation_problem(
        self, priority: Priority, chosen: Recommendation | None
    ) -> str | None:
        first, several = self.options[0], len(self.options) > 1
        if first.value == "none" or chosen is None:
            free = first.value == "none" or (several and first.value != "full")
            return None if chosen is None and free else "null belongs to none, else to a choice"
        option = next((one for one in self.options if one.id == chosen.option), None)
        if option is None or (first.value == "full" and option is not first):
            return "it must be an option of the service, and the one that is full"
        if not set(chosen.aspects) <= set(PRIORITY_ASPECTS[priority]):
            return "an aspect does not belong to the priority"
        if bool(chosen.aspects) != several:
            return "one of several options needs aspects and an only option takes none"
        ranks = {
            one.id: [_EFFECTS.index(getattr(one.profile, key).effect) for key in chosen.aspects]
            for one in self.options
        }
        mine = ranks[option.id]
        if first.value != "full" and any(
            a < b for other in ranks.values() for a, b in zip(mine, other, strict=True)
        ):
            return "another option has a better effect on an aspect"
        if mine in [ranks[one.id] for one in self.options[: self.options.index(option)]]:
            return "of options with equal effects only the first one is recommended"
        lost = option.profile is not None and option.profile.compatibility.effect == "loss"
        if priority == "fewest-changes" and lost and not chosen.conditions:
            return "an option with a loss of compatibility needs conditions"
        return None


# --- switches: the settings of an AWS service (ADR-050, point 7) ----------------------------

SwitchId = Annotated[str, Field(pattern=SOURCE_ID_PATTERN)]
SwitchAspect = Literal[
    "availability", "compatibility", "cost", "durability", "operations", "scaling", "security"
]
# API (its name in botocore), operation, path of a field: s3.GetBucketAcl.Grants[].Permission. It
# names the setting: neither an IAM action (s3:Get...) nor a list of what discover may call.
AwsField = Annotated[
    str,
    Field(
        pattern=r"^[a-z0-9-]+\.(?:Describe|Get|Head|List|Promote|Restore)[A-Za-z0-9]+"
        r"(?:\.[A-Za-z][A-Za-z0-9]*(?:\[(?:[A-Za-z]+=[A-Za-z0-9._-]+)?\])?)*$"
    ),
]


class SwitchAws(_CatalogModel):
    """Where the setting lives on AWS; ``[]`` when no field of an API holds it."""

    fields: Annotated[tuple[AwsField, ...], Strict(False), AfterValidator(_distinct)]
    sources: SourceIds


class SwitchOption(_CatalogModel):
    """The setting at one option. ``basis``: the page says so (``explicit``), or the function is
    missing from a complete list of the platform (``list``). A page that is silent proves
    nothing, so the state is then ``not-assessed``."""

    state: Literal["same", "differs", "absent", "not-assessed"]
    basis: Literal["explicit", "list"] | None
    difference: OptionNote | None
    caveat: OptionNote | None
    sources: Annotated[tuple[SourceId, ...], Strict(False), AfterValidator(_distinct)]

    @model_validator(mode="after")
    def _proof(self) -> Self:
        same, unknown = self.state == "same", self.state == "not-assessed"
        rules = {
            "same needs the basis explicit": not same or self.basis != "list",
            "the basis null belongs to not-assessed only": unknown == (self.basis is None),
            "a state other than not-assessed needs a source": unknown or bool(self.sources),
            "difference is null at same and nowhere else": same == (self.difference is None),
            "caveat is only for same": same or self.caveat is None,
        }
        broken = [rule for rule, kept in rules.items() if not kept]
        if broken:
            raise ValueError("; ".join(broken))
        return self


class Switch(_CatalogModel):
    """One setting. ``row`` is its number in the table of its services, not a key: two tables
    of one service may repeat it. ``group`` is an identifier without a title."""

    row: Annotated[int, Field(ge=1)]
    group: SwitchId
    name: OptionNote
    applies_to: Annotated[tuple[AwsService, ...], Strict(False), AfterValidator(_unique)] = Field(
        alias="appliesTo"
    )
    aws: SwitchAws
    aspects: Annotated[tuple[SwitchAspect, ...], Strict(False), AfterValidator(_unique)]
    options: Annotated[Mapping[OptionId, SwitchOption], AfterValidator(_frozen)]

    def used_sources(self) -> Iterator[str]:
        yield from self.aws.sources
        for option in self.options.values():
            yield from option.sources


def _parameters_problem(
    service: AwsService,
    option: EquivalentOption,
    facts: list[DifferenceFact],
    everywhere: list[DifferenceFact],
) -> str | None:
    """Plan Z2.7b.1b: every parameter of the service has a state, and the state follows from
    the facts of the option and of the platform that concern it."""
    if option.parameters is None:
        return None
    expected = SERVICE_PARAMETERS[service]
    if set(option.parameters) != expected:
        return f"parameters must be exactly {', '.join(sorted(expected))}"
    concerned = {parameter for fact in facts for parameter in fact.concerns}
    if not concerned <= expected:
        return "a fact concerns a parameter the service does not have"
    concerned.update(parameter for fact in everywhere for parameter in fact.concerns)
    for parameter, entry in option.parameters.items():
        if (entry.state in ("differs", "absent")) != (parameter in concerned):
            return (
                f"{parameter}: differs and absent need a fact that concerns the parameter, and "
                "the other states take none"
            )
    if option.value == "full" and any(e.state != "same" for e in option.parameters.values()):
        return "full needs the state same of every parameter"
    return None


class Catalog(_CatalogModel):
    """``src/infra/catalog/<platform>.yaml``."""

    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["Catalog"]
    platform: Platform
    sources: Annotated[
        Mapping[SourceId, Source], AfterValidator(_not_empty), AfterValidator(_frozen)
    ]
    cost: Cost
    regions: Regions
    components: Annotated[
        Mapping[str, ComponentEntry], AfterValidator(_not_empty), AfterValidator(_frozen)
    ]
    # No default (review r1, condition 5): a file without the section does not load.
    modules: Annotated[Mapping[ModuleRef, AllowedTypes], AfterValidator(_frozen)]
    # No default either (plan Z1.3.6, D10): a platform without rules of names is an
    # explicit null, and its stages get SPEC-NAME-002, never a default name.
    naming: Naming | None
    # No default (plan Z1.3.6d): null is a platform whose rules of tags are unknown.
    tags: TagRules | None
    # No default (plan Z1.3.4b, D4): a platform without differences has an explicit {}.
    differences: Annotated[Mapping[DifferenceId, Difference], AfterValidator(_frozen)]
    # No default (plan Z2.7b.1): AWS, the platform the others are compared with, has {}.
    equivalents: Annotated[Mapping[AwsService, Equivalent], AfterValidator(_frozen)]
    # No default, as above. A service without an entry was not compared switch by switch.
    switches: Annotated[Mapping[SwitchId, Switch], AfterValidator(_frozen)]

    def used_sources(self) -> Iterator[str]:
        """Every source an assessment, the cost, the regions, a list of types, the rules
        of names or of tags, a difference of the kind fact, an option, a state, a
        profile or a switch."""
        yield from self.cost.sources
        yield from self.regions.sources
        for difference in self.differences.values():
            if isinstance(difference, DifferenceFact):
                yield from difference.sources
        for equivalent in self.equivalents.values():
            for option in equivalent.options:
                yield from option.sources
                for state in (option.parameters or {}).values():
                    yield from state.sources
                for _, effect in option.profile or ():
                    yield from effect.sources
        for switch in self.switches.values():
            yield from switch.used_sources()
        if self.naming is not None:
            yield from self.naming.used_sources()
        if self.tags is not None:
            yield from self.tags.sources
        for allowed in self.modules.values():
            yield from allowed.sources
        for entry in self.components.values():
            if isinstance(entry.supported, ModuleSupport):
                for field in entry.supported.fields.values():
                    if not isinstance(field, FieldUnsupported):
                        yield from field.sources

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        used = set(self.used_sources())
        if not used <= set(self.sources):
            msg = "every source an assessment names must be in sources"
            raise ValueError(msg)
        if not set(self.sources) <= used:
            msg = "every entry of sources must be used"
            raise ValueError(msg)
        for entry in self.components.values():
            supported = entry.supported
            if (
                isinstance(supported, ModuleSupport)
                and supported.module.partition("/")[0] != self.platform
            ):
                msg = "the prefix of a module must be the platform"
                raise ValueError(msg)
        for module in self.modules:
            if module.partition("/")[0] != self.platform:
                msg = f"the prefix of the module {module} in modules must be the platform"
                raise ValueError(msg)
        # Plan Z1.3.3b, D1: "a module without a list of allowed types is an error".
        missing = sorted(
            {
                entry.supported.module
                for entry in self.components.values()
                if isinstance(entry.supported, ModuleSupport)
            }
            - set(self.modules)
        )
        if missing:
            msg = "a module without a list of allowed types in modules: " + ", ".join(missing)
            raise ValueError(msg)
        # Plan Z1.8.1, D6: a type keeps data or not, whichever module uses it.
        with_data = {name for allowed in self.modules.values() for name in allowed.with_data}
        uneven = sorted(
            f"{module} {name}"
            for module, allowed in self.modules.items()
            for name in allowed.managed
            if name in with_data and name not in allowed.with_data
        )
        if uneven:
            msg = "a type with data must be in withData of every module that lists it: "
            raise ValueError(msg + ", ".join(uneven))
        return self

    @model_validator(mode="after")
    def _values_follow_the_differences(self) -> Self:
        """Plan Z2.7b.1, D4: one rule for every value. A boundary of infra belongs to the axis
        supported, so it lowers no value. A fact of the platform holds for every option."""
        everywhere = [
            fact
            for fact in self.differences.values()
            if isinstance(fact, DifferenceFact) and fact.scope == DIFFERENCE_PLATFORM
        ]
        for service, equivalent in self.equivalents.items():
            for option in equivalent.options:
                where = f"{service} {option.id}"
                if not set(option.differences) <= set(self.differences):
                    msg = f"{where}: every difference must be in differences"
                    raise ValueError(msg)
                named = [self.differences[key] for key in option.differences]
                facts = [fact for fact in named if isinstance(fact, DifferenceFact)]
                if option.value == "partial" and not facts:
                    msg = f"{where}: partial needs a difference of the kind fact"
                    raise ValueError(msg)
                if option.value == "full" and (
                    facts or everywhere or self._has_unsupported(option.component)
                ):
                    msg = f"{where}: full takes no fact and no unsupported field"
                    raise ValueError(msg)
                problem = _parameters_problem(service, option, facts, everywhere)
                if problem is not None:
                    msg = f"{where}: {problem}"
                    raise ValueError(msg)
                fit = {key for key in option.differences if self.differences[key] in facts}
                for priority, chosen in equivalent.recommended.items():
                    if chosen and chosen.option == option.id and not {*chosen.conditions} <= fit:
                        msg = f"{where}: {priority}: a condition must be a fact of the option"
                        raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _every_option_has_a_state(self) -> Self:
        """A missing option would be a silent gap of a report."""
        options = {
            service: {option.id for option in equivalent.options if option.id is not None}
            for service, equivalent in self.equivalents.items()
        }
        for key, switch in self.switches.items():
            known = [options.get(service, set()) for service in switch.applies_to]
            if not all(known) or set(switch.options) != set().union(*known):
                msg = f"switches: {key}: a state for each option of its services and no other"
                raise ValueError(msg)
        return self

    def _has_unsupported(self, component: str | None) -> bool:
        entry = self.components.get(component or "")
        return (
            entry is not None
            and isinstance(entry.supported, ModuleSupport)
            and any(
                isinstance(field, FieldUnsupported) for field in entry.supported.fields.values()
            )
        )


# The catalogues by platform; each key is its catalogue's platform (review r1, condition 3).
type Catalogs = Mapping[str, Catalog]

__all__ = [
    "AWS_SERVICES",
    "DIFFERENCE_PLATFORM",
    "MAJOR_PATTERN",
    "NAME_KINDS",
    "PARAMETERS",
    "PLATFORMS",
    "PRIORITY_ASPECTS",
    "PROTECTION_PARAMETERS",
    "SERVICE_PARAMETERS",
    "AllowedTypes",
    "AspectEffect",
    "AwsService",
    "BucketNamespace",
    "BucketSuffix",
    "Catalog",
    "Catalogs",
    "ComponentEntry",
    "Cost",
    "Difference",
    "DifferenceBoundary",
    "DifferenceFact",
    "Equivalent",
    "EquivalentOption",
    "FieldAny",
    "FieldRange",
    "FieldSizes",
    "FieldSupport",
    "FieldUnsupported",
    "FieldValues",
    "FieldVersions",
    "ModuleSupport",
    "NameKind",
    "NameKindRules",
    "NameScope",
    "Naming",
    "NodeClass",
    "Parameter",
    "ParameterState",
    "PlannedSupport",
    "Platform",
    "Protection",
    "ProtectionEffect",
    "RegionList",
    "RegionSet",
    "Regions",
    "RegionsAny",
    "Source",
    "Switch",
    "SwitchAspect",
    "SwitchAws",
    "SwitchOption",
    "TagPrefix",
    "TagRules",
    "VersionEntry",
    "Weaker",
]
