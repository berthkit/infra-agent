"""The rule of the catalogue: what the platform of a stage supports (plan Z1.3.4, D3, D4).

``platform_rules`` takes the catalogue of the stage's platform (``spec.cloud``) from the
map the caller gives and reads **only** the axis ``supported`` of each type (ADR-038):

- a platform without a catalogue, a type without an entry and a type planned for a later
  milestone give ``SPEC-CATALOG-001`` (at ``spec.cloud`` or ``spec.components[i].type``);
  a planned type gives no findings of its fields;
- a field the catalogue marks ``unsupported`` with a value other than ``null``, and a
  field the catalogue does not assess at all, give ``SPEC-CATALOG-002``: a missing entry is
  never a silent pass (fail-closed);
- a value outside the range, values, sizes or versions of the platform gives
  ``SPEC-CATALOG-003``.

``null`` means "not used" and passes every assessment. Messages hold fixed text and the
catalogue's data only (the platform, a milestone, limits, allowed values in a fixed
order), never a value from the file (invariants 8 and 9).

``catalog_problems`` ties a catalogue to the models of spec.yaml: the types of the union,
the leaf fields of each model, the kind of each assessment and the neutral sizes. The
adapter calls it on load, so a broken catalogue never ships as a silent "no assessment"
(D3, D15). ``component_findings`` is the rule of one component, for the parameters of
blueprints (Z1.3.10). It also checks that the tags ``infra:*`` fit the rules of tags of
the platform (plan Z1.3.6d, D4), and that each option of the axis ``equivalent`` names a type
of spec.yaml, its milestone and differences of its own scope (plan Z2.7b.1, D5); no rule of
validation reads that axis.

Two more rules read the catalogue, each on its own, so ``platform_rules`` stays the rule of
the axis ``supported`` (plan Z1.3.5, D4, D2, D10): ``region_rule`` (SPEC-REGION-002, the
regions of the stage's class of data and of its platform, plan Z1.2.8c, D5) and
``version_rule`` (SPEC-VERSION-001 after the end of standard support of a version,
SPEC-VERSION-002 within ``SUPPORT_LEAD_DAYS`` of it). The
day comes in as ``today``; the domain reads no clock (D1). ``version_findings`` is the rule
of one component, like ``component_findings``.
"""

import datetime as dt
import re
import string
import types
import typing
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated, Any, Literal, get_args, get_origin

from pydantic import BaseModel

from infra.domain.catalog.models import (
    DIFFERENCE_PLATFORM,
    PROTECTION_PARAMETERS,
    SERVICE_PARAMETERS,
    AwsService,
    Catalog,
    Catalogs,
    DifferenceFact,
    Equivalent,
    EquivalentOption,
    FieldAny,
    FieldRange,
    FieldSizes,
    FieldSupport,
    FieldUnsupported,
    FieldValues,
    FieldVersions,
    ModuleSupport,
    PlannedSupport,
    Protection,
    RegionList,
    Weaker,
)
from infra.domain.catalog.sizes import SIZES
from infra.domain.human_file import Locate
from infra.domain.naming.names import MIN_LOGICAL, logical_limits
from infra.domain.naming.tags import (
    TAG_KEY_PUNCTUATION,
    TAG_KEYS,
    TAG_VALUE_LENGTHS,
    TAG_VALUE_PUNCTUATION,
)
from infra.domain.results import Finding, Severity
from infra.domain.spec.components import MAJOR_SCHEMA_PATTERN, Component
from infra.domain.spec.models import DataClass, Stack
from infra.domain.spec.rules import SOURCE
from infra.domain.yaml_input import DataPath

CATALOG_TYPE = "SPEC-CATALOG-001"
CATALOG_FIELD = "SPEC-CATALOG-002"
CATALOG_VALUE = "SPEC-CATALOG-003"
REGION_DATA = "SPEC-REGION-002"
VERSION_ENDED = "SPEC-VERSION-001"
VERSION_ENDING = "SPEC-VERSION-002"
# Days before the end of standard support from which a version gives SPEC-VERSION-002; the
# same lead for the weekly test of the catalogue (tests/catalog/test_support_dates.py).
SUPPORT_LEAD_DAYS = 180

_SEE = " See docs/catalog.md."
# Exported for the availability of blueprints (plan Z1.3.10e, D3): one text, never a copy.
NO_CATALOG = (
    "There is no catalogue for this platform in this version, so infra cannot tell what it "
    "supports (fail-closed); use another platform for this stage." + _SEE
)

# --- the models of the components ---------------------------------------------------------

LeafKind = Literal["int", "str", "bool", "enum"]


@dataclass(frozen=True)
class Leaf:
    """A field of a component that holds a value: its aliases and attribute names."""

    path: tuple[str, ...]  # aliases, as in spec.yaml: ("backup", "retentionDays")
    names: tuple[str, ...]  # attributes of the model: ("backup", "retention_days")
    kind: LeafKind
    choices: tuple[str, ...]  # the values of an enum, in the order of the model
    pattern: str | None  # the schema pattern of a text, when the model gives one

    @property
    def key(self) -> str:
        """The key of the field in the catalogue: the aliases joined with '.'."""
        return ".".join(self.path)


def _component_models() -> Mapping[str, type[BaseModel]]:
    union, *_ = get_args(Component)
    models: dict[str, type[BaseModel]] = {}
    for model in get_args(union):
        (tag,) = get_args(model.model_fields["type"].annotation)
        models[str(tag)] = model
    return MappingProxyType(models)


# The types of the union, in its order: network, postgres, bucket.
COMPONENT_TYPES = _component_models()


def _bare(annotation: Any) -> tuple[Any, bool]:
    """The annotation without Annotated and None, and whether it takes None."""
    nullable = False
    if get_origin(annotation) in (typing.Union, types.UnionType):
        args = get_args(annotation)
        rest = [arg for arg in args if arg is not type(None)]
        nullable = len(rest) != len(args)
        if len(rest) != 1:
            msg = "a field of a component is a union of more than one type"
            raise TypeError(msg)
        annotation = rest[0]
    while get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    return annotation, nullable


def _leaf_kind(annotation: Any) -> tuple[LeafKind, tuple[str, ...]]:
    if get_origin(annotation) is Literal:
        return "enum", tuple(str(value) for value in get_args(annotation))
    for kind, python in (("bool", bool), ("int", int), ("str", str)):
        if annotation is python:
            return typing.cast("LeafKind", kind), ()
    msg = "a field of a component has a type the catalogue cannot assess"
    raise TypeError(msg)


def _leaves(
    model: type[BaseModel], path: tuple[str, ...] = (), names: tuple[str, ...] = ()
) -> Iterator[Leaf]:
    for name, info in model.model_fields.items():
        alias = info.alias or name
        if not path and alias in {"type", "name"}:
            continue  # the selector and the identifier, not capabilities of a platform
        annotation, _ = _bare(info.annotation)
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            yield from _leaves(annotation, (*path, alias), (*names, name))
            continue
        kind, choices = _leaf_kind(annotation)
        extra = info.json_schema_extra
        pattern = extra.get("pattern") if isinstance(extra, dict) else None
        yield Leaf(
            (*path, alias),
            (*names, name),
            kind,
            choices,
            pattern if isinstance(pattern, str) else None,
        )


# The leaf fields of each type, in the order of the model (D3; review r1, condition 5).
LEAVES: Mapping[str, tuple[Leaf, ...]] = MappingProxyType(
    {kind: tuple(_leaves(model)) for kind, model in COMPONENT_TYPES.items()}
)

# --- the catalogue against the models -----------------------------------------------------


def _kind_problem(leaf: Leaf, field: FieldSupport) -> str | None:
    """Whether the kind of an assessment fits its field (D3)."""
    if isinstance(field, FieldAny | FieldUnsupported):
        return None
    if isinstance(field, FieldRange):
        return None if leaf.kind == "int" else "a range assesses whole numbers only"
    if isinstance(field, FieldValues):
        if leaf.kind == "str":
            return None
        if leaf.kind == "enum":
            if set(field.values) <= set(leaf.choices):
                return None
            return "values of an enumeration must be values of the enumeration"
        return "values assess texts and enumerations only"
    if isinstance(field, FieldSizes):
        if leaf.kind != "enum" or leaf.choices != tuple(SIZES):
            return "sizes assess the neutral size only"
        if set(field.sizes) != set(SIZES):
            return "sizes must give a class for every neutral size"
        for size, node in field.sizes.items():
            if not SIZES[size].takes(node.vcpu, node.memory_bytes(), node.burstable):
                return f"the class of {size} differs from the neutral size"
        return None
    if leaf.kind != "str" or leaf.pattern != MAJOR_SCHEMA_PATTERN:
        return "versions assess the major version only"
    if not all(re.fullmatch(MAJOR_SCHEMA_PATTERN, version) for version in field.versions):
        return "versions must have the form of the field"
    return None


def catalog_problems(catalog: Catalog) -> list[str]:
    """What keeps the catalogue from matching the models of spec.yaml; empty when it does.

    The texts carry the catalogue's own names only: it is data of infra (D15).
    """
    where = catalog.platform
    problems: list[str] = []
    if set(catalog.components) != set(COMPONENT_TYPES):
        problems.append(f"{where}: components must be exactly {', '.join(COMPONENT_TYPES)}")
    if set(catalog.regions.data_classes) != set(get_args(DataClass)):
        problems.append(f"{where}: dataClasses must be exactly {', '.join(get_args(DataClass))}")
    for kind, entry in catalog.components.items():
        supported = entry.supported
        if kind not in LEAVES or not isinstance(supported, ModuleSupport):
            continue
        leaves = {leaf.key: leaf for leaf in LEAVES[kind]}
        for key in leaves:
            if key not in supported.fields:
                problems.append(f"{where} {kind}: no assessment of {key}")
        for key, field in supported.fields.items():
            leaf = leaves.get(key)
            if leaf is None:
                problems.append(f"{where} {kind}: {key} is not a field of the type")
                continue
            problem = _kind_problem(leaf, field)
            if problem is not None:
                problems.append(f"{where} {kind} {key}: {problem}")
    problems += _equivalent_problems(catalog) + _recommendation_problems(catalog)
    return problems + _naming_problems(catalog) + _tag_problems(catalog)


def _equivalent_problems(catalog: Catalog) -> list[str]:
    """Plan Z1.3.4b, D4 and plan Z2.7b.1, D5, D6: a difference is of the platform, of a type of
    component, or of an AWS service when an option of that service without a component names
    it. An option names a type of spec.yaml or none, the milestone of a planned type, and only
    differences of its component, or of its service when it has no component."""
    where = catalog.platform
    problems: list[str] = []
    scopes = {DIFFERENCE_PLATFORM, *COMPONENT_TYPES}
    named: set[tuple[str, str]] = set()  # (service, difference) of options without a component
    for service, equivalent in catalog.equivalents.items():
        for option in equivalent.options:
            here = f"{where} equivalents {service} {option.id}"
            if option.component is None:
                named.update((service, key) for key in option.differences)
            elif option.component not in COMPONENT_TYPES:
                problems.append(f"{here}: {option.component} is not a type of component")
            entry = catalog.components.get(option.component or "")
            if (
                entry is not None
                and isinstance(entry.supported, PlannedSupport)
                and option.milestone != entry.supported.milestone
            ):
                problems.append(f"{here}: the milestone differs from the one of supported")
            problems.extend(
                f"{here}: the scope of {key} is not {option.component or service}"
                for key in option.differences
                if catalog.differences[key].scope != (option.component or service)
            )
    problems.extend(
        f"{where} differences {key}: the scope {difference.scope} is neither "
        f"{DIFFERENCE_PLATFORM} nor a type of component, nor a service whose option without a "
        "component names it"
        for key, difference in catalog.differences.items()
        if difference.scope not in scopes and (difference.scope, key) not in named
    )
    return problems


def _recommendation_problems(catalog: Catalog) -> list[str]:
    """Plan Z2.7b.1c: the protective aspects of a profile follow from the facts and states of
    the option, the first option is never the weaker one in silence, and ``weaker`` is the one
    computed here, so no recommendation hides that it protects less."""
    problems: list[str] = []
    for service, equivalent in catalog.equivalents.items():
        first = equivalent.options[0]
        for option in equivalent.options:
            here = f"{catalog.platform} equivalents {service} {option.id}"
            for aspect in PROTECTION_PARAMETERS:
                if problem := _protection_problem(catalog, service, option, aspect):
                    problems.append(f"{here} {aspect}: {problem}")
                pair = [o.profile.protection(aspect).effect for o in (first, option) if o.profile]
                if pair[1:] == ["neutral"] and pair[0] != "neutral":
                    problems.append(f"{here} {aspect}: neutral, but the first option is not")
            weaker = _weaker(service, first, option, equivalent)
            for priority, chosen in equivalent.recommended.items():
                if chosen and chosen.option == option.id and chosen.weaker != weaker:
                    problems.append(f"{here} {priority}: weaker is {', '.join(weaker) or 'empty'}")
    return problems


def _protection_problem(
    catalog: Catalog, service: AwsService, option: EquivalentOption, aspect: Protection
) -> str | None:
    """A fact that concerns a parameter of the aspect is always named; a fact outside every
    parameter may be; a fact of another aspect never. Without parameters nothing is proven."""
    if option.profile is None or option.parameters is None:
        return None
    entry = option.profile.protection(aspect)
    parameters = PROTECTION_PARAMETERS[aspect] & SERVICE_PARAMETERS[service]
    facts = {
        key: set(fact.concerns)
        for key, fact in catalog.differences.items()
        if isinstance(fact, DifferenceFact)
        and (key in option.differences or fact.scope == DIFFERENCE_PLATFORM)
    }
    named = set(entry.differences)
    if not named <= set(facts):
        return "every difference must be a fact of the option"
    if not {key for key, concerns in facts.items() if concerns & parameters} <= named:
        return "every fact that concerns its parameters must be named"
    if any(facts[key] and not facts[key] & parameters for key in named):
        return "a fact that concerns other parameters only must not be named"
    proven = {option.parameters[parameter].state for parameter in parameters} == {"same"}
    if entry.effect != "loss" and (entry.effect == "neutral") != proven:
        return "without differences it is neutral when every parameter is same, else unknown"
    return None


def _weaker(
    service: AwsService, first: EquivalentOption, chosen: EquivalentOption, among: Equivalent
) -> tuple[Weaker, ...]:
    """The protective aspects where ``chosen`` has a loss or an unknown the first option does
    not have, and ``outside-infra`` when infra does not plan it but plans another option. It
    says that a loss is another one, not that it is larger."""
    found: list[Weaker] = []
    if chosen.profile and first.profile and chosen.parameters and first.parameters:
        for aspect, parameters in PROTECTION_PARAMETERS.items():
            mine, other = chosen.profile.protection(aspect), first.profile.protection(aspect)
            unproven = {
                key
                for key in parameters & SERVICE_PARAMETERS[service]
                if chosen.parameters[key].state == "not-assessed" != first.parameters[key].state
            }
            if (
                set(mine.differences) - set(other.differences)
                or (mine.effect == "unknown" != other.effect)
                or unproven
            ):
                found.append(aspect)
    if chosen.component is None and any(
        option.component is not None or (chosen.milestone is None and option.milestone is not None)
        for option in among.options
    ):
        found.append("outside-infra")
    return tuple(sorted(found))


def _naming_problems(catalog: Catalog) -> list[str]:
    """Plan Z1.3.6, D10: kinds that exist and room for the shortest shortened name in every
    kind. Plan Z1.3.4c, D4: rules of names for every type with a module (a planned type may
    have them or not), no type outside the types of spec.yaml, never both the namespace and
    the suffix of the project for buckets, and a bucket unique on the whole platform with
    one of them (ADR-021: otherwise the buckets of two clients could take the same name).
    ``null`` is a platform without rules (its stages get SPEC-NAME-002), not a problem of
    the catalogue."""
    naming = catalog.naming
    if naming is None:
        return []
    where = f"{catalog.platform} naming"
    problems = [
        f"{where} {kind}: a type with a module has no kinds of names"
        for kind in COMPONENT_TYPES
        if kind not in naming.components
        and kind in catalog.components
        and isinstance(catalog.components[kind].supported, ModuleSupport)
    ]
    problems.extend(
        f"{where} {kind}: not a type of component"
        for kind in sorted(naming.components)
        if kind not in COMPONENT_TYPES
    )
    if naming.bucket_namespace is not None and naming.bucket_suffix is not None:
        problems.append(f"{where}: bucketNamespace and bucketSuffix exclude each other")
    bucket = naming.kinds.get("bucket")
    if (
        bucket is not None
        and bucket.within == "platform"
        and naming.bucket_namespace is None
        and naming.bucket_suffix is None
    ):
        problems.append(
            f"{where} bucket: unique on the whole platform, so it needs bucketNamespace or "
            "bucketSuffix (ADR-021)"
        )
    for kind, kinds in naming.components.items():
        problems.extend(
            f"{where} {kind}: the kind {name} has no rules"
            for name in kinds
            if name not in naming.kinds
        )
    for name, limit in logical_limits(naming).items():
        if limit < MIN_LOGICAL:
            problems.append(
                f"{where} {name}: room for {limit} characters of the logical part, fewer than "
                f"the {MIN_LOGICAL} a shortened name needs"
            )
    return problems


# Every character a value infra:* may have (plan Z1.3.6d, D2).
_VALUE_ALPHABET = frozenset(string.ascii_lowercase + string.digits + TAG_VALUE_PUNCTUATION)


def _tag_problems(catalog: Catalog) -> list[str]:
    """Plan Z1.3.6b, D11: every key infra:* and the shortest and longest value of each fit
    the rules of tags, with only letters, digits and ``punctuation``, and no reserved prefix.
    ``null`` is a platform whose rules are unknown, not a problem of the catalogue.

    A prefix is compared without regard to letter case, and a prefix made only of characters
    a value may have counts as a prefix of a value too (D2): no source says how AWS compares
    them, so this is infra's own choice, the stricter one (fail-closed). The bounds come from
    ``infra.domain.naming.tags`` only (condition 12). The problems follow ``TAG_KEYS``."""
    rules = catalog.tags
    if rules is None:
        return []
    where = f"{catalog.platform} tags"
    problems = [
        f"{where}: the key {key} is longer than keyMaxLength ({rules.key_max_length})"
        for key in TAG_KEYS
        if len(key) > rules.key_max_length
    ]
    for key in TAG_KEYS:
        low, high = TAG_VALUE_LENGTHS[key]
        if low < rules.value_min_length:
            problems.append(
                f"{where}: a value of {key} may have {low} characters, fewer than "
                f"valueMinLength ({rules.value_min_length})"
            )
        if high > rules.value_max_length:
            problems.append(
                f"{where}: a value of {key} may have {high} characters, more than "
                f"valueMaxLength ({rules.value_max_length})"
            )
    for part, used in (("keys", TAG_KEY_PUNCTUATION), ("values", TAG_VALUE_PUNCTUATION)):
        problems.extend(
            f"{where}: the {part} infra:* use '{char}', which punctuation does not allow"
            for char in used
            if char not in rules.punctuation
        )
    for prefix in rules.reserved_prefixes:
        folded = prefix.lower()
        problems.extend(
            f"{where}: the key {key} starts with the reserved prefix {prefix}"
            for key in TAG_KEYS
            if key.lower().startswith(folded)
        )
        if set(folded) <= _VALUE_ALPHABET:
            problems.append(
                f"{where}: a value infra:* may start with the reserved prefix {prefix}, whose "
                "characters a value may have"
            )
    return problems


# --- the rule -------------------------------------------------------------------------------


def _quoted(values: Sequence[str]) -> str:
    return ", ".join(f'"{value}"' for value in values)


def _allowed(field: FieldValues | FieldSizes | FieldVersions) -> tuple[str, ...]:
    """The allowed values in a fixed order (review r1, condition 6)."""
    if isinstance(field, FieldValues):
        return field.values
    if isinstance(field, FieldSizes):
        known = [size for size in SIZES if size in field.sizes]
        return (*known, *sorted(set(field.sizes) - set(SIZES)))
    return tuple(sorted(field.versions, key=int))


def _value_problem(
    field: FieldSupport | None, value: object, platform: str
) -> tuple[str, str] | None:
    """The code and message for one value, or None."""
    if field is None:
        return CATALOG_FIELD, (
            f"The catalogue of {platform} has no entry for this field, so infra cannot tell "
            f"whether {platform} supports it (fail-closed). Use another platform for this "
            "stage; the gap is a bug of infra's catalogue." + _SEE
        )
    if isinstance(field, FieldUnsupported):
        if value is None:
            return None
        planned = f" (planned: {field.milestone})" if field.milestone is not None else ""
        return CATALOG_FIELD, (
            f"Not supported on {platform}{planned}: {field.reason} Remove the value or use "
            "another platform for this stage." + _SEE
        )
    if value is None or isinstance(field, FieldAny):
        return None
    if isinstance(field, FieldRange):
        # Whole numbers only (review r1, condition 5): a bool is an int in Python.
        whole = isinstance(value, int) and not isinstance(value, bool)
        if whole and field.min <= typing.cast("int", value) <= field.max:
            return None
        return CATALOG_VALUE, (
            f"Not within the limits of {platform}: from {field.min} to {field.max} "
            f"{field.unit}. Use a value within them or another platform for this stage." + _SEE
        )
    allowed = _allowed(field)
    if value in allowed:
        return None
    return CATALOG_VALUE, (
        f"Not offered on {platform}: use one of {_quoted(allowed)}, or another platform for "
        "this stage." + _SEE
    )


def _value_of(component: BaseModel, names: tuple[str, ...]) -> object:
    value: object = component
    for name in names:
        if value is None:
            return None
        value = getattr(value, name)
    return value


def component_findings(component: BaseModel, catalog: Catalog) -> list[tuple[DataPath, str, str]]:
    """The findings of one component on the catalogue's platform: each with its path within
    the component, its code and its message, in the order of the model's fields."""
    kind = getattr(component, "type", None)
    if not isinstance(kind, str) or kind not in LEAVES:
        msg = "not a component of spec.yaml"
        raise TypeError(msg)
    platform = catalog.platform
    entry = catalog.components.get(kind)
    if entry is None:
        message = (
            f"{kind} has no entry in the catalogue of {platform}, so it is not supported there "
            "in this version (fail-closed); use another platform for this stage." + _SEE
        )
        return [(("type",), CATALOG_TYPE, message)]
    supported = entry.supported
    if isinstance(supported, PlannedSupport):
        message = (
            f"{kind} is not supported on {platform} in this version (planned: "
            f"{supported.milestone}); use another platform for this stage or wait for that "
            "milestone." + _SEE
        )
        return [(("type",), CATALOG_TYPE, message)]
    found: list[tuple[DataPath, str, str]] = []
    for leaf in LEAVES[kind]:
        problem = _value_problem(
            supported.fields.get(leaf.key), _value_of(component, leaf.names), platform
        )
        if problem is not None:
            found.append((leaf.path, *problem))
    return found


def region_rule(stack: Stack, catalogs: Catalogs, locate: Locate) -> list[Finding]:
    """SPEC-REGION-002 (plan Z1.3.5, D4): the region of the stage is among the regions the
    catalogue of its platform allows for the stage's class of data (``Regions.allows``;
    a class without an entry allows none). A region outside the platform's known regions,
    when the catalogue lists them, gets the same code with a message of its own instead (plan
    Z1.2.8c, D5; the lists of classes are within ``known``, so the code is unchanged). A
    platform without a catalogue gives no finding here: SPEC-CATALOG-001 reports it. A rule
    of its own, not of ``platform_rules``, which reads only the axis ``supported``
    (ADR-038)."""
    catalog = catalogs.get(stack.spec.cloud)
    spec = stack.spec
    if catalog is None or catalog.regions.allows(spec.data_class, spec.region):
        return []
    known = catalog.regions.known
    if isinstance(known, RegionList) and spec.region not in known.regions:
        message = _unknown_region_message(catalog.platform, known)
    else:
        message = region_message(catalog, spec.data_class)
    return [
        Finding(
            source=SOURCE,
            severity="error",
            code=REGION_DATA,
            message=message,
            location=locate(("spec", "region")),
        )
    ]


def _unknown_region_message(platform: str, known: RegionList) -> str:
    """The message of SPEC-REGION-002 for a region its platform does not have: the list is
    the catalogue's, data of infra, never the region from the file (invariant 9)."""
    return (
        f"This region is not a region of {platform} in its catalogue: "
        f"{_quoted(sorted(known.regions))}. Choose one of these regions, or correct spec.cloud "
        "if the stage belongs to another platform." + _SEE
    )


def region_message(catalog: Catalog, data_class: str) -> str:
    """The message of SPEC-REGION-002 on the catalogue's platform, both for a class with a
    list of regions and for a class without an entry; one text for ``region_rule`` and the
    availability of blueprints (plan Z1.3.10e, D3)."""
    listed = catalog.regions.data_classes.get(data_class)
    if isinstance(listed, RegionList):
        return (
            f"The class of data of this stage (dataClass) may be kept on {catalog.platform} only "
            f"in {_quoted(sorted(listed.regions))}: choose one of these regions, or correct "
            "dataClass if the stage keeps no such data." + _SEE
        )
    return (
        f"The catalogue of {catalog.platform} allows no region for the class of data of "
        "this stage (dataClass), so infra cannot place it there (fail-closed). Correct "
        "dataClass or use another platform; the gap is a bug of infra's catalogue." + _SEE
    )


def require_date(today: dt.date) -> None:
    """``today`` is a date, never a ``datetime`` (a subclass of date), so the comparisons
    with the catalogue's dates are of days (plan Z1.3.5, D1)."""
    if not isinstance(today, dt.date) or isinstance(today, dt.datetime):
        msg = "today must be a datetime.date, not a datetime"
        raise TypeError(msg)


def _version_problem(
    field: FieldVersions, value: str, platform: str, today: dt.date
) -> tuple[Severity, str, str] | None:
    """The finding of a version offered by the catalogue, by the end of its standard
    support. The date in the catalogue is the last day of standard support: the RDS
    calendar (rds-pg-calendar) gives the end of 15 as 29 February 2028 and the start of
    Extended Support charges as 1 March 2028, so the error comes from the next day on."""
    end = field.versions[value].standard_support_end
    after = (
        "after that day the platform may charge for extended support (RDS Extended Support "
        "on aws) or upgrade the version on its own."
    )
    if today > end:
        live = [
            major
            for major in _allowed(field)
            if today <= field.versions[major].standard_support_end
        ]
        change = (
            f"Change version to one of {_quoted(live)}."
            if live
            else f"No version has standard support on {platform} any more."
        )
        message = (
            f"The standard support of this version on {platform} ended on {end}; {after} {change}"
        )
        return "error", VERSION_ENDED, message + _SEE
    if (end - today).days <= SUPPORT_LEAD_DAYS:
        message = (
            f"The standard support of this version on {platform} ends on {end}: plan the change "
            f"of version before that day; {after}"
        )
        return "warning", VERSION_ENDING, message + _SEE
    return None


def version_findings(
    component: BaseModel, catalog: Catalog, today: dt.date
) -> list[tuple[DataPath, Severity, str, str]]:
    """SPEC-VERSION-001 and -002 of one component on the catalogue's platform (plan Z1.3.5,
    D2): each with its path within the component, severity, code and message. A version
    outside the catalogue is SPEC-CATALOG-003's and gives nothing here, nor does a type
    planned or without an entry. For the parameters of blueprints too (Z1.3.10)."""
    require_date(today)
    kind = getattr(component, "type", None)
    if not isinstance(kind, str) or kind not in LEAVES:
        msg = "not a component of spec.yaml"
        raise TypeError(msg)
    entry = catalog.components.get(kind)
    if entry is None or not isinstance(entry.supported, ModuleSupport):
        return []
    found: list[tuple[DataPath, Severity, str, str]] = []
    for leaf in LEAVES[kind]:
        field = entry.supported.fields.get(leaf.key)
        value = _value_of(component, leaf.names)
        if isinstance(field, FieldVersions) and isinstance(value, str) and value in field.versions:
            problem = _version_problem(field, value, catalog.platform, today)
            if problem is not None:
                found.append((leaf.path, *problem))
    return found


def version_rule(stack: Stack, catalogs: Catalogs, today: dt.date, locate: Locate) -> list[Finding]:
    """SPEC-VERSION-001 (error) and SPEC-VERSION-002 (warning) of every component of the
    stage, in canonical order; a platform without a catalogue gives none (SPEC-CATALOG-001
    reports it)."""
    catalog = catalogs.get(stack.spec.cloud)
    if catalog is None:
        return []
    found = [
        Finding(
            source=SOURCE,
            severity=severity,
            code=code,
            message=message,
            location=locate(("spec", "components", index, *path)),
        )
        for index, component in enumerate(stack.spec.components)
        for path, severity, code, message in version_findings(component, catalog, today)
    ]
    return sorted(found, key=Finding.sort_key)


def platform_rules(stack: Stack, catalogs: Catalogs, locate: Locate) -> list[Finding]:
    """Every finding of the catalogue of the stage's platform, in canonical order.

    ``ValueError`` when a catalogue lies under the key of another platform: a bug of the
    caller, not a finding (review r1, condition 3).
    """
    for key, keyed in catalogs.items():
        if key != keyed.platform:
            msg = "a catalogue lies under the key of another platform"
            raise ValueError(msg)

    def finding(code: str, message: str, path: DataPath) -> Finding:
        return Finding(
            source=SOURCE, severity="error", code=code, message=message, location=locate(path)
        )

    catalog = catalogs.get(stack.spec.cloud)
    if catalog is None:
        return [finding(CATALOG_TYPE, NO_CATALOG, ("spec", "cloud"))]
    found = [
        finding(code, message, ("spec", "components", index, *path))
        for index, component in enumerate(stack.spec.components)
        for path, code, message in component_findings(component, catalog)
    ]
    return sorted(found, key=Finding.sort_key)


__all__ = [
    "CATALOG_FIELD",
    "CATALOG_TYPE",
    "CATALOG_VALUE",
    "COMPONENT_TYPES",
    "LEAVES",
    "NO_CATALOG",
    "REGION_DATA",
    "SUPPORT_LEAD_DAYS",
    "VERSION_ENDED",
    "VERSION_ENDING",
    "Leaf",
    "catalog_problems",
    "component_findings",
    "platform_rules",
    "region_message",
    "region_rule",
    "require_date",
    "version_findings",
    "version_rule",
]
