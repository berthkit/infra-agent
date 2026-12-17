"""The parameters of a blueprint and their domains (ADR-026, ADR-033; plan Z1.3.10e, D2).

``resolve`` takes the values already typed (the text of ``--set`` is Z1.3.10c's) and gives
every value after its domain, with the defaults. The domains come from the models of
spec.yaml and from the catalogue, never from copies:

- ``cloud``: the platforms with a catalogue (``PLATFORMS``);
- ``region``: the form of the catalogue's regions, the list ``known`` of the platform when it
  is a list, and the validator of the field ``region`` of the platform's variant of ``spec``
  when there is one; not checked when ``cloud`` is out of its domain or has no catalogue;
- ``owner``, ``stage``: the identifiers of spec.yaml, a stage never with the prefix
  ``bootstrap`` (infra derives those stages from project.yaml);
- ``component``: the identifier of a component, never one infra reserves for the bootstrap
  stages, nor ``null``, which a person may give to mean "no value" (it would name a resource);
- ``dataClass``: ``DataClass``;
- ``field``: the annotation of the field of the component where the parameter is used,
  with its metadata (validators, limits, strictness; review r1, FR1).

Every error of the parameters at once, raised as ``Failed`` in canonical order. Messages
are fixed texts and data of infra: never a value or an unknown name from the input
(invariant 9).
"""

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Any, get_args

from pydantic import BaseModel, TypeAdapter, ValidationError

from infra.domain.blueprints.models import Blueprint, Parameter, ParamValue, uses
from infra.domain.catalog.models import PLATFORMS, REGION_PATTERN, Catalogs, RegionList
from infra.domain.human_file import error_message, raise_findings
from infra.domain.naming import BOOTSTRAP_COMPONENTS
from infra.domain.results import Finding, Location
from infra.domain.spec.check import SPEC
from infra.domain.spec.models import DataClass, StackSpec
from infra.domain.spec.platform import COMPONENT_TYPES
from infra.domain.tenancy.ids import (
    ID_MAX,
    ID_MIN,
    OWNER_MAX,
    RESERVED_PREFIX,
    STAGE_MAX,
    id_problem,
)

SOURCE = "blueprint"
PARAM_UNKNOWN = "BLUEPRINT-PARAM-001"
PARAM_MISSING = "BLUEPRINT-PARAM-002"
PARAM_DOMAIN = "BLUEPRINT-PARAM-003"
STAGE_SAME = "BLUEPRINT-STAGE-001"
# Only a field that takes null gets it (plan Z1.3.10h, D8): there null means never.
NEVER = " To never delete by age, give null."
NO_FIELD = "a parameter of the kind field is used in no field of a component of the blueprint"


def _variants() -> Mapping[str, type[BaseModel]]:
    union, *_ = get_args(StackSpec)
    models: tuple[type[BaseModel], ...] = get_args(union) or (union,)
    return MappingProxyType(
        {str(get_args(m.model_fields["cloud"].annotation)[0]): m for m in models}
    )


# The variants of spec by the value of cloud: one per platform with a variant of spec.
SPEC_VARIANTS = _variants()
_REGION = re.compile(REGION_PATTERN)


def _adapter(model: type[BaseModel], path: tuple[str, ...]) -> TypeAdapter[Any] | None:
    """The type of the field at a path of aliases, with its metadata; None when absent."""
    info = None
    current: object = model
    for key in path:
        if not (isinstance(current, type) and issubclass(current, BaseModel)):
            return None
        info = next((i for n, i in current.model_fields.items() if (i.alias or n) == key), None)
        if info is None:
            return None
        current = info.annotation
    if info is None:
        return None
    # The annotation alone lacks the validators, limits and strictness (review r1, FR1).
    annotation: Any = info.annotation
    if info.metadata:
        annotation = Annotated[annotation, *info.metadata]
    return TypeAdapter(annotation)


def _by_type(adapter: TypeAdapter[Any], value: object) -> str | None:
    try:
        adapter.validate_python(value)
    except ValidationError as exc:
        error = exc.errors(include_input=False, include_url=False)[0]
        return error_message(error, value, (), SPEC)
    return None


def _field_problem(blueprint: Blueprint, name: str, value: object) -> str | None:
    """``ValueError`` when the blueprint uses the parameter in no field of a model: a broken
    blueprint is a bug of infra, never a finding of a client (D1; blueprint_problems)."""
    use = next((u for u in uses(blueprint) if u.param == name and u.kind == "leaf"), None)
    kind = None
    if use is not None and use.component is not None:
        kind = blueprint.stages[use.stage].components[use.component].get("type")
    model = COMPONENT_TYPES.get(kind) if isinstance(kind, str) else None
    adapter = None if model is None or use is None else _adapter(model, use.path)
    if adapter is None:
        raise ValueError(NO_FIELD)
    return _by_type(adapter, value)


def _never(blueprint: Blueprint, parameter: Parameter) -> str:
    """The hint that null means never, for a parameter of a field that takes null."""
    if parameter.kind != "field" or _field_problem(blueprint, parameter.name, None) is not None:
        return ""
    return NEVER


def _region_problem(value: str, cloud: object, catalogs: Catalogs) -> str | None:
    catalog = catalogs.get(cloud) if isinstance(cloud, str) and cloud in PLATFORMS else None
    if catalog is None:
        return None  # cloud is out of its domain or has no catalogue (gaps reports it)
    known = catalog.regions.known
    if isinstance(known, RegionList):
        if value not in known.regions:
            regions = ", ".join(known.regions)
            return f"must be one of the regions of {catalog.platform} in the catalogue: {regions}"
        return None
    if not _REGION.fullmatch(value):
        return "must have the form of a region, e.g. eu-central-1"
    variant = SPEC_VARIANTS.get(catalog.platform)
    adapter = None if variant is None else _adapter(variant, ("region",))
    return None if adapter is None else _by_type(adapter, value)


def domain_problem(
    blueprint: Blueprint, parameter: Parameter, value: object, cloud: object, catalogs: Catalogs
) -> str | None:
    """Why ``value`` is outside the domain of ``parameter``, or None; ``cloud`` is the value
    of the parameter cloud (the domain of region depends on it). Never repeats the value.
    ``ValueError`` (``NO_FIELD``) for a parameter of the kind field used in no field."""
    if value is not None and not isinstance(value, str | int):  # a bool is an int
        return "must be text, a whole number, true, false or null"
    if parameter.kind == "field":
        return _field_problem(blueprint, parameter.name, value)
    if not isinstance(value, str):
        return "must be text"
    match parameter.kind:
        case "cloud":
            return None if value in PLATFORMS else f"must be one of {', '.join(PLATFORMS)}"
        case "region":
            return _region_problem(value, cloud, catalogs)
        case "owner":
            return id_problem(value, ID_MIN, OWNER_MAX)
        case "stage":
            if value.startswith(RESERVED_PREFIX):
                return (
                    f"must not start with {RESERVED_PREFIX}: infra derives the bootstrap stages "
                    "from project.yaml (ADR-033)"
                )
            return id_problem(value, ID_MIN, STAGE_MAX)
        case "component":
            if value in BOOTSTRAP_COMPONENTS or value == "null":
                reserved = ", ".join(sorted(BOOTSTRAP_COMPONENTS))
                return f"must not be null or one of {reserved}, which infra reserves"
            return id_problem(value, ID_MIN, ID_MAX)
        case "dataClass":
            classes = get_args(DataClass)
            return None if value in classes else f"must be one of {', '.join(classes)}"


def _finding(code: str, field: str, message: str) -> Finding:
    return Finding(
        source=SOURCE, severity="error", code=code, message=message, location=Location(field=field)
    )


def _sentence(name: str, problem: str) -> str:
    # A validator's reason ("must ...", "is ...") follows the subject; a fixed text of
    # human_file is a sentence of its own.
    end = "" if problem.endswith(".") else "."
    if problem[:1].islower():
        return f"The value of the parameter {name} {problem}{end}"
    return f"The parameter {name}: {problem}{end}"


def resolve(
    blueprint: Blueprint, values: Mapping[str, ParamValue], catalogs: Catalogs
) -> Mapping[str, ParamValue]:
    """Every parameter of the blueprint with its value after its domain, in the order of the
    blueprint, defaults included; ``Failed`` with every error of the parameters. ``None`` for
    a parameter of the kind field is a value (null), checked by its domain; for a required
    parameter of another kind it is no value (plan Z1.3.10h, D2)."""
    findings: list[Finding] = []
    names = [parameter.name for parameter in blueprint.parameters]
    if any(name not in names for name in values):
        findings.append(
            _finding(
                PARAM_UNKNOWN,
                "parameters",
                f"Unknown parameter name: the blueprint {blueprint.metadata.name} takes only "
                f"{', '.join(names)}.",
            )
        )
    given: dict[str, ParamValue] = {}
    for parameter in blueprint.parameters:
        value = values.get(parameter.name)
        null = parameter.name in values and parameter.kind == "field"
        if parameter.required and value is None and not null:
            message = "This parameter is required: give it a value." + _never(blueprint, parameter)
            findings.append(_finding(PARAM_MISSING, f"parameters.{parameter.name}", message))
            continue
        given[parameter.name] = value if parameter.name in values else parameter.default
    cloud_name = blueprint.of_kind("cloud").name
    cloud = given.get(cloud_name)
    stages: dict[str, list[str]] = {}
    for parameter in blueprint.parameters:
        if parameter.name not in given:
            continue
        value = given[parameter.name]
        problem = domain_problem(blueprint, parameter, value, cloud, catalogs)
        if problem is not None:
            where = f"parameters.{parameter.name}"
            message = _sentence(parameter.name, problem) + _never(blueprint, parameter)
            findings.append(_finding(PARAM_DOMAIN, where, message))
        elif parameter.kind == "stage" and isinstance(value, str):
            stages.setdefault(value, []).append(parameter.name)
    for same in stages.values():
        if len(same) > 1:
            message = "Two parameters give the same stage: give each stage its own identifier."
            findings.extend(_finding(STAGE_SAME, f"parameters.{name}", message) for name in same)
    raise_findings(findings)
    return MappingProxyType(given)


__all__ = [
    "NO_FIELD",
    "PARAM_DOMAIN",
    "PARAM_MISSING",
    "PARAM_UNKNOWN",
    "SOURCE",
    "SPEC_VARIANTS",
    "STAGE_SAME",
    "domain_problem",
    "resolve",
]
