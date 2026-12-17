"""The availability of a blueprint per stage (ADR-033; plan Z1.3.10e, D3).

Each stage on the platform of ``cloud``, after the parameters are resolved with their
defaults, in this order: a platform without a catalogue (``spec.cloud``, then no more gaps
of the stage); a region the catalogue does not allow for the stage's class of data
(``spec.region``); the findings of the catalogue of each component built from its template
(``component_findings``, the axis ``supported`` of ADR-038). The components are built on
their own, before any ``Stack``: the model of a stage has no variant of every platform yet
(research F31). The day of the end of support of a version is not availability.

A gap names its blocking parameter: ``cloud`` for a type, the parameter of the kind field
in the leaf, and None for a fixed value of the blueprint, also for a reference
(``network.ref``): another identifier of a stage does not remove the gap (condition 7).
``gap_findings`` turns gaps into ``BLUEPRINT-PLATFORM-001`` at ``stages.<stage>.spec.…``
without a path: the files are not written yet (P2). The identifier of the stage in the
field comes from a parameter, after its domain.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from infra.domain.blueprints.models import (
    Blueprint,
    Node,
    Param,
    ParamValue,
    build_component,
    node_at,
)
from infra.domain.blueprints.params import SOURCE, resolve
from infra.domain.catalog.models import Catalogs
from infra.domain.results import Finding, Location
from infra.domain.spec.models import FIELD_NAMES
from infra.domain.spec.platform import (
    CATALOG_TYPE,
    NO_CATALOG,
    REGION_DATA,
    component_findings,
    region_message,
)
from infra.domain.tenancy.secrets import render_path
from infra.domain.yaml_input import DataPath

PLATFORM_GAP = "BLUEPRINT-PLATFORM-001"
FIXED = "It is a fixed value of the blueprint: the blueprint is not available on this platform."


@dataclass(frozen=True)
class Gap:
    """What keeps one stage of a blueprint from its platform."""

    stage: str
    component: str | None  # the identifier of the component; None for the envelope
    index: int | None
    field: str  # the path in the spec of the stage, e.g. spec.components[0].version
    parameter: str | None  # the blocking parameter; None for a fixed value
    code: str  # the code of the catalogue: SPEC-CATALOG-001..003 or SPEC-REGION-002
    message: str  # the text of the catalogue


def _blocking(node: Mapping[str, Node], path: DataPath, cloud: str) -> str | None:
    if path == ("type",):
        return cloud
    leaf = node_at(node, tuple(str(step) for step in path))
    return leaf.param if isinstance(leaf, Param) else None


def resolved_gaps(
    blueprint: Blueprint, resolved: Mapping[str, ParamValue], catalogs: Catalogs
) -> tuple[Gap, ...]:
    """The gaps of a blueprint whose parameters ``resolve`` gave, in the order of the
    stages, the components and the fields of the model."""
    cloud = blueprint.of_kind("cloud").name
    region = blueprint.of_kind("region").name
    platform, place = resolved[cloud], resolved[region]
    catalog = catalogs.get(platform) if isinstance(platform, str) else None
    found: list[Gap] = []
    for template in blueprint.stages:
        stage = str(resolved[template.stage.param])
        if catalog is None:
            found.append(Gap(stage, None, None, "spec.cloud", cloud, CATALOG_TYPE, NO_CATALOG))
            continue
        kept = template.data_class
        data_class = str(resolved[kept.param] if isinstance(kept, Param) else kept)
        if not catalog.regions.allows(data_class, str(place)):
            message = region_message(catalog, data_class)
            found.append(Gap(stage, None, None, "spec.region", region, REGION_DATA, message))
        for index, node in enumerate(template.components):
            component = build_component(node, resolved)
            for path, code, message in component_findings(component, catalog):
                field = render_path(("spec", "components", index, *path), FIELD_NAMES) or ""
                blocking = _blocking(node, path, cloud)
                found.append(Gap(stage, component.name, index, field, blocking, code, message))
    return tuple(found)


def gaps(
    blueprint: Blueprint, values: Mapping[str, ParamValue], catalogs: Catalogs
) -> tuple[Gap, ...]:
    """Every gap of the blueprint with these values; ``Failed`` with the errors of the
    parameters first, so no gap is computed from a value outside its domain (P2)."""
    return resolved_gaps(blueprint, resolve(blueprint, values, catalogs), catalogs)


def gap_findings(found: Sequence[Gap]) -> tuple[Finding, ...]:
    """One ``BLUEPRINT-PLATFORM-001`` per gap, in the order of the gaps (condition 3)."""
    return tuple(
        Finding(
            source=SOURCE,
            severity="error",
            code=PLATFORM_GAP,
            message=gap.message
            + " "
            + (FIXED if gap.parameter is None else f"Change the parameter {gap.parameter}."),
            location=Location(field=f"stages.{gap.stage}.{gap.field}"),
        )
        for gap in found
    )


__all__ = ["FIXED", "PLATFORM_GAP", "Gap", "gap_findings", "gaps", "resolved_gaps"]
