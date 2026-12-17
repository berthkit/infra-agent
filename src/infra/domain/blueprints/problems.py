"""What keeps a blueprint from being whole (plan Z1.3.10e, D1; the pattern of
``catalog_problems``).

The adapter calls it on load (Z1.3.10c), so a broken blueprint never ships: every problem is
a bug of infra (exit code 1), never a finding of a client. The texts carry the blueprint's
own names only.
"""

import re
from collections import Counter
from collections.abc import Mapping
from types import MappingProxyType

from infra.domain.blueprints.models import (
    BUILT_IN,
    Blueprint,
    Param,
    ParamKind,
    ParamValue,
    UseKind,
    build_component,
    node_at,
    uses,
)
from infra.domain.blueprints.params import NO_FIELD, domain_problem
from infra.domain.spec.platform import LEAVES

# The kind of parameter each place of a template takes.
_TAKES: Mapping[UseKind, ParamKind] = {
    "stage": "stage",
    "dataClass": "dataClass",
    "dependsOn": "stage",
    "ref": "stage",
    "leaf": "field",
    "name": "component",
}
# Whether a value of a field can delete data of a client, for every leaf field of every type
# (ADR-026, change of 2026-12-17; plan Z1.3.10h, D6). A test holds it to LEAVES, so a new field
# waits for a decision. versioning: false protects less, but deletes nothing by itself.
DELETES_DATA: Mapping[str, Mapping[str, bool]] = MappingProxyType(
    {
        "network": {"cidr": False, "egress": False},
        "postgres": {
            "network.ref": False,
            "version": False,
            "size": False,
            "storageGb": False,
            "highAvailability": False,
            "backup.retentionDays": True,
        },
        "bucket": {
            "versioning": False,
            "lifecycle.expireAfterDays": True,
            "lifecycle.noncurrentExpireAfterDays": True,
        },
    }
)
# ADR-026: the sixth parameter of the kind field means a new blueprint.
MAX_FIELDS = 5
# Stands in for a required number of days: within the limits of every field that deletes data,
# also of one that takes no null (backup.retentionDays).
_STAND_IN_DAYS = 7


def _built_in(blueprint: Blueprint) -> list[str]:
    problems: list[str] = []
    for kind in BUILT_IN:
        found = [p for p in blueprint.parameters if p.kind == kind]
        if [p.name for p in found] != [kind]:
            problems.append(f"the blueprint must have one parameter {kind}, of the kind {kind}")
        elif kind != "cloud" and not found[0].required:
            problems.append(f"the parameter {kind} must have no default")
    return problems


def _uses(blueprint: Blueprint) -> list[str]:
    problems: list[str] = []
    by_name = {p.name: p for p in blueprint.parameters}
    defined = {t.stage.param: index for index, t in enumerate(blueprint.stages)}
    for use in uses(blueprint):
        where = f"the stage {blueprint.stages[use.stage].stage.param}"
        parameter = by_name.get(use.param)
        if parameter is None:
            problems.append(f"{where}: the parameter {use.param} is not declared")
            continue
        if parameter.kind != _TAKES[use.kind]:
            problems.append(
                f"{where}: the parameter {use.param} of the kind {parameter.kind} cannot be used "
                f"as {use.kind}"
            )
        elif use.kind in {"dependsOn", "ref"} and defined.get(use.param, use.stage) >= use.stage:
            problems.append(f"{where}: {use.kind} may point only to an earlier stage")
        if use.kind == "leaf" and use.component is not None:
            component = blueprint.stages[use.stage].components[use.component]
            kind = component.get("type")
            key = ".".join(use.path)
            leaves = LEAVES.get(kind, ()) if isinstance(kind, str) else ()
            # A reference leaf (network.ref) never takes a parameter: {ref: {…}} is always a
            # node of a reference (models.py).
            if key not in {leaf.key for leaf in leaves}:
                problems.append(f"{where}: {key} is not a field of a fixed type a parameter takes")
    counts = Counter(use.param for use in uses(blueprint))
    stages = Counter(t.stage.param for t in blueprint.stages)
    for parameter in blueprint.parameters:
        name = parameter.name
        if parameter.kind not in BUILT_IN and counts[name] == 0:
            problems.append(f"the parameter {name} is not used")
        if parameter.kind == "field" and counts[name] != 1:
            problems.append(f"the parameter {name} of the kind field needs one use")
        if parameter.kind == "component" and counts[name] != 1:
            problems.append(f"the parameter {name} must name exactly one component")
        if parameter.kind == "stage" and stages[name] != 1:
            problems.append(f"the parameter {name} must give the stage of exactly one template")
    return problems


def times_named(days: object, text: str) -> int:
    """How many times the text names this number of days: ``7 days``, not ``1-7 days``, ``0.7
    days`` or ``17 days``. Two fixed values of the same number need two mentions."""
    return len(re.findall(rf"(?<!\S){re.escape(str(days))} days\b", text))


def _data_loss(blueprint: Blueprint) -> list[str]:
    """The rules of ADR-026 about parameters and data: a value that can delete data has no
    default, and the description names a fixed one (plan Z1.3.10h, D5)."""
    problems = [
        f"the parameter {p.name} of the kind dataClass must have no default"
        for p in blueprint.parameters
        if p.kind == "dataClass" and not p.required
    ]
    if sum(p.kind == "field" for p in blueprint.parameters) > MAX_FIELDS:
        problems.append(
            f"more than {MAX_FIELDS} parameters of the kind field: make a new blueprint"
        )
    fixed: list[tuple[str, str]] = []
    for template in blueprint.stages:
        for component in template.components:
            kind = str(component.get("type"))
            for leaf in LEAVES.get(kind, ()):
                key, node = leaf.key, node_at(component, leaf.path)
                deletes = DELETES_DATA.get(kind, {}).get(key)
                if deletes is None:
                    problems.append(f"{key} of the type {kind} has no decision about data")
                elif isinstance(node, Param):
                    parameter = blueprint.parameter(node.param)
                    if parameter is not None and parameter.required != deletes:
                        rule = "can delete data: no default" if deletes else "needs a default"
                        problems.append(f"the parameter {node.param} of {key} {rule}")
                elif deletes and node is not None:
                    fixed.append((key, str(node)))
    needed = Counter(days for _, days in fixed)
    return problems + [
        f"the description must name {key}: {days} days"
        for key, days in fixed
        if times_named(days, blueprint.metadata.description) < needed[days]
    ]


def _defaults(blueprint: Blueprint) -> list[str]:
    problems: list[str] = []
    cloud = blueprint.of_kind("cloud").default
    seen: dict[ParamValue, str] = {}
    for parameter in blueprint.parameters:
        if parameter.required:
            continue
        try:
            problem = domain_problem(blueprint, parameter, parameter.default, cloud, {})
        except ValueError as error:  # NO_FIELD only: _uses names the place (O6)
            if str(error) != NO_FIELD:
                raise
            problems.append(f"the parameter {parameter.name} is used in no field")
            continue
        if problem is not None:
            problems.append(f"the default of {parameter.name} is not valid: {problem}")
        if parameter.kind == "stage":
            if parameter.default in seen:
                first = seen[parameter.default]
                problems.append(f"the parameters {first} and {parameter.name} share a default")
            seen[parameter.default] = parameter.name
    return problems


def _components(blueprint: Blueprint) -> list[str]:
    """Each component built with the defaults passes its model; a required parameter takes a
    stand-in: a number of days for a field (only one that deletes data has no default), an
    identifier for the rest."""
    values: dict[str, ParamValue] = {}
    for index, p in enumerate(blueprint.parameters):
        stand_in = _STAND_IN_DAYS if p.kind == "field" else f"stage{index}"
        values[p.name] = stand_in if p.required else p.default
    problems: list[str] = []
    for template in blueprint.stages:
        for number, component in enumerate(template.components):
            try:
                build_component(component, values)
            except ValueError:
                problems.append(
                    f"the stage {template.stage.param}: the component {number} does not pass "
                    "its model with the defaults"
                )
    return problems


def blueprint_problems(blueprint: Blueprint) -> list[str]:
    """What keeps the blueprint from being whole; empty when it is (D1)."""
    names = [p.name for p in blueprint.parameters]
    repeated = sorted({name for name in names if names.count(name) > 1})
    if repeated:
        return [f"the names of parameters repeat: {', '.join(repeated)}"]
    problems = _built_in(blueprint)
    if problems:
        return problems
    problems = _uses(blueprint) + _data_loss(blueprint) + _defaults(blueprint)
    return problems or _components(blueprint)


__all__ = ["DELETES_DATA", "MAX_FIELDS", "blueprint_problems", "times_named"]
