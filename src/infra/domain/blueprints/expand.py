"""The expansion of a blueprint into the bytes of spec.yaml files (ADR-020, ADR-026, ADR-033;
plan Z1.3.10e, D4).

A pure function: the parameters (``resolve``), the availability (``gaps``), the models
``Stack`` with the origin in ``metadata.blueprint``, the bytes of the emitter with a fixed
header, then the same checks as a file a human writes (``check_stack_text`` of each file at
its place, ``environment_rules`` over the files of the expansion). Nothing is written here
(Z1.3.10c). A finding of the checks moves to the form of availability, since there is no
file yet: ``stages.<stage>.`` and its field, never a path, line or column (condition 5).

An error of infra (a model that rejects the data built, a platform without a variant of
``spec``, a release of infra outside its form) is a ``ValueError`` with fixed text, never a
value of the input (condition 7 of the plan).
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import TypeAdapter, ValidationError

from infra.domain.blueprints.availability import gap_findings, resolved_gaps
from infra.domain.blueprints.models import Blueprint, Param, ParamValue, build
from infra.domain.blueprints.params import SPEC_VARIANTS, resolve
from infra.domain.catalog.models import Catalogs
from infra.domain.human_file import raise_findings
from infra.domain.results import Failed, Finding, Location
from infra.domain.spec.canonical import spec_hash
from infra.domain.spec.check import check_stack_text
from infra.domain.spec.environment import StageFile, environment_rules
from infra.domain.spec.models import API_VERSION, KIND, Stack, ToolVersion
from infra.domain.tenancy.ids import env_problem, id_problem
from infra.domain.yaml_output import dump_yaml

# Fixed printable ASCII without a version or a value of a parameter (condition 10): the file
# came from a blueprint and now belongs to a human (ADR-020).
HEADER = (
    "# Expanded from a blueprint of infra. This file now belongs to you: edit it",
    "# like any spec.yaml; infra checks it the same way.",
)
_TARGET = "the client, project or environment of an expansion is not a valid identifier"
_TOOL_VERSION = "the release of infra of an expansion does not have the form of a release"
_NO_VARIANT = "the platform has no variant of spec in this release of infra"
_MODEL = "a stage of the blueprint does not pass the model of spec.yaml"
_NOWHERE = "a finding of the check of an expansion has no file of the expansion"
_VERSION: TypeAdapter[str] = TypeAdapter(ToolVersion)


@dataclass(frozen=True)
class Target:
    """The client, project and environment of the expansion, checked on construction."""

    client: str
    project: str
    environment: str

    def __post_init__(self) -> None:
        ids = (self.client, self.project, self.environment)
        if not all(isinstance(value, str) for value in ids) or (
            id_problem(self.client) or id_problem(self.project) or env_problem(self.environment)
        ):
            raise ValueError(_TARGET)


@dataclass(frozen=True)
class ExpandedStage:
    stage: str
    path: str  # relative to the root of the client repository, POSIX
    content: bytes
    stack: Stack
    spec_hash: str


@dataclass(frozen=True)
class Expansion:
    blueprint: str
    version: str  # the release of infra that expanded it
    stages: tuple[ExpandedStage, ...]  # in the order of the blueprint
    warnings: tuple[Finding, ...]


def _stack(
    blueprint: Blueprint,
    index: int,
    resolved: Mapping[str, ParamValue],
    target: Target,
    version: str,
) -> Stack:
    template = blueprint.stages[index]
    kept = template.data_class
    data: dict[str, Any] = {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "metadata": {
            "client": target.client,
            "project": target.project,
            "environment": target.environment,
            "stage": resolved[template.stage.param],
            "owner": resolved[blueprint.of_kind("owner").name],
            "blueprint": {"name": blueprint.metadata.name, "version": version},
        },
        "spec": {
            "cloud": resolved[blueprint.of_kind("cloud").name],
            "region": resolved[blueprint.of_kind("region").name],
            "dataClass": resolved[kept.param] if isinstance(kept, Param) else kept,
            "dependsOn": [resolved[entry.param] for entry in template.depends_on],
            "components": [build(node, resolved) for node in template.components],
        },
    }
    try:
        return Stack.model_validate(data)
    except ValidationError:
        raise ValueError(_MODEL) from None


def _moved(finding: Finding, stages: Mapping[str, str]) -> Finding:
    """The finding at ``stages.<stage>.<field>``, without the file (condition 5)."""
    where = finding.location
    stage = stages.get(where.path) if where is not None and where.path is not None else None
    if where is None or stage is None:
        raise ValueError(_NOWHERE)
    field = f"stages.{stage}" + (f".{where.field}" if where.field else "")
    return Finding(
        source=finding.source,
        severity=finding.severity,
        code=finding.code,
        message=finding.message,
        location=Location(field=field),
    )


def moved_findings(findings: Iterable[Finding], expansion: Expansion) -> tuple[Finding, ...]:
    """The findings of a file of the expansion at ``stages.<stage>.…``; the findings of other
    files (the stages already in the environment) keep their path (plan Z1.3.10c, D4)."""
    by_path = {stage.path: stage.stage for stage in expansion.stages}
    return tuple(
        _moved(finding, by_path)
        if finding.location is not None and finding.location.path in by_path
        else finding
        for finding in findings
    )


def expand(
    blueprint: Blueprint,
    values: Mapping[str, ParamValue],
    target: Target,
    catalogs: Catalogs,
    *,
    tool_version: str,
) -> Expansion:
    """The spec.yaml files of the blueprint; ``Failed`` with the errors of the parameters,
    the gaps of availability or the errors of the checks of the files."""
    try:
        version = _VERSION.validate_python(tool_version)
    except ValidationError:
        raise ValueError(_TOOL_VERSION) from None
    resolved = resolve(blueprint, values, catalogs)
    found = resolved_gaps(blueprint, resolved, catalogs)
    if found:
        raise Failed(*gap_findings(found))
    if resolved[blueprint.of_kind("cloud").name] not in SPEC_VARIANTS:
        raise ValueError(_NO_VARIANT)
    base = f"projects/{target.project}/envs/{target.environment}/stages"
    stacks = [_stack(blueprint, i, resolved, target, version) for i in range(len(blueprint.stages))]
    built: list[tuple[str, str, bytes, Stack]] = []
    files: list[StageFile] = []
    findings: list[Finding] = []
    for stack in stacks:
        stage = stack.metadata.stage
        path = f"{base}/{stage}/spec.yaml"
        content = dump_yaml(stack, header=HEADER)
        check = check_stack_text(content.decode("utf-8"), path)
        built.append((stage, path, content, stack))
        files.append(StageFile(path, check))
        findings.extend(check[1])
    findings.extend(environment_rules(files))
    by_path = {path: stage for stage, path, _, _ in built}
    warnings = raise_findings(_moved(finding, by_path) for finding in findings)
    return Expansion(
        blueprint=blueprint.metadata.name,
        version=version,
        stages=tuple(
            ExpandedStage(stage, path, content, stack, spec_hash(stack))
            for stage, path, content, stack in built
        ),
        warnings=warnings,
    )


__all__ = ["HEADER", "ExpandedStage", "Expansion", "Target", "expand", "moved_findings"]
