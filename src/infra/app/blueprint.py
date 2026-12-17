"""``infra blueprint expand``: the spec.yaml files of new stages from a blueprint (plan
Z1.3.10c, D4, D5, D9; ADR-026, ADR-033).

Every read and check first, then the write (D5): the context and the environment (D9); the
blueprint and ``--set``; the expansion with its own checks; the entries of ``stages/`` and
the collisions (P5), before any validation, since one stage twice is a bug of ``stacks_in``;
the stages already there alone, then together with the files of the expansion (D4: an
error of the first pass is theirs, ``BLUEPRINT-EXISTING-001``; an error of the second comes
from the expansion), with the names of the other environments of the project (plan Z1.3.9b:
an error there is ``BLUEPRINT-EXISTING-002``, never a stop); then the files, all or nothing. The day
and the release of infra come from ``cli/`` (D10): nothing here reads a clock.
"""

import datetime as dt
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath

from pydantic import JsonValue

from infra.app.context import resolve_context
from infra.app.validate import EnvironmentsOf, check_stage
from infra.domain.blueprints import Blueprint, Expansion, Target, expand, moved_findings
from infra.domain.blueprints.command import (
    STAGE_TAKEN,
    existing_failed,
    network_hint,
    others_unchecked,
    parse_sets,
    stage_collisions,
    stage_taken,
    unknown_blueprint,
)
from infra.domain.catalog.models import Catalogs
from infra.domain.context import ContextRequest, environment_required
from infra.domain.human_file import raise_findings
from infra.domain.results import Failed, Finding
from infra.domain.spec.check import check_stack_text
from infra.domain.spec.environment import StageFile, project_names, stacks_in
from infra.domain.tenancy.check import Tenancy
from infra.ports.environment_files import EnvironmentFiles, EnvironmentReader
from infra.ports.repo_context import RepoContext

SPEC_FILE = "spec.yaml"
EnvironmentFilesOf = Callable[[str, str], EnvironmentFiles]


@dataclass(frozen=True)
class ExpandRequest:
    context: ContextRequest
    blueprint: str
    sets: tuple[str, ...]  # the texts of --set, in the order given


@dataclass(frozen=True)
class ExpandResult:
    expansion: Expansion
    created: tuple[PurePosixPath, ...]
    findings: tuple[Finding, ...]  # warnings and info only

    def data(self) -> dict[str, JsonValue]:
        return {
            "blueprint": self.expansion.blueprint,
            "version": self.expansion.version,
            "stages": [
                {"stage": stage.stage, "path": stage.path, "spec_hash": stage.spec_hash}
                for stage in self.expansion.stages
            ],
            "created": [rel.as_posix() for rel in sorted(self.created)],
        }

    def text(self) -> str:
        return "".join(f"created {rel.as_posix()}\n" for rel in sorted(self.created))


def _unique(findings: Iterable[Finding]) -> tuple[Finding, ...]:
    return tuple(sorted(dict.fromkeys(findings), key=Finding.sort_key))


def _existing(files: EnvironmentFiles, base: str, stages: tuple[str, ...]) -> list[StageFile]:
    """The stages already there, each read and checked; a file that cannot be read fails
    with the others (``BLUEPRINT-EXISTING-001``)."""
    found: list[StageFile] = []
    errors: list[Finding] = []
    for stage in stages:
        shown = f"{base}/{stage}/{SPEC_FILE}"
        try:
            found.append(StageFile(shown, check_stack_text(files.read(stage), shown)))
        except Failed as exc:
            errors.extend(exc.findings)
    if errors:
        raise Failed(*errors, existing_failed())
    return found


@dataclass(frozen=True)
class _Others:
    """The stages of the other environments of the project, and the directories of ``envs/``
    (``envs/`` itself is None) that were not listed whole (plan Z1.3.9b, D4, D5)."""

    files: tuple[StageFile, ...]
    unlisted: frozenset[str | None]


def _other_file(reader: EnvironmentReader, stage: str, shown: str) -> StageFile:
    """A file of another environment for its names only. Its findings are dropped here, with the
    parsed file of a failed check, which holds them too: nothing limits their number."""
    stack, _, parsed = check_stage(reader, stage, shown)
    return StageFile(shown, (stack, [], None if stack is None else parsed))


def _others(
    tenancy: Tenancy, environment: str, environments: EnvironmentsOf, readers: EnvironmentFilesOf
) -> _Others:
    """Read the other environments; an error there never stops an expansion."""
    project = tenancy.project.metadata.id
    listing = environments(project)
    files: list[StageFile] = []
    unlisted: set[str | None] = {None} if listing.findings else set()
    for other in sorted({*tenancy.project.environments, *listing.names} - {environment}):
        reader = readers(project, other)
        try:
            entries = reader.entries()
        except Failed:
            unlisted.add(other)
            continue
        if entries.findings:
            unlisted.add(other)
        for stage in entries.stages():
            shown = f"{tenancy.project_dir}/envs/{other}/stages/{stage}/{SPEC_FILE}"
            files.append(_other_file(reader, stage, shown))
    return _Others(tuple(files), frozenset(unlisted))


def _other_names(
    others: _Others, new: list[StageFile], tenancy: Tenancy, catalogs: Catalogs
) -> list[Finding]:
    """The collisions of the new stages with the other environments (``stacks_in`` gives those
    in their own), and one ``info`` at each environment whose names are not all known. A name
    from the disk that is no environment of project.yaml is not shown: its place is ``envs/``
    (plan Z1.3.9b, D4)."""
    within = {file.shown for file in new}
    names = project_names([*others.files, *new], tenancy, catalogs, within=within)
    unnamed = {PurePosixPath(f.shown).parts[3] for f in others.files if f.shown in names.unnamed}
    envs = f"{tenancy.project_dir}/envs"
    places = {
        f"{envs}/{name}" if name in tenancy.project.environments else envs
        for name in others.unlisted | unnamed
    }
    return [*names.findings, *map(others_unchecked, sorted(places))]


def _validate(
    blueprint: Blueprint,
    existing: list[StageFile],
    others: _Others,
    expansion: Expansion,
    tenancy: Tenancy,
    catalogs: Catalogs,
    today: dt.date,
) -> tuple[Finding, ...]:
    """The two passes of D4, the second with the names of the other environments (plan
    Z1.3.9b); the warnings of the second, each once."""
    if existing:
        try:
            stacks_in(existing, tenancy, catalogs, today=today)
        except Failed as exc:
            raise Failed(*exc.findings, existing_failed()) from None
    new = [
        StageFile(stage.path, check_stack_text(stage.content.decode("utf-8"), stage.path))
        for stage in expansion.stages
    ]
    found = _other_names(others, new, tenancy, catalogs)
    try:
        found.extend(stacks_in([*existing, *new], tenancy, catalogs, today=today).warnings)
    except Failed as exc:
        found.extend(exc.findings)
    try:
        checked = raise_findings(found)
    except Failed as exc:
        hint = network_hint(blueprint, exc.findings)
        moved = moved_findings(exc.findings, expansion)
        raise Failed(*moved, *(() if hint is None else (hint,))) from None
    return _unique([*expansion.warnings, *moved_findings(checked, expansion)])


def _raced(found: Iterable[Finding], fields: Mapping[str, str]) -> tuple[Finding, ...]:
    """A stage's directory that appeared during the write, at its parameter (R1)."""
    return tuple(
        stage_taken(
            fields.get(PurePosixPath(f.location.path).name), f.location.path, existing=False
        )
        if f.code == STAGE_TAKEN and f.location is not None and f.location.path is not None
        else f
        for f in found
    )


def run_expand(
    request: ExpandRequest,
    repo: RepoContext,
    environments: EnvironmentsOf,
    environment_files: EnvironmentFilesOf,
    blueprints: Mapping[str, Blueprint],
    catalogs: Catalogs,
    *,
    today: dt.date,
    tool_version: str,
) -> ExpandResult:
    """Check, then write; raises ``Failed`` (exit code 1) or ``Blocked`` (the context, 2)."""
    context, warnings = resolve_context(request.context, repo)
    try:
        missing = environment_required(context)
        if missing is not None:
            raise Failed(missing)
        project, environment = context.project, context.environment
        if project is None or environment is None:
            msg = "environment_required let a context without an environment through"
            raise RuntimeError(msg)
        blueprint = blueprints.get(request.blueprint)
        if blueprint is None:
            raise unknown_blueprint(sorted(blueprints))
        values = parse_sets(blueprint, request.sets)
        target = Target(client=context.client, project=project, environment=environment)
        expansion = expand(blueprint, values, target, catalogs, tool_version=tool_version)
        files = environment_files(project, environment)
        listing = files.entries()
        if listing.findings:
            raise Failed(*listing.findings)
        collisions = stage_collisions(blueprint, expansion, listing)
        if collisions:
            raise Failed(*collisions)
        base = f"projects/{project}/envs/{environment}/stages"
        existing = _existing(files, base, listing.stages())
        tenancy = repo.tenancy(project)
        others = _others(tenancy, environment, environments, environment_files)
        found = _validate(blueprint, existing, others, expansion, tenancy, catalogs, today)
        fields = {
            stage.stage: f"parameters.{template.stage.param}"
            for template, stage in zip(blueprint.stages, expansion.stages, strict=True)
        }
        try:
            created = files.create([(stage.stage, stage.content) for stage in expansion.stages])
        except Failed as exc:
            raise Failed(*_raced(exc.findings, fields)) from None
    except Failed as exc:
        raise Failed(*warnings, *exc.findings) from None
    return ExpandResult(expansion, created, (*warnings, *found))


__all__ = ["EnvironmentFilesOf", "ExpandRequest", "ExpandResult", "run_expand"]
