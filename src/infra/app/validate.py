"""``infra validate``: every spec.yaml of one project, offline (plan Z1.3.9, D1-D4, D7, D11).

The whole project, whatever the environment or stage of the directory (P5): the
environments of project.yaml together with the directories of ``envs/`` (D2), in each the
stages of ``stages/``, each file read and checked, then the rules of the environment
(``stacks_in``), then the names of every environment together (``project_names``, plan
Z1.3.9b). A file that cannot be read takes part as a check without a model, so a
reference to it is ``SPEC-REF-005``. ``stages/bootstrap*/spec.yaml`` is no stage, but its
own check runs, so it always gets an error (D11). Every finding of every environment comes
at once, unique and in canonical order; one error anywhere is ``Failed``. Only ``Failed``
of a check is caught: ``ValueError`` and ``RuntimeError`` of the domain are bugs of infra
(``CLI-INTERNAL-001``; condition 5). The day and the catalogues come from ``cli/`` (D7);
nothing is written. ``validate_project`` is the same check for the render of a stage (plan
Z1.5.9a, D2): it keeps the stacks that pass and raises nothing for the files.
"""

import datetime as dt
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from pydantic import JsonValue

from infra.app.context import resolve_context
from infra.domain import human_file
from infra.domain.catalog.models import Catalogs
from infra.domain.context import PROJECT, Context, ContextRequest
from infra.domain.human_file import FileCheck, raise_findings
from infra.domain.results import Failed, Finding, Location
from infra.domain.spec.canonical import spec_hash
from infra.domain.spec.check import check_stack_text
from infra.domain.spec.environment import StageFile, project_names, stacks_in
from infra.domain.spec.layout import EnvironmentListing
from infra.domain.spec.models import Stack
from infra.domain.tenancy.check import Tenancy
from infra.ports.environment_files import EnvironmentReader
from infra.ports.repo_context import RepoContext

EnvironmentsOf = Callable[[str], EnvironmentListing]  # project -> envs/ on disk
ReaderOf = Callable[[str, str], EnvironmentReader]  # project, environment
_NO_PROJECT = "infra validate needs a project: give --project or change to its directory."


@dataclass(frozen=True)
class ValidateRequest:
    context: ContextRequest


@dataclass(frozen=True)
class ValidatedStage:
    environment: str
    stage: str
    path: str
    spec_hash: str


@dataclass(frozen=True)
class ValidateResult:
    project: str
    stages: tuple[ValidatedStage, ...]  # sorted by (environment, stage)
    findings: tuple[Finding, ...]  # warnings and info only

    def data(self) -> dict[str, JsonValue]:
        stages: list[JsonValue] = [
            {
                "environment": s.environment,
                "stage": s.stage,
                "path": s.path,
                "spec_hash": s.spec_hash,
            }
            for s in self.stages
        ]
        return {"project": self.project, "stages": stages}

    def text(self) -> str:
        return "".join(f"valid {s.path} {s.spec_hash}\n" for s in self.stages)


@dataclass(frozen=True)
class ProjectCheck:
    """Every spec.yaml of one project read and checked; the findings of the files are not
    raised yet, so a caller can first look at the files that exist (plan Z1.5.9a, W4)."""

    context: Context
    project: str
    tenancy: Tenancy
    stages: tuple[ValidatedStage, ...]  # sorted by (environment, stage)
    files: tuple[StageFile, ...]  # every stage file read, also those with errors
    stacks: Mapping[tuple[str, str], Stack]  # by (environment, stage), the ones that pass
    warnings: tuple[Finding, ...]  # of the context
    findings: tuple[Finding, ...]  # of the files and the listings, not raised

    def raised(self) -> tuple[Finding, ...]:
        """The warnings of the context and of the files; ``Failed`` with every finding when
        one is an error."""
        try:
            checked = raise_findings(self.findings)
        except Failed as exc:
            raise Failed(*self.warnings, *exc.findings) from None
        return (*self.warnings, *checked)


def check_stage(reader: EnvironmentReader, stage: str, shown: str) -> FileCheck[Stack]:
    """The check of one file; a file that cannot be read is a check without a model."""
    try:
        return check_stack_text(reader.read(stage), shown)
    except Failed as exc:
        return human_file.unreadable(exc)


def _environment(
    tenancy: Tenancy,
    environment: str,
    reader: EnvironmentReader,
    catalogs: Catalogs,
    today: dt.date,
) -> tuple[list[ValidatedStage], list[StageFile], list[Finding], Mapping[str, Stack]]:
    """The stages of one environment that pass, its files, every finding of it and the
    stacks that pass by stage."""
    try:
        listing = reader.entries()
    except Failed as exc:  # the path guard: the other environments still run (review r1, 3)
        return [], [], list(exc.findings), {}
    base = f"{tenancy.project_dir}/envs/{environment}/stages"
    found = list(listing.findings)
    for stage in listing.reserved():  # D11: the file's own check, never a stage
        found.extend(check_stage(reader, stage, f"{base}/{stage}/spec.yaml")[1])
    shown = [(stage, f"{base}/{stage}/spec.yaml") for stage in listing.stages()]
    files = [StageFile(path, check_stage(reader, stage, path)) for stage, path in shown]
    try:
        validated = stacks_in(files, tenancy, catalogs, today=today)
    except Failed as exc:
        return [], files, [*found, *exc.findings], {}
    stages = [
        ValidatedStage(environment, stage, f"{base}/{stage}/spec.yaml", spec_hash(stack))
        for stage, stack in validated.value.items()
    ]
    return stages, files, [*found, *validated.warnings], validated.value


def validate_project(
    request: ContextRequest,
    repo: RepoContext,
    environments: EnvironmentsOf,
    readers: ReaderOf,
    catalogs: Catalogs,
    *,
    today: dt.date,
    no_project: str = _NO_PROJECT,
) -> ProjectCheck:
    """Read and check every spec.yaml of the project of the context; raises ``Failed`` (exit
    code 1) or ``Blocked`` (2) for the context, the project and the listing of ``envs/``, and
    leaves the findings of the files in the result."""
    context, warnings = resolve_context(request, repo)
    try:
        project = context.project
        if project is None:
            raise Failed(
                Finding(
                    source="context",
                    severity="error",
                    code=PROJECT,
                    message=no_project,
                    location=Location(field="--project"),
                )
            )
        tenancy = repo.tenancy(project)
        listing = environments(project)
        stages: list[ValidatedStage] = []
        files: list[StageFile] = []
        stacks: dict[tuple[str, str], Stack] = {}
        found = list(listing.findings)
        for environment in sorted({*tenancy.project.environments, *listing.names}):
            passed, read, findings, own = _environment(
                tenancy, environment, readers(project, environment), catalogs, today
            )
            stages.extend(passed)
            files.extend(read)
            found.extend(findings)
            stacks.update(((environment, stage), stack) for stage, stack in own.items())
        # From the files, not from the stages that pass: an error elsewhere hides no collision.
        found.extend(project_names(files, tenancy, catalogs).findings)
    except Failed as exc:
        raise Failed(*warnings, *exc.findings) from None
    ordered = tuple(sorted(stages, key=lambda s: (s.environment, s.stage)))
    return ProjectCheck(
        context,
        project,
        tenancy,
        ordered,
        tuple(files),
        MappingProxyType(stacks),
        tuple(warnings),
        tuple(found),
    )


def run_validate(
    request: ValidateRequest,
    repo: RepoContext,
    environments: EnvironmentsOf,
    readers: ReaderOf,
    catalogs: Catalogs,
    *,
    today: dt.date,
) -> ValidateResult:
    """Check every spec.yaml of the project; raises ``Failed`` (exit code 1) or ``Blocked``
    (the context, 2)."""
    checked = validate_project(request.context, repo, environments, readers, catalogs, today=today)
    findings = checked.raised()
    return ValidateResult(checked.project, checked.stages, findings)


__all__ = [
    "EnvironmentsOf",
    "ProjectCheck",
    "ReaderOf",
    "ValidateRequest",
    "ValidateResult",
    "ValidatedStage",
    "check_stage",
    "run_validate",
    "validate_project",
]
