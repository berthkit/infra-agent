"""The render of one stage: from its spec.yaml to the files of its ``generated/``, offline
(ADR-005, ADR-011, ADR-021, ADR-045; plan Z1.5.9a, D1-D5, D7, D8).

First the whole project passes the check of ``infra validate`` (D2), because only the names
of every environment together show a collision; a stage that does not exist is
``CONTEXT-STAGE-001`` even when other files have errors (W4). Then the lock of names of the
stage, which is untrusted: no file is a first render, and any other problem stops before the
mapping, never with names computed in place of frozen ones (D4). The sources of the modules
and the place of the state run both, so every block comes at once (D5). Last the check of
the product (``generated_files``). The manifest of modules of the render before is untrusted
too: it is only compared with the packages of this one, never a source of a package (plan
Z1.5.1b). ``render_stage`` writes nothing: the caller gets the bytes
(D1), and ``write_rendered`` hands them to the port of ``generated/`` (plan Z1.5.9e). The
warnings of the checks travel with every result and stop.
"""

import datetime as dt
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final, Literal

from pydantic import JsonValue

from infra.app.state_backend import state_backend
from infra.app.validate import EnvironmentsOf, ProjectCheck, ReaderOf, validate_project
from infra.domain.catalog.models import Catalogs
from infra.domain.context import MISMATCH, SOURCE, ContextRequest
from infra.domain.human_file import locator
from infra.domain.naming import (
    LOCK_PATH,
    lock_finding,
    lock_place_problem,
    merged_lock,
    names_lock_bytes,
    read_names_lock,
)
from infra.domain.render import (
    MODULES_PATH,
    ModulePackage,
    aws_provider,
    generated_files,
    module_findings,
    module_packages,
    module_sources,
    read_stage_modules,
    stack_files,
    stage_mapping,
    stage_modules,
    stage_modules_bytes,
    state_files,
)
from infra.domain.render.generated import LOCK_FILE
from infra.domain.results import Blocked, Failed, Finding, LeftBehind, Location
from infra.domain.spec.check import SPEC
from infra.domain.spec.rules import stage_dirs
from infra.ports.generated_files import GeneratedFiles
from infra.ports.names_lock import NamesLockFiles
from infra.ports.repo_context import RepoContext
from infra.ports.stage_modules import StageModulesFiles

__all__ = [
    "NO_MODULES",
    "STAGE",
    "RenderRequest",
    "RenderResult",
    "RenderedStage",
    "render_stage",
    "write_rendered",
]

STAGE: Final = "CONTEXT-STAGE-001"
# An empty lock of modules: every render with it blocks with RENDER-SUPPORT-001 (D7).
NO_MODULES: Final[Mapping[str, ModulePackage]] = MappingProxyType({})
_GENERATED: Final = PurePosixPath(LOCK_PATH).parent
_NO_PROJECT: Final = "Rendering a stage needs a project: give --project or change to its directory."
_NO_STAGE: Final = (
    "Rendering needs one stage of an environment of the project, which is not a bootstrap "
    "stage: give the stage and the environment, or change to the directory "
    "projects/<project>/envs/<environment>/stages/<stage>/."
)
_MISMATCH: Final = "STAGE differs from the stage of the current directory; drop one of them."


@dataclass(frozen=True)
class RenderRequest:
    context: ContextRequest
    stage: str | None = None  # None: the stage of the current directory


@dataclass(frozen=True)
class RenderedStage:
    project: str
    environment: str
    stage: str
    directory: PurePosixPath  # projects/<p>/envs/<e>/stages/<s>/generated
    files: Mapping[str, bytes]  # exactly GENERATED_FILES, by name
    lock_before: bytes | None  # the lock of names as read; None without the file
    findings: tuple[Finding, ...]  # warnings and info only


def _context(code: str, message: str, warnings: tuple[Finding, ...]) -> Failed:
    location = Location(field="STAGE")
    return Failed(
        *warnings,
        Finding(source=SOURCE, severity="error", code=code, message=message, location=location),
    )


def _unless_blocked[T](blocked: list[Finding], run: Callable[[], T]) -> T | None:
    """The result of ``run``, or None with the findings of its block added to ``blocked``."""
    try:
        return run()
    except Blocked as exc:
        blocked.extend(exc.findings)
        return None


def _rendered(
    checked: ProjectCheck,
    environment: str,
    stage: str,
    locks: NamesLockFiles,
    manifests: StageModulesFiles,
    catalogs: Catalogs,
    templates: Mapping[str, str],
    modules: Mapping[str, ModulePackage],
) -> tuple[PurePosixPath, dict[str, bytes], bytes | None, tuple[Finding, ...]]:
    tenancy = checked.tenancy
    directory = PurePosixPath(tenancy.project_dir, "envs", environment, "stages", stage)
    lock_path = (directory / LOCK_PATH).as_posix()
    file = next(f for f in checked.files if f.shown == f"{directory}/spec.yaml")
    stack = checked.stacks.get((environment, stage))
    dirs, parsed = stage_dirs(file.shown), file.check[2]
    if stack is None or dirs is None or parsed is None:
        msg = "a stage of a project that passed its check has no stack"
        raise RuntimeError(msg)
    client, project = tenancy.client.metadata.id, tenancy.project.metadata.id
    before = locks.names_lock(directory)
    lock = None
    if before is not None:
        lock, found = read_names_lock(before, lock_path)
        if lock is None:
            raise Failed(*found) if any(f.severity == "error" for f in found) else Blocked(*found)
        foreign = lock_place_problem(lock, client, project)
        if foreign is not None:
            raise Blocked(lock_finding(foreign, lock_path))
    manifest_path = (directory / MODULES_PATH).as_posix()
    manifest = manifests.stage_modules(directory)
    recorded = None if manifest is None else read_stage_modules(manifest, manifest_path)
    locate = locator(parsed, SPEC)
    # D5: the manifest, then the mapping; when it passes, the packages and the state both run.
    # Failed of any passes at once.
    blocked = [recorded] if isinstance(recorded, Finding) else []
    mapping = _unless_blocked(
        blocked,
        lambda: stage_mapping(
            stack, tenancy, catalogs, dirs, lock=lock, lock_path=lock_path, locate=locate
        ),
    )
    if mapping is None:
        raise Blocked(*blocked)
    provider = aws_provider(stack, tenancy)
    packages = _unless_blocked(blocked, lambda: module_packages(stack, catalogs, modules, locate))
    backend = _unless_blocked(
        blocked,
        lambda: state_backend(
            tenancy,
            locks,
            catalogs["aws"],
            environment=environment,
            stage=stage,
            credentials_account=provider.account,
        ),
    )
    if isinstance(recorded, Finding) or blocked or packages is None or backend is None:
        raise Blocked(*blocked)
    sources = module_sources(packages)
    texts = stack_files(mapping, provider, sources, templates) | state_files(backend, templates)
    names = names_lock_bytes(merged_lock(lock, client, project, mapping.names))
    after = stage_modules(packages)
    files = generated_files(texts, names, stage_modules_bytes(after))
    found = module_findings(recorded, after, manifest_path, rendered_before=before is not None)
    return directory / _GENERATED, files, before, found


def render_stage(
    request: RenderRequest,
    repo: RepoContext,
    environments: EnvironmentsOf,
    readers: ReaderOf,
    locks: NamesLockFiles,
    manifests: StageModulesFiles,
    catalogs: Catalogs,
    templates: Mapping[str, str],
    modules: Mapping[str, ModulePackage],
    *,
    today: dt.date,
) -> RenderedStage:
    """The files of one stage, checked; raises ``Failed`` (exit code 1: the context, the
    validation, a read, ``RENDER-CODE-001``) or ``Blocked`` (2: ``RENDER-SUPPORT-001``,
    ``NAMES-LOCK-00x``, ``RENDER-MODULES-002``). ``modules`` is the lock of modules."""
    checked = validate_project(
        request.context,
        repo,
        environments,
        readers,
        locks,
        catalogs,
        today=today,
        no_project=_NO_PROJECT,
    )
    context, warnings = checked.context, checked.warnings
    if request.stage is not None and context.stage not in (None, request.stage):
        raise _context(MISMATCH, _MISMATCH, warnings)
    stage, environment = request.stage or context.stage, context.environment
    shown = f"{checked.tenancy.project_dir}/envs/{environment}/stages/{stage}/spec.yaml"
    if stage is None or environment is None or all(f.shown != shown for f in checked.files):
        raise _context(STAGE, _NO_STAGE, warnings)  # W4: before the findings of the files
    warnings = checked.raised()
    try:
        directory, files, before, found = _rendered(
            checked, environment, stage, locks, manifests, catalogs, templates, modules
        )
    except Failed as exc:
        raise Failed(*warnings, *exc.findings) from None
    except Blocked as exc:
        raise Blocked(*warnings, *exc.findings, data=exc.data) from None
    return RenderedStage(
        checked.project,
        environment,
        stage,
        directory,
        MappingProxyType(files),
        before,
        (*warnings, *found),
    )


NamesLockChange = Literal["created", "changed", "unchanged"]


def names_lock_change(before: bytes | None, after: bytes) -> NamesLockChange:
    """``created`` without a lock before, ``unchanged`` for equal bytes, else ``changed``; from
    the bytes alone, never from the disk (W5)."""
    if before is None:
        return "created"
    return "unchanged" if before == after else "changed"


@dataclass(frozen=True)
class RenderResult:
    """A stage written to its ``generated/``: names and states only, never the bytes of a
    file or a name from the lock."""

    rendered: RenderedStage
    names_lock: NamesLockChange

    def data(self) -> dict[str, JsonValue]:
        stage = self.rendered
        files: list[JsonValue] = list(sorted(stage.files))  # by code point on every system
        return {
            "project": stage.project,
            "environment": stage.environment,
            "stage": stage.stage,
            "directory": stage.directory.as_posix(),
            "files": files,
            "names_lock": self.names_lock,
        }

    def text(self) -> str:
        directory, count = self.rendered.directory.as_posix(), len(self.rendered.files)
        return f"rendered {directory} ({count} files, {LOCK_FILE} {self.names_lock})\n"


def write_rendered(rendered: RenderedStage, files: GeneratedFiles) -> RenderResult:
    """Write ``rendered`` through the port, which alone fixes the order: the mapping goes as it
    is (W3). Raises what the port raises, ``Failed`` or ``LeftBehind`` after an interruption,
    with the warnings of the render before its findings: the new manifest may be written
    already, and then no later render reports the changed module (plan Z1.5.1b)."""
    try:
        files.replace_generated(rendered.directory, rendered.files, rendered.lock_before)
    except Failed as exc:
        raise Failed(*rendered.findings, *exc.findings) from None
    except LeftBehind as exc:
        raise LeftBehind(exc.cause, *rendered.findings, *exc.findings) from exc.cause
    after = rendered.files[LOCK_FILE]
    return RenderResult(rendered, names_lock_change(rendered.lock_before, after))
