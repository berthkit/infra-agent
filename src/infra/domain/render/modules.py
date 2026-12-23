"""``generated/modules.yaml``: the release, the commit and the digest of the package of every
module of a stage (ADR-005; plan Z1.5.1b, D1-D3).

The file is a record, never an input of a render: the packages come from the lock of modules
of infra alone. The next render compares it with its own packages, so a change of a module
is never silent. It is read as untrusted data (ADR-045): the strict reader, the patterns of
``ModulePackage`` and the canonical check, the bytes equal to what infra writes. Whatever is
wrong with the bytes is ``RENDER-MODULES-002``, with a fixed message and no value of the file
(invariants 8 and 9); what the adapter refuses before it gives bytes is its own ``INPUT-*``.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from infra.domain.render.mapping.stage import SOURCE
from infra.domain.render.stack import MODULE_REGISTRIES, ModulePackage
from infra.domain.results import Finding, Location, Severity
from infra.domain.yaml_input import parse
from infra.domain.yaml_output import dump_yaml

__all__ = [
    "MODULES_FILE",
    "MODULES_PATH",
    "ModuleChange",
    "ModuleVersion",
    "StageModules",
    "module_changes",
    "module_findings",
    "read_stage_modules",
    "stage_modules",
    "stage_modules_bytes",
]

MODULES_FILE: Final = "modules.yaml"
MODULES_PATH: Final = f"generated/{MODULES_FILE}"  # relative to the directory of the stage
CHANGED: Final = "RENDER-MODULES-001"
NOT_OURS: Final = "RENDER-MODULES-002"
MISSING: Final = "RENDER-MODULES-003"
# Part of the bytes of the canonical check, like the header of names.lock.yaml: no version of
# infra and no date.
HEADER: Final[tuple[str, ...]] = (
    "# The packages of the modules of this stage at its last render. infra writes this file",
    "# to report a changed module at the next render: do not edit it. If it changed by hand,",
    "# restore it from the history of the repository (docs/formats/generated.md of infra).",
)
# A value of an earlier file goes into a message, and the pattern of a tag alone has no limit.
_TAG_MAX: Final = 128
# The manifest names no repository; ModulePackage, the one place of the patterns, needs one.
_ANY_REPOSITORY: Final = f"{min(MODULE_REGISTRIES)}/any"
_NOT_OURS: Final = (
    "generated/modules.yaml is not as infra writes it, so infra cannot tell whether a module "
    "of the stage changed; nothing was rendered. Restore the file from the history of the "
    "repository; if only its line endings are CRLF, add '* text=auto eol=lf' to "
    ".gitattributes and check it out again. If it cannot be restored, remove it: the next "
    "render writes it again and reports RENDER-MODULES-003. See docs/codes.md."
)
_MISSING: Final = (
    "The stage was rendered before, but it has no generated/modules.yaml, so infra cannot tell "
    "whether a module changed. Compare the sources of the modules in main.tf in the diff."
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class ModuleVersion(_Strict):
    """The package of one module, with the patterns of ``ModulePackage``."""

    tag: Annotated[str, Field(max_length=_TAG_MAX)]
    commit: str
    digest: str

    @model_validator(mode="after")
    def _package(self) -> Self:
        ModulePackage(_ANY_REPOSITORY, self.digest, self.tag, self.commit)
        return self


class StageModules(_Strict):
    """``generated/modules.yaml``: the modules of one stage, at least one."""

    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["StageModules"]
    modules: Annotated[Mapping[str, ModuleVersion], Field(min_length=1)]

    @model_validator(mode="after")
    def _tags(self) -> Self:
        if any(v.tag.rsplit("/", 1)[0] != module for module, v in self.modules.items()):
            msg = "the tag of an entry belongs to another module"
            raise ValueError(msg)
        return self


@dataclass(frozen=True)
class ModuleChange:
    module: str
    before: ModuleVersion
    after: ModuleVersion


def stage_modules(packages: Mapping[str, ModulePackage]) -> StageModules:
    """The manifest of the packages of a stage, by module (``module_packages``)."""
    entries = {
        module: ModuleVersion(tag=p.tag, commit=p.commit, digest=p.digest)
        for module, p in packages.items()
    }
    return StageModules(apiVersion="infra/v0", kind="StageModules", modules=entries)


def stage_modules_bytes(modules: StageModules) -> bytes:
    """The bytes infra writes: the same for every order of the modules."""
    return dump_yaml(modules, header=HEADER)


def _finding(severity: Severity, code: str, message: str, location: Location) -> Finding:
    return Finding(source=SOURCE, severity=severity, code=code, message=message, location=location)


def read_stage_modules(data: bytes, path: str) -> StageModules | Finding:
    """The manifest in ``data``, the bytes of the file at ``path``, or ``RENDER-MODULES-002``.
    Never raises for any bytes. A module this release does not know is no problem."""
    problem = _finding("blocked", NOT_OURS, _NOT_OURS, Location(path=path))
    try:
        parsed = parse(data.decode("utf-8"), path)
        if parsed.findings:
            return problem
        read = StageModules.model_validate(parsed.data)
        return read if stage_modules_bytes(read) == data else problem
    except Exception:  # any error of a library, whose text can hold a value of the file
        return problem


def module_changes(before: StageModules, after: StageModules) -> tuple[ModuleChange, ...]:
    """The modules of both manifests whose tag, commit or digest differs, sorted. A module in
    one of them only is a change of the specification, not of a module."""
    return tuple(
        ModuleChange(module, before.modules[module], after.modules[module])
        for module in sorted(before.modules.keys() & after.modules.keys())
        if before.modules[module] != after.modules[module]
    )


def _shown(version: ModuleVersion) -> str:
    return f"{version.tag} (commit {version.commit}, {version.digest})"


def module_findings(
    before: StageModules | None, after: StageModules, path: str, *, rendered_before: bool
) -> tuple[Finding, ...]:
    """The warnings of a render against the manifest at ``path`` of the render before it: one
    for each change, or one that there is nothing to compare with."""
    if before is None:
        location = Location(path=path)
        return (_finding("warning", MISSING, _MISSING, location),) if rendered_before else ()
    found = []
    for change in module_changes(before, after):
        moved = change.before.tag == change.after.tag
        message = (
            f"The package of this module differs from the last render of the stage: before "
            f"{_shown(change.before)}, now {_shown(change.after)}. "
            + ("The tag was moved: one release names two packages. " if moved else "")
            + "Read the changes of the module between the two and expect them in the plan."
        )
        location = Location(path=path, field=f"modules.{change.module}")
        found.append(_finding("warning", CHANGED, message, location))
    return tuple(found)
