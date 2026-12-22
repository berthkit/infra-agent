"""The entries of ``stages/`` of one environment (plan Z1.3.10c, D3, D7) and the environments
of one project (plan Z1.3.9, D2), shared by ``infra blueprint expand`` and ``infra validate``.

The adapter lists every entry with its spelling on disk; the domain decides what is a stage
for the validation (a directory with spec.yaml whose name does not start with
``bootstrap``, plan Z1.3.3, D6: compared as written) and what is in the way of a new stage
(any entry whose name equals it without regard to letter case, P5).
"""

from dataclasses import dataclass

from infra.domain.repo_paths import segment_problem
from infra.domain.results import Finding
from infra.domain.tenancy.ids import RESERVED_PREFIX


@dataclass(frozen=True)
class StageEntry:
    """One entry of ``stages/``: its name on disk, whether it is a directory (a link is
    not) and whether that directory has spec.yaml."""

    name: str
    directory: bool
    has_spec: bool


@dataclass(frozen=True)
class StageListing:
    """The entries sorted by name and the findings of the listing (path guard, an
    unreadable directory, the spelling of the directories above)."""

    entries: tuple[StageEntry, ...]
    findings: tuple[Finding, ...] = ()

    def stages(self) -> tuple[str, ...]:
        """The stages of the environment for the validation, in the order of the listing."""
        return tuple(
            entry.name
            for entry in self.entries
            if entry.directory and entry.has_spec and not entry.name.startswith(RESERVED_PREFIX)
        )

    def reserved(self) -> tuple[str, ...]:
        """The directories ``bootstrap*`` with spec.yaml: not stages, but each file gets the
        findings of its check, so none passes in silence (plan Z1.3.9, D11)."""
        return tuple(
            entry.name
            for entry in self.entries
            if entry.directory and entry.has_spec and entry.name.startswith(RESERVED_PREFIX)
        )

    def lock_dirs(self) -> tuple[str, ...]:
        """The directories whose ``generated/names.lock.yaml`` takes part in the comparison
        of names, with spec.yaml or without; never ``bootstrap*`` (Z1.3.6e) nor a name
        outside the rules of the repository (plan Z1.3.9c, D7)."""
        return tuple(
            entry.name
            for entry in self.entries
            if entry.directory
            and not entry.name.startswith(RESERVED_PREFIX)
            and segment_problem(entry.name) is None
        )

    def in_the_way(self, stage: str) -> StageEntry | None:
        """The entry that takes the name of a new stage, letter case aside (P5)."""
        folded = stage.casefold()
        return next((entry for entry in self.entries if entry.name.casefold() == folded), None)


@dataclass(frozen=True)
class EnvironmentListing:
    """The directories of ``projects/<project>/envs/``, sorted and spelled as on disk, and
    the findings of the listing (plan Z1.3.9, D2)."""

    names: tuple[str, ...]
    findings: tuple[Finding, ...] = ()


__all__ = ["EnvironmentListing", "StageEntry", "StageListing"]
