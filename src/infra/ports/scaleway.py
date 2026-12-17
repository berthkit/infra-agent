"""Ports of the Scaleway guard (plan Z1.2.5k, K2, K4; plan Z1.2.5h, D3, D17; plan Z1.2.5i,
D1, D3, D4, D9; ADR-029 A2b).

The offline phase of the EU provider reads one thing: the user's Scaleway configuration
file, at the path ``config_paths`` gives (plan Z1.2.5j, J10). The adapter never reads the
environment and never chooses the path; ``ScalewayAccountGuard`` asks for ``primary`` and,
whenever that read is not a finding (also when the file does not exist) and the path came
from a default, for ``fallback`` (K4).

The online phase (plan Z1.2.5h) sends the reads of the closed list ``ScwRequest`` to the
Scaleway API with the profile's secret in the ``X-Auth-Token`` header. Both request and
answer are types of the domain (W-V1); every HTTP status comes back as ``ScwResponse``.

``ScwConfigStore`` writes the generated profile for tofu and gives tofu's environment on top
of the backend's. In ``app/`` only ``ScalewayAccountGuard.run`` calls it, and only when its
result lets tofu run: the file holds the secret of the plan key (plan Z1.2.5i, D1, D2).
"""

from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from infra.domain.guard.scw_identity import ScwRequest, ScwResponse
from infra.domain.guard.scw_tool_profile import ScwToolConfig
from infra.domain.results import Finding
from infra.ports.aws_identity import ToolEnv


class ScwUserFiles(Protocol):
    def read_config(self, path: str) -> bytes | Finding | None:
        """The bytes of the regular file at ``path`` (at most 1 MiB), ``None`` only when it
        does not exist as the SDK sees it, otherwise ``GUARD-PROFILE-001`` or ``-005``."""
        ...


class ScwApi(Protocol):
    def get(self, request: ScwRequest, secret: str) -> ScwResponse | Finding:
        """The answer of one GET, or ``GUARD-API-001`` (no answer: network, DNS, TLS, time,
        a request that cannot be built) or ``GUARD-API-003`` (an answer too large or cut);
        never an exception and never a value of the request in a finding."""
        ...


@dataclass(frozen=True)
class ScwToolPaths:
    directory: Path
    config_file: Path


@dataclass
class MaterializedScwConfig:
    """The generated file, or ``GUARD-TEMP-001`` when the temporary directory is not fit for
    a secret: there is no file then (D9). ``cleanup_findings`` is filled when the ``with``
    block ends, also after a refusal."""

    paths: ScwToolPaths | Finding
    cleanup_findings: list[Finding] = field(default_factory=list)


class ScwConfigStore(Protocol):
    def materialize(self, config: ScwToolConfig) -> AbstractContextManager[MaterializedScwConfig]:
        """Write the file into a new owner-only directory, removed on exit."""
        ...

    def tool_env(self, backend: ToolEnv, paths: ScwToolPaths, profile: str) -> ToolEnv:
        """The backend's environment plus the generated file and its profile (D1)."""
        ...
