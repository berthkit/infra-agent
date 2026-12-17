"""Ports of the AWS guard (plan Z1.2.4, D1, D3, D17, V4).

Three protocols instead of one, so the offline phase gets read access only:
``offline_aws_check`` takes ``AwsUserFiles`` and nothing that writes a directory, starts a
process or hands out an environment for tofu (B18). ``AwsConfigStore`` writes the generated
configuration and gives the environment of tofu; ``AwsIdentitySource`` runs the guard's
subprocess. In ``app/`` only ``guard_aws`` (Z1.2.4c) calls the last two.

``WorkerAccess`` is what the decision log's adapter gets from the guard (plan Z1.11.7g, D3):
the generated directory and the request the guard's subprocess had, and the ``RoleId`` it
saw, so every run of the log mode repeats the guard's check on the same session.
"""

from collections.abc import Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from infra.domain.guard.aws_isolation import IsolatedAwsConfig
from infra.domain.guard.aws_protocol import IdentityFacts, IdentityRequest
from infra.domain.results import Finding


@dataclass(frozen=True)
class UserAwsFiles:
    """The user's config and credentials as bytes (``None``: no file) and read problems."""

    config: bytes | None
    credentials: bytes | None
    findings: tuple[Finding, ...] = ()


@dataclass(frozen=True)
class IsolatedPaths:
    directory: Path
    config_file: Path
    credentials_file: Path


@dataclass
class MaterializedConfig:
    """The generated files; ``cleanup_findings`` is filled when the ``with`` block ends."""

    paths: IsolatedPaths
    cleanup_findings: list[Finding] = field(default_factory=list)


@dataclass(frozen=True)
class ToolEnv:
    """The environment of a process that uses the isolated configuration (D3)."""

    base_env: tuple[str, ...]
    set_env: Mapping[str, str]


@dataclass(frozen=True)
class WorkerAccess:
    """Access of the decision log's adapter to the guard's isolated configuration.

    Only ``guard_aws`` builds it, exactly when it hands out tofu's environment (plan
    Z1.11.7g, D3). Valid only inside the ``with`` block of ``guard_aws``: after it the
    directory is gone and a run cannot write its request. An approval of the bootstrap
    exception is the caller's duty before the first use, as before tofu.
    """

    paths: IsolatedPaths
    request: IdentityRequest  # the guard's own request object
    role_id: str  # RoleId from the guard's facts (caller.role_id_prefix)


class AwsUserFiles(Protocol):
    def read_user_files(self, environ: Mapping[str, str]) -> UserAwsFiles:
        """The files the AWS SDKs would read for ``environ``; regular files only (S7)."""
        ...


class AwsConfigStore(Protocol):
    def materialize(self, config: IsolatedAwsConfig) -> AbstractContextManager[MaterializedConfig]:
        """Write the generated files into a new owner-only directory, removed on exit."""
        ...

    def tool_env(self, paths: IsolatedPaths) -> ToolEnv:
        """The same list and files the guard's subprocess had, for tofu (H8, B28)."""
        ...


class AwsIdentitySource(Protocol):
    def probe(self, paths: IsolatedPaths, request: IdentityRequest) -> IdentityFacts | Finding:
        """Run the subprocess: its facts, or a ``GUARD-WORKER-001`` finding (V4)."""
        ...
