"""One client repository, found from the working directory or --repo (plan Z1.2.3, D11)."""

from typing import Protocol

from infra.domain.tenancy.check import Tenancy
from infra.domain.tenancy.models import Client


class RepoContext(Protocol):
    """Every method raises ``Failed`` for an unreadable or invalid file."""

    def rel_parts(self) -> tuple[str, ...]:
        """The directories from the repository root to the start directory, checked."""
        ...

    def client(self) -> Client:
        """client.yaml, read once; the same read backs ``tenancy``."""
        ...

    def tenancy(self, project_id: str) -> Tenancy:
        """client.yaml (the same read as ``client``) and the project's project.yaml."""
        ...
