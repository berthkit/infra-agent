"""Client and project model: identifiers, checks and rules (plan Z1.2.1).

Reading the files is ``infra.adapters.fs.tenancy`` (Z1.1b.1, ADR-028). ``Tenancy`` lives in
``infra.domain.tenancy.check``: the package does not import that module, because
``infra.domain.human_file`` imports the package's secrets scan and ``check`` imports
``human_file`` (plan Z1.3.1, D8; review r1 of the plan, condition 1).
"""

from infra.domain.tenancy.models import Client, Project

__all__ = ["Client", "Project"]
