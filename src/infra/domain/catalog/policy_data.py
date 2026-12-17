"""The one document of the lists of types for the policies (plan Z1.3.3b, D7).

Conftest merges the keys of every file it is given with ``--data`` without a warning, so
the policies of Z1.8.2 read the lists from one document built here from the models, never
from the directory of YAML files (research F27, F28). The document is the contract
between ``infra-agent`` and ``infra-policies`` (``docs/catalog.md``, "Data for policies"):

    {"infra_catalog": {"apiVersion": "infra/v0",
                       "stage": {"managed": [], "data": ["terraform_remote_state"],
                                 "ephemeral": []},
                       "modules": {"aws/rds-postgres": {"managed": [...], "data": [...],
                                                        "ephemeral": [...]}, ...}}}

Without ``sources`` and ``note``: they are for people. The text is
``dumps_json(policy_data(...))`` (ADR-020: sorted keys, LF, no time). Nothing is written
here; writing the file and running Conftest belong to Z1.8.2 and Z1.8.8.
"""

from pydantic import JsonValue

from infra.domain.catalog.allowed_types import STAGE_TYPES, TYPE_MODES
from infra.domain.catalog.models import Catalogs

POLICY_DATA_KEY = "infra_catalog"
POLICY_DATA_API_VERSION = "infra/v0"


def policy_data(catalogs: Catalogs) -> dict[str, JsonValue]:
    """The lists of the stage file and of every module of ``catalogs``, by mode.

    ``ValueError`` when two catalogues list the same module: the prefix of a module is its
    platform, so this is a bug of infra, not a choice of which list wins.
    """
    modules: dict[str, JsonValue] = {}
    for platform in sorted(catalogs):
        for module, allowed in sorted(catalogs[platform].modules.items()):
            if module in modules:
                msg = f"the module {module} is listed by two catalogues"
                raise ValueError(msg)
            modules[module] = {mode: list(allowed.of(mode)) for mode in TYPE_MODES}
    stage: dict[str, JsonValue] = {mode: list(STAGE_TYPES[mode]) for mode in TYPE_MODES}
    return {
        POLICY_DATA_KEY: {
            "apiVersion": POLICY_DATA_API_VERSION,
            "stage": stage,
            "modules": modules,
        }
    }


__all__ = ["POLICY_DATA_API_VERSION", "POLICY_DATA_KEY", "policy_data"]
