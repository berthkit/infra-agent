"""The environment of tofu in a Scaleway stage (plan Z1.2.5i, D1; ADR-029 A2b).

One process of tofu holds both identities of the stage, and its providers inherit all of its
environment (FI10). So the list is the backend's (``base_env`` and the AWS variables of
``guard_aws``: state and decision log) plus ``SCW_CONFIG_PATH`` and ``SCW_PROFILE``, which
point the provider at the generated file. The secret is in that file only, never in a
variable.

Outside ``infra.adapters.scaleway`` nothing in ``src/infra/`` may refer to ``scw_tool_env``:
in ``app/`` the only way to it is ``ScwConfigStore.tool_env`` in ``ScalewayAccountGuard.run``
(B38c).
"""

from infra.domain.guard.scw_env import CONFIG_PATH, PREFIXES
from infra.ports.aws_identity import ToolEnv
from infra.ports.scaleway import ScwToolPaths


def scw_tool_env(backend: ToolEnv, paths: ScwToolPaths, profile: str) -> ToolEnv:
    """``backend`` plus the two variables; a Scaleway variable already in it is an assembly
    error in infra (``ValueError``, names only)."""
    foreign = [n for n in (*backend.base_env, *backend.set_env) if n.upper().startswith(PREFIXES)]
    if foreign:
        msg = f"the backend's environment already has Scaleway variables: {', '.join(foreign)}"
        raise ValueError(msg)
    added = {CONFIG_PATH: str(paths.config_file), "SCW_PROFILE": profile}
    return ToolEnv(base_env=backend.base_env, set_env={**backend.set_env, **added})
