"""The Scaleway configuration file tofu gets (plan Z1.2.5i, D3; ADR-029 A2b).

The text is made from the profile ``check_profile`` accepted, never copied from the user's
file: the six fields of A2b (the region and the zone only when the profile has them) under
the one profile ``infra``, with nothing at the top level and no ``active_profile``. The
provider chooses that profile with ``SCW_PROFILE=infra``, so ``MergeProfiles`` has nothing to
add. The name is fixed, as in the generated AWS file: the user's own profile name may hold
quotes or characters outside ASCII, and it never reaches the file.

The values follow the alphabets of ``FIELDS``, which have neither ``"`` nor ``\\``, so a
double-quoted scalar reads the same in every YAML parser. The order of the keys is fixed,
lines end with LF and the text is ASCII. It holds the secret of the plan key, so it is never
in ``repr``; the adapter writes it only when tofu is about to run (D2).
"""

from dataclasses import dataclass, field
from typing import Final

from infra.domain.guard.scw_profile import IsolatedScwProfile

TOOL_PROFILE: Final = "infra"


@dataclass(frozen=True)
class ScwToolConfig:
    """The name for ``SCW_PROFILE`` and the text of the file, which holds the secret."""

    profile: str
    text: str = field(repr=False)


def tool_config(profile: IsolatedScwProfile) -> ScwToolConfig:
    """The file of tofu for a profile that passed ``check_profile``."""
    fields = (
        ("access_key", profile.access_key),
        ("secret_key", profile.secret_key),
        ("default_organization_id", profile.organization_id),
        ("default_project_id", profile.project_id),
        ("default_region", profile.region),
        ("default_zone", profile.zone),
    )
    lines = "".join(f'    {name}: "{value}"\n' for name, value in fields if value is not None)
    return ScwToolConfig(TOOL_PROFILE, f"profiles:\n  {TOOL_PROFILE}:\n{lines}")
