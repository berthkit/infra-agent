"""From a checked stage to the code of OpenTofu (M1.5, ADR-045; plan Z1.5.2a): the mapping of
its components to calls of modules. Templates and files come with Z1.5.3a."""

from infra.domain.render.calls import InputField, InputType, ModuleCall, StageMapping
from infra.domain.render.mapping.stage import stage_mapping

__all__ = ["InputField", "InputType", "ModuleCall", "StageMapping", "stage_mapping"]
