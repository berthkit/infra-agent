"""From a checked stage to the code of OpenTofu (M1.5, ADR-045; plan Z1.5.2a): the mapping of
its components to calls of modules, from plan Z1.5.3c the templates (``template``) and the
files of the state (``state``), and from plan Z1.5.3a the other files of the stage
(``stack``): the provider, the variables, the modules and the file of inputs. From plan
Z1.5.9a the check of the product before a render gives its files away (``shape``,
``generated``)."""

from infra.domain.render.calls import InputField, InputType, ModuleCall, StageMapping
from infra.domain.render.generated import GENERATED_FILES, generated_files
from infra.domain.render.mapping.stage import stage_mapping
from infra.domain.render.stack import (
    AwsProvider,
    ModulePackage,
    aws_provider,
    module_sources,
    stack_files,
)
from infra.domain.render.state import StateBackend, state_files

__all__ = [
    "GENERATED_FILES",
    "AwsProvider",
    "InputField",
    "InputType",
    "ModuleCall",
    "ModulePackage",
    "StageMapping",
    "StateBackend",
    "aws_provider",
    "generated_files",
    "module_sources",
    "stack_files",
    "stage_mapping",
    "state_files",
]
