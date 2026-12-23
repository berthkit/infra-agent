"""From a checked stage to the code of OpenTofu (M1.5, ADR-045; plan Z1.5.2a): the mapping of
its components to calls of modules, from plan Z1.5.3c the templates (``template``) and the
files of the state (``state``), and from plan Z1.5.3a the other files of the stage
(``stack``): the provider, the variables, the modules and the file of inputs. From plan
Z1.5.9a the check of the product before a render gives its files away (``shape``,
``generated``), and from plan Z1.5.1b the manifest of its modules (``modules``)."""

from infra.domain.render.calls import InputField, InputType, ModuleCall, StageMapping
from infra.domain.render.generated import GENERATED_FILES, generated_files
from infra.domain.render.mapping.stage import stage_mapping
from infra.domain.render.modules import (
    MODULES_PATH,
    ModuleChange,
    ModuleVersion,
    StageModules,
    module_changes,
    module_findings,
    read_stage_modules,
    stage_modules,
    stage_modules_bytes,
)
from infra.domain.render.stack import (
    AwsProvider,
    ModulePackage,
    aws_provider,
    module_packages,
    module_sources,
    stack_files,
)
from infra.domain.render.state import StateBackend, state_files

__all__ = [
    "GENERATED_FILES",
    "MODULES_PATH",
    "AwsProvider",
    "InputField",
    "InputType",
    "ModuleCall",
    "ModuleChange",
    "ModulePackage",
    "ModuleVersion",
    "StageMapping",
    "StageModules",
    "StateBackend",
    "aws_provider",
    "generated_files",
    "module_changes",
    "module_findings",
    "module_packages",
    "module_sources",
    "read_stage_modules",
    "stack_files",
    "stage_mapping",
    "stage_modules",
    "stage_modules_bytes",
    "state_files",
]
