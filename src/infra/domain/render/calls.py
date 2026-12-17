"""What the mapping of a stage gives the renderer (plan Z1.5.2a, D2, D3; ADR-045, point 1).

Three separate parts: ``calls``, the structure of the blocks without any value of spec.yaml;
``inputs``, the values for ``inputs.auto.tfvars.json``; ``names``, the entries for
``generated/names.lock.yaml``. The contract of a module (its inputs with their types) is data,
so ``variables.tf``, ``main.tf`` and the file of inputs come from one list. ``tofu validate``
does not read the values, and OpenTofu drops an attribute the variable does not have without a
word (research F13, F14): ``contract_values`` checks them here, at every render.

Errors are bugs of infra (``ValueError``) and never repeat a value (invariant 8).
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Literal, get_args

from pydantic import JsonValue

from infra.domain.catalog.models import MODULE_PATTERN
from infra.domain.naming import ResourceName
from infra.domain.render.hcl import component_variable, hcl_identifier

__all__ = ["InputField", "InputType", "ModuleCall", "StageMapping", "contract_values"]

InputType = Literal["string", "bool", "number", "list(string)"]
_TYPES: Final[tuple[InputType, ...]] = get_args(InputType)
_FIELD = re.compile(r"[a-z][a-z0-9_]*")
_MODULE = re.compile(MODULE_PATTERN)


@dataclass(frozen=True)
class InputField:
    """One input of a module. ``nullable`` is a promise of infra alone: an attribute of an
    ``object({…})`` in OpenTofu always takes ``null``."""

    type: InputType
    nullable: bool


@dataclass(frozen=True)
class ModuleCall:
    """One ``module`` block. It checks itself, so a template need not trust its caller, with
    exact types: a subclass of ``str`` or a list could differ from what was checked."""

    component: str  # the label of the block, so the address of the resources
    variable: str
    module: str  # the module of the catalogue, e.g. aws/s3-bucket
    fields: tuple[tuple[str, InputField], ...]  # sorted by name

    def __post_init__(self) -> None:
        hcl_identifier(self.component)
        if type(self.fields) is not tuple or not all(
            [type(pair), *map(type, pair)] == [tuple, str, InputField] for pair in self.fields
        ):
            msg = "the fields of a module call must be a tuple of pairs of a name and an input"
            raise ValueError(msg)
        names = [name for name, _ in self.fields]
        if type(self.variable) is not str or self.variable != component_variable(self.component):
            msg = "the variable of a module call is not the one of its component"
        elif type(self.module) is not str or not _MODULE.fullmatch(self.module):
            msg = "the module of a module call does not have the form <platform>/<module>"
        elif not names or names != sorted(set(names)):
            msg = "the fields of a module call must be sorted, without repeats and not empty"
        elif not all(_FIELD.fullmatch(name) for name in names):
            msg = "a field of a module call has no valid name"
        elif not all(
            field.type in _TYPES and type(field.nullable) is bool and type(field.type) is str
            for _, field in self.fields
        ):
            msg = "a field of a module call has no valid type"
        else:
            return
        raise ValueError(msg)


@dataclass(frozen=True)
class StageMapping:
    """The stage as calls of modules, their inputs and the names of its resources."""

    calls: tuple[ModuleCall, ...]  # sorted by component
    inputs: Mapping[str, Mapping[str, JsonValue]]  # by variable, then by field
    names: tuple[tuple[str, str, ResourceName], ...]  # environment, component, name


def _fits(value: JsonValue, field: InputField) -> bool:
    """Whether ``value`` has exactly the type of ``field``: no conversion, so ``True`` is no
    number and ``1.0`` is no whole one."""
    if value is None:
        return field.nullable
    if field.type == "list(string)":
        return type(value) is list and all(type(item) is str for item in value)
    return type(value) is {"string": str, "bool": bool, "number": int}[field.type]


def contract_values(
    contract: Mapping[str, InputField], values: Mapping[str, JsonValue]
) -> dict[str, JsonValue]:
    """``values`` sorted by field, when they have exactly the fields and types of
    ``contract``; ``ValueError`` for a missing or extra field and for a value that does not
    fit."""
    if set(values) != set(contract):
        msg = "the inputs of a module do not have exactly the fields of its contract"
        raise ValueError(msg)
    if not all(_fits(values[name], field) for name, field in contract.items()):
        msg = "an input of a module does not have the type of its contract"
        raise ValueError(msg)
    return {name: values[name] for name in sorted(values)}
