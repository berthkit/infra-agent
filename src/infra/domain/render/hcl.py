"""Identifiers and literals in the generated HCL (ADR-045, point 1; plan Z1.5.2a, D1; plan
Z1.5.3c, D3).

The identifier of a component is the only text of spec.yaml that reaches the structure of the
blocks: the label of its ``module`` block and, with a prefix, the name of its variable. It is
checked here a second time, so a caller that skipped the validation of spec.yaml cannot put
anything else there. Errors are bugs of infra and never repeat the value (invariant 8).

A template prints ``HclText`` only (``infra.domain.render.template``), and only the functions
of this module make it, each after the check of the whole value. From plan Z1.5.3a also the
labels, names and references of ``variables.tf`` and ``main.tf`` and the source of a module.
"""

import re
from dataclasses import dataclass
from typing import Final

from infra.domain.catalog.models import MODULE_PATTERN
from infra.domain.tenancy.ids import id_problem

__all__ = [
    "INPUT_TYPES",
    "LITERAL",
    "MODULE_SOURCE",
    "OCI_REPOSITORY",
    "VARIABLE_PREFIX",
    "HclText",
    "attribute_names",
    "component_variable",
    "hcl_identifier",
    "input_reference",
    "input_type",
    "label",
    "literal",
    "module_source",
    "variable_label",
]

# Seven valid identifiers (source, version, providers, provider, count, locals, lifecycle) are
# no names of a variable in OpenTofu (research F10, F11). An identifier has no '_', so the
# prefix makes no two names equal; it belongs to components only.
VARIABLE_PREFIX: Final = "component_"


def hcl_identifier(value: str) -> str:
    """``value`` when the whole of it is an identifier of a component, else ``ValueError``.

    A subclass of ``str`` is refused too: its ``__str__`` could give a template other text."""
    if type(value) is not str or id_problem(value) is not None:
        msg = "a label in the generated code must be an identifier of a component"
        raise ValueError(msg)
    return value


def component_variable(component: str) -> str:
    """The name of the variable with the inputs of ``component``."""
    return VARIABLE_PREFIX + hcl_identifier(component)


# ADR-045: no quote, backslash, '$', '%', space or line break, so nothing needs escaping.
LITERAL: Final = re.compile(r"[A-Za-z0-9._:/-]+")


@dataclass(frozen=True, slots=True)
class HclText:
    """Text ready for a template; only the functions of this module make one."""

    text: str


def literal(value: str) -> HclText:
    """``value`` as a quoted literal of the blocks that take no variables (``backend``,
    ``encryption``), else ``ValueError``: it refuses, it never escapes. A subclass of
    ``str`` is refused too: its ``__str__`` could give a template other text."""
    if type(value) is not str or not LITERAL.fullmatch(value):
        msg = "a literal in the generated code has a character outside its pattern"
        raise ValueError(msg)
    return HclText(f'"{value}"')


def label(identifier: str) -> HclText:
    """The quoted label of the block of a component, e.g. ``module "assets"``."""
    return HclText(f'"{hcl_identifier(identifier)}"')


def variable_label(component: str) -> HclText:
    """The quoted label of the variable with the inputs of ``component``."""
    return HclText(f'"{component_variable(component)}"')


# The name of an input of a module or of an attribute of infra: never a character to escape.
_NAME: Final = re.compile(r"[a-z][a-z0-9_]*")


def _name(value: str) -> str:
    if type(value) is not str or not _NAME.fullmatch(value):
        msg = "a name of an attribute in the generated code has a character outside its pattern"
        raise ValueError(msg)
    return value


def attribute_names(names: tuple[str, ...]) -> tuple[HclText, ...]:
    """``names`` padded with spaces to one width, as ``tofu fmt`` aligns the ``=`` of one
    group of attributes (plan Z1.5.3a, D4)."""
    if type(names) is not tuple:
        msg = "the names of attributes must be a tuple"
        raise ValueError(msg)
    checked = [_name(name) for name in names]
    width = max(map(len, checked), default=0)
    return tuple(HclText(name.ljust(width)) for name in checked)


def input_reference(component: str, field: str) -> HclText:
    """``var.component_<id>.<field>``: an input that OpenTofu reads from the file of inputs."""
    return HclText(f"var.{component_variable(component)}.{_name(field)}")


# The types of InputType (infra.domain.render.calls), the only ones of an input; a test
# keeps the two equal.
INPUT_TYPES: Final = frozenset({"string", "bool", "number", "list(string)"})


def input_type(name: str) -> HclText:
    """The type of an input in the ``object({…})`` of its component."""
    if type(name) is not str or name not in INPUT_TYPES:
        msg = "an input of a module has no type of the generated code"
        raise ValueError(msg)
    return HclText(name)


# ADR-005: oci://<registry>/<repository>//<platform>/<module>?digest=sha256:<64 hex>. One
# fragment for the repository, for this source and for the lock of modules (plan Z1.5.3a, D5;
# Security D3): a lowercase host with an optional port, then segments that start with a
# letter or a digit, so never '..'.
OCI_REPOSITORY: Final = (
    r"[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)+"
)
MODULE_SOURCE: Final = re.compile(
    rf"oci://{OCI_REPOSITORY}//{MODULE_PATTERN.strip('^$')}\?digest=sha256:[0-9a-f]{{64}}"
)


def module_source(value: str) -> HclText:
    """``value`` as the quoted source of a module: only a package of an OCI registry pinned
    by its digest, never a path or another protocol. ``literal`` refuses it: its pattern has
    no '?' or '='."""
    if type(value) is not str or not MODULE_SOURCE.fullmatch(value):
        msg = "the source of a module is not a package of a registry pinned by its digest"
        raise ValueError(msg)
    return HclText(f'"{value}"')
