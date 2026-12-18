"""Identifiers and literals in the generated HCL (ADR-045, point 1; plan Z1.5.2a, D1; plan
Z1.5.3c, D3).

The identifier of a component is the only text of spec.yaml that reaches the structure of the
blocks: the label of its ``module`` block and, with a prefix, the name of its variable. It is
checked here a second time, so a caller that skipped the validation of spec.yaml cannot put
anything else there. Errors are bugs of infra and never repeat the value (invariant 8).

A template prints ``HclText`` only (``infra.domain.render.template``), and only the functions
of this module make it, each after the check of the whole value.
"""

import re
from dataclasses import dataclass
from typing import Final

from infra.domain.tenancy.ids import id_problem

__all__ = ["VARIABLE_PREFIX", "HclText", "component_variable", "hcl_identifier", "literal"]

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
_LITERAL: Final = re.compile(r"[A-Za-z0-9._:/-]+")


@dataclass(frozen=True, slots=True)
class HclText:
    """Text ready for a template; only the functions of this module make one."""

    text: str


def literal(value: str) -> HclText:
    """``value`` as a quoted literal of the blocks that take no variables (``backend``,
    ``encryption``), else ``ValueError``: it refuses, it never escapes. A subclass of
    ``str`` is refused too: its ``__str__`` could give a template other text."""
    if type(value) is not str or not _LITERAL.fullmatch(value):
        msg = "a literal in the generated code has a character outside its pattern"
        raise ValueError(msg)
    return HclText(f'"{value}"')
