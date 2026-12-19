"""The one environment of Jinja2 (ADR-011; plan Z1.5.3c, D4): templates only lay out values
that are ready.

The templates come as text in a mapping, so nothing here reads a file. Autoescaping is off,
because it writes HTML (``"`` becomes ``&#34;``) and HCL is not HTML. Something stricter
takes its place: an expression of a template gives text only for ``HclText``, which
``infra.domain.render.hcl`` makes after the check of the whole value (ADR-045). A plain
string, a number or a missing value ends the render, so a template cannot skip the check.

A template could still build text of its own (a filter block, an include, a call of a
method); a test keeps every template of ``TEMPLATES`` to text, comments, bare names and loops
without logic over tuples of pairs (plan Z1.5.3a, D8), and parses them with
``template_environment``, so a change of its syntax reaches the test too.
"""

from collections.abc import Mapping
from typing import Final

from jinja2 import DictLoader, Environment, StrictUndefined, TemplateError, select_autoescape

from infra.domain.render.hcl import HclText

__all__ = ["TEMPLATES", "HclValue", "render_template", "template_environment"]

TEMPLATES: Final = (  # sorted; one <name>.j2 each
    *("backend.tf", "encryption.tf", "main.tf", "outputs.tf"),
    *("providers.tf", "variables.tf", "versions.tf"),
)

# What a template gets: checked text, also inside the sequences and mappings a loop walks.
type HclValue = HclText | tuple[HclValue, ...] | Mapping[str, HclValue]


def _only_checked(value: object) -> str:
    if type(value) is not HclText:
        msg = "a template may print only text checked for HCL"
        raise ValueError(msg)
    return value.text


def template_environment(templates: Mapping[str, str]) -> Environment:
    """The environment of every render, with the default syntax of Jinja2."""
    return Environment(
        loader=DictLoader(dict(templates)),
        undefined=StrictUndefined,
        finalize=_only_checked,
        # HCL, not HTML: no name turns escaping on; _only_checked is the check.
        autoescape=select_autoescape(
            enabled_extensions=(), default_for_string=False, default=False
        ),
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )


def render_template(templates: Mapping[str, str], name: str, values: Mapping[str, HclValue]) -> str:
    """The text of the file ``name``, with LF and the line break at its end on every system.

    ``ValueError`` without any value for a template that does not fit ``values``: a bug."""
    try:
        return template_environment(templates).get_template(name).render(values)
    except TemplateError:
        msg = "a template of infra does not fit its values"
        raise ValueError(msg) from None
