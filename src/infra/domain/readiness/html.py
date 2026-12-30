"""The HTML of a readiness report from its view (plan Z2.7b.2a, part c, D3, D4).

The page is one file without scripts, images, fonts or links that lead out. Two layers keep a
text of the file from running: Jinja2 escapes every value, and the policy in the page allows
only the style sheet of the package, by its hash. ``frame-ancestors`` has no effect in a
``meta`` element, so the policy does not name it.

This environment is not the one of ``domain/render``: that one writes HCL and escapes nothing.
Here no filter, test or global exists, and the view holds only built-in types, because an
object with ``__html__`` would pass unescaped. The render reads no clock and no file.
"""

import base64
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from functools import partial
from typing import Final, get_args

from jinja2 import DictLoader, Environment, StrictUndefined

from infra.domain.readiness.analysis import Analysis
from infra.domain.readiness.analysis_view import analysis_blocks
from infra.domain.readiness.model_text import TextRules
from infra.domain.readiness.models import Meta, Readiness
from infra.domain.readiness.summary import Summary
from infra.domain.readiness.view import Texts, build_view

# The start of every report in every language and version: a file at the place of the result
# is replaced only when it starts like this.
HEADER: Final = '<!doctype html>\n<html data-report="infra.readiness"'
TEMPLATE: Final = "readiness.html.j2"
STYLE: Final = "readiness.css"
LANGUAGES: Final[tuple[str, ...]] = get_args(Meta.model_fields["language"].annotation)


@dataclass(frozen=True)
class Assets:
    """The files of the package that every report uses."""

    template: str
    style: str
    texts: Mapping[str, Texts]  # by language

    def text_rules(self) -> dict[str, TextRules]:
        """What a text of a model may hold in a report of each language."""
        settled = tuple(one.settled for one in self.texts.values())
        return {name: TextRules(one.letters, settled) for name, one in self.texts.items()}


def environment(template: str, style: str) -> Environment:
    env = Environment(
        loader=DictLoader({TEMPLATE: template, STYLE: style}),
        undefined=StrictUndefined,
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.globals.clear()
    env.filters.clear()
    env.tests.clear()
    return env


def render_html(
    report: Readiness,
    summary: Summary,
    assets: Assets,
    analysis: Analysis | None = None,
    *,
    left_out: bool = False,
) -> str:
    """The page, with LF and the same text on every system. A language without texts is a
    ``KeyError``, never a report in another language. ``analysis``: only one that passed every
    check; ``left_out``: the file has one that did not."""
    language = report.meta.language
    remark = "ai_shown" if analysis is not None else "ai_left_out" if left_out else None
    section = None if analysis is None else partial(analysis_blocks, part=analysis)
    view = build_view(report, summary, assets.texts[language], remark, section)
    digest = hashlib.sha256(assets.style.encode("utf-8")).digest()
    html = (
        environment(assets.template, assets.style)
        .get_template(TEMPLATE)
        .render({**view, "lang": language, "style_hash": base64.b64encode(digest).decode("ascii")})
    )
    if not html.startswith(HEADER):
        msg = "the template of the report does not start with the header of a report"
        raise ValueError(msg)
    return html
