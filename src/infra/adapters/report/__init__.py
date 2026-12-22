"""The layout, style sheet and texts of the readiness report, shipped in the package:
``src/infra/report/`` (plan Z2.7b.2a, part c; the pattern of ``infra.adapters.templates``).

The files are data of the package, in a directory without ``__init__.py``. A missing, an
extra or a broken file is a bug of infra: ``ValueError``. No flag, variable or path replaces
one, so nobody can take a fixed statement out of a report.
"""

from functools import cache
from importlib import resources

from infra.domain.readiness.html import LANGUAGES, STYLE, TEMPLATE, Assets
from infra.domain.readiness.view import Texts
from infra.domain.yaml_input import parse

__all__ = ["load_report"]


@cache
def load_report() -> Assets:
    directory = resources.files("infra").joinpath("report")
    names = {language: f"texts.{language}.yaml" for language in LANGUAGES}
    if sorted(entry.name for entry in directory.iterdir()) != sorted(
        [STYLE, TEMPLATE, *names.values()]
    ):
        msg = "the directory of the report must hold exactly the files of infra"
        raise ValueError(msg)
    files = {
        name: directory.joinpath(name).read_text(encoding="utf-8")
        for name in (STYLE, TEMPLATE, *names.values())
    }
    texts = {}
    for language, name in names.items():
        parsed = parse(files[name], name)
        if parsed.findings:
            msg = "the texts of the report are not valid YAML"
            raise ValueError(msg)
        texts[language] = Texts.model_validate(parsed.data)
    return Assets(files[TEMPLATE], files[STYLE], texts)
