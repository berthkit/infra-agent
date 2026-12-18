"""The templates of the generated files, shipped in the package: ``src/infra/templates/``
(ADR-011; plan Z1.5.3c, D4; the pattern of ``infra.adapters.catalog``).

The files are data of the package, in a directory without ``__init__.py``, read through
``importlib.resources`` so a wheel finds them too. ``domain/render`` gets their text and
reads no file. A missing or an extra file is a bug of infra: ``ValueError``. No flag,
variable or path of a client repository replaces a template.
"""

from collections.abc import Mapping
from functools import cache
from importlib import resources
from types import MappingProxyType

from infra.domain.render.template import TEMPLATES

__all__ = ["load_templates"]

SUFFIX = ".j2"


@cache
def load_templates() -> Mapping[str, str]:
    """The text of every template by the name of the file it gives, read-only."""
    directory = resources.files("infra").joinpath("templates")
    found = sorted(entry.name for entry in directory.iterdir())
    if found != [name + SUFFIX for name in TEMPLATES]:
        msg = "the directory of the templates must hold exactly the templates of infra"
        raise ValueError(msg)
    return MappingProxyType(
        {name: directory.joinpath(name + SUFFIX).read_text(encoding="utf-8") for name in TEMPLATES}
    )
