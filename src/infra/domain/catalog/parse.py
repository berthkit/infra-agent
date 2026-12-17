"""Parse the text of a catalogue file (plan Z1.3.4, D1, D15).

The adapter reads the file from the package; here the text gives the model. YAML in safe
mode: a repeated key is an error, not the last value wins (the pattern of ``parse_lock``),
and the model is strict, so a version written as a number or a date in quotes is an
error. A broken file is a bug of infra, never a finding in a client's spec (D15), so every
error is a ``ValueError`` with the tool's own data.
"""

from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from infra.domain.catalog.models import Catalog


def parse_catalog(text: str) -> Catalog:
    """The catalogue in ``text``; ``ValueError`` when it is broken."""
    try:
        data: Any = YAML(typ="safe", pure=True).load(text)
    except YAMLError as error:
        msg = f"a catalogue file is not valid YAML: {error}"
        raise ValueError(msg) from error
    return Catalog.model_validate(data)


__all__ = ["parse_catalog"]
