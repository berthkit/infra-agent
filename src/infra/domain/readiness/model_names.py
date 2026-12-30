"""The closed table of models that may write or review the analysis of a report (ADR-055).

A new model is a release of ``infra``. The report shows the name and the family of this table
and never the text of the file, and two names of one model are one model.
"""

import re
from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True)
class KnownModel:
    name: str
    family: str
    aliases: tuple[str, ...] = ()


MODELS: Final = (
    KnownModel("claude-opus-5-6", "Claude", ("claude-opus-5-6[1m]",)),
    KnownModel("claude-fable-5-2", "Claude"),
)
_BY_NAME: Final = {name: model for model in MODELS for name in (model.name, *model.aliases)}
# What a profile, a provider or a version with a date puts around a name.
_AROUND: Final = re.compile(
    r"(?:(?:eu|us|apac|global)\.)?(?:anthropic[./])?(?P<name>.+?)(?:[-@][0-9]{8})?(?:-v[0-9](?::[0-9])?)?"
)


def known_model(text: str) -> KnownModel | None:
    """The model that ``text`` names, or None for a name outside the table."""
    found = _AROUND.fullmatch(text.lower())
    return None if found is None else _BY_NAME.get(found["name"])
