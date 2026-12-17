"""References to the outputs of components (plan Z1.3.3, D1, D4; ADR-002).

A reference is a mapping with one key, ``ref``, whose text has one of three forms:

- ``component.<component>.<output>``: a component of the same stage;
- ``stage.<stage>.<component>.<output>``: a component of a stage in ``dependsOn``;
- ``project.bootstrap.<component>.<output>``: reserved (ADR-002); no field takes it yet.

There is no form with an environment, so a reference to another environment cannot be
written (ADR-040). ``<output>`` is a name from the catalogue of outputs of the target's
type (``infra.domain.catalog.outputs``).

The schema pattern and the validator come from the same constants (``tenancy/ids.py``).
The schema takes a superset: ``--`` and the device names Windows reserves stay with the
validator, because JSON Schema has no lookahead (review r1 of the plan, condition 1).

This module does not import ``infra.domain.spec.models``: ``components.py`` imports
``Ref`` from here and ``models.py`` imports ``components.py`` (condition 2). Iterating
over the references of a whole ``Stack`` is ``rules.stack_refs``.
"""

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, Field

from infra.domain.catalog.outputs import PRIVATE_NETWORK
from infra.domain.spec.base import _SpecModel
from infra.domain.tenancy.ids import ID_MAX, ID_MIN, STAGE_MAX, id_problem

RefSource = Literal["component", "stage", "project"]

# The output segment: lowerCamelCase ASCII like the field names of the format (plan Z1.3.1,
# D1), a letter first; its length is the format's own limit.
OUTPUT_MIN, OUTPUT_MAX = 2, 40


def _id_form(low: int, high: int) -> str:
    """The base form of an identifier (``ID_PATTERN``) of ``low`` to ``high`` characters."""
    return rf"[a-z][a-z0-9-]{{{low - 2},{high - 2}}}[a-z0-9]"


_STAGE = _id_form(ID_MIN, STAGE_MAX)
_COMPONENT = _id_form(ID_MIN, ID_MAX)
_OUTPUT = rf"[a-z][A-Za-z0-9]{{{OUTPUT_MIN - 1},{OUTPUT_MAX - 1}}}"
_FORMS = (
    rf"component\.{_COMPONENT}\.{_OUTPUT}"
    rf"|stage\.{_STAGE}\.{_COMPONENT}\.{_OUTPUT}"
    rf"|project\.bootstrap\.{_COMPONENT}\.{_OUTPUT}"
)
_REF_FORM = re.compile(_FORMS)
# Anchored for JSON Schema; the validator uses fullmatch, which a trailing newline fails.
REF_SCHEMA_PATTERN = f"^(?:{_FORMS})$"

REF_FORMAT = (
    "must be component.<component>.<output>, stage.<stage>.<component>.<output> or "
    "project.bootstrap.<component>.<output>, with an output from the catalogue, e.g. "
    "stage.net.main.privateNetwork"
)


@dataclass(frozen=True)
class RefTarget:
    """What a reference points at. ``stage`` is None for ``component.…`` and
    ``bootstrap`` for ``project.bootstrap.…``."""

    source: RefSource
    stage: str | None
    component: str
    output: str


def parse_ref(text: str) -> RefTarget:
    """The target of a reference's text; only for text that passed the model.

    Identifiers contain no '.', and the first segment is a keyword, so the split is
    unambiguous.
    """
    parts = text.split(".")
    match parts:
        case ["component", component, output]:
            return RefTarget("component", None, component, output)
        case ["stage", stage, component, output]:
            return RefTarget("stage", stage, component, output)
        case ["project", "bootstrap", component, output]:
            return RefTarget("project", "bootstrap", component, output)
    msg = "not a reference that passed the model"
    raise ValueError(msg)


def _check_ref(value: str) -> str:
    # Fixed messages, never the value (ADR-010).
    if not _REF_FORM.fullmatch(value):
        raise ValueError(REF_FORMAT)
    target = parse_ref(value)
    segments = [("component", target.component, ID_MAX)]
    if target.source == "stage" and target.stage is not None:
        segments.insert(0, ("stage", target.stage, STAGE_MAX))
    for name, segment, high in segments:
        problem = id_problem(segment, ID_MIN, high)
        if problem is not None:
            msg = f"the {name} of the reference {problem}"
            raise ValueError(msg)
    return value


RefText = Annotated[
    str,
    AfterValidator(_check_ref),
    Field(json_schema_extra={"pattern": REF_SCHEMA_PATTERN}),
]


class Ref(_SpecModel):
    """A reference to an output of a component."""

    ref: RefText = Field(
        description=(
            "component.<component>.<output> for a component of this stage, or "
            "stage.<stage>.<component>.<output> for a component of a stage in dependsOn; "
            "<output> comes from the catalogue of outputs of the component's type. "
            "project.bootstrap.<component>.<output> is reserved: no field takes it yet, and "
            "the outputs of bootstrap-<environment> are bound by infra, never written here."
        )
    )


def refs_in(model: BaseModel, here: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], Ref]]:
    """Every ``Ref`` in a model and the models within it: the aliases leading to it."""
    for name, info in type(model).model_fields.items():
        value = getattr(model, name)
        step = (*here, info.alias or name)
        if isinstance(value, Ref):
            yield step, value
        elif isinstance(value, BaseModel):
            yield from refs_in(value, step)


_FORM_OF: Mapping[RefSource, str] = MappingProxyType(
    {
        "component": "this stage (component.<component>.<output>)",
        "stage": "a stage in dependsOn (stage.<stage>.<component>.<output>)",
        "project": "the bootstrap stage (project.bootstrap.<component>.<output>)",
    }
)


@dataclass(frozen=True)
class RefField:
    """What a field of type ``Ref`` takes (plan Z1.3.3, D4).

    ``sources``: the forms it takes; ``accepts``: the pairs (type of the target, output);
    ``same_place``: the target's stage must have the same cloud and region (D8).
    """

    sources: frozenset[RefSource]
    accepts: frozenset[tuple[str, str]]
    same_place: bool

    @property
    def kinds(self) -> frozenset[str]:
        return frozenset(kind for kind, _ in self.accepts)

    def takes(self, name: str) -> str:
        """Fixed text of what the field takes, from this entry only."""
        outputs = " or ".join(
            f"{output} of a {kind} component" for kind, output in sorted(self.accepts)
        )
        places = " or ".join(_FORM_OF[source] for source in sorted(self.sources))
        return f"{name} takes {outputs} in {places}."


# The fields of type Ref, by (type of component, aliases within it joined with '.'). A test
# ties this to the models both ways (D4).
REF_FIELDS: Mapping[tuple[str, str], RefField] = MappingProxyType(
    {
        ("postgres", "network"): RefField(
            sources=frozenset({"component", "stage"}),
            accepts=frozenset({("network", PRIVATE_NETWORK)}),
            same_place=True,
        ),
    }
)

__all__ = [
    "OUTPUT_MAX",
    "OUTPUT_MIN",
    "REF_FIELDS",
    "REF_FORMAT",
    "REF_SCHEMA_PATTERN",
    "Ref",
    "RefField",
    "RefSource",
    "RefTarget",
    "RefText",
    "parse_ref",
    "refs_in",
]
