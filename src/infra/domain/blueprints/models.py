"""blueprint.yaml: a template of the specs of one or more stages (ADR-026, ADR-033).

A file of infra, not of a client: blueprints ship in the package
(``src/infra/blueprints/<name>/blueprint.yaml``, plan Z1.3.10e, D1). A blueprint has
parameters, in the order they are shown, and templates of stages, in the order they are
expanded. A template is the shape of a stage of spec.yaml in which a leaf may be a node
``{param: <name>}`` and a reference a node ``{ref: {stage: {param: <name>}, component: <id>,
output: <output>}}``. There is no interpolation of texts, no condition and no loop.
``cloud``, ``region`` and ``owner`` never appear in a template: every stage takes them. A
parameter of the kind ``component`` gives the ``name`` of exactly one component; references do
not take it yet (ADR-033, change of 2026-12-17).

A parameter is required exactly when its entry has no key ``default``: ``default: null`` is
a default of ``null`` (review r1 of the plan, condition 4). Whether the parameters, their
uses and the defaults fit together is ``blueprint_problems`` (``problems.py``). A broken
file is a bug of infra: ``ValueError``, never a finding of a client.
"""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    Strict,
    TypeAdapter,
    ValidationError,
)
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from infra.domain.catalog.models import Note
from infra.domain.spec.components import Component
from infra.domain.spec.models import DataClass
from infra.domain.tenancy.ids import Identifier

ParamKind = Literal["cloud", "region", "owner", "stage", "component", "dataClass", "field"]
# The parameters every stage takes; they appear in no template (ADR-033).
BUILT_IN: tuple[ParamKind, ...] = ("cloud", "region", "owner")
Maturity = Literal["experimental", "beta", "stable"]
# lowerCamelCase ASCII, like the field names of the format (plan Z1.3.1, D1).
ParamName = Annotated[str, Field(pattern=r"^[a-z][A-Za-z0-9]{1,39}$")]
OutputName = Annotated[str, Field(pattern=r"^[a-z][A-Za-z0-9]{1,39}$")]
# A value of a parameter: what a YAML scalar holds, without floats (plan Z1.3.10e, D2).
type ParamValue = str | int | bool | None


class _BlueprintModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Param(_BlueprintModel):
    """A use of a parameter: ``{param: <name>}``."""

    param: ParamName


class TemplateTarget(_BlueprintModel):
    """The target of a reference in a template; without ``stage``, a component of the same
    stage (``component.<component>.<output>``)."""

    stage: Param | None = None
    component: Identifier
    output: OutputName


class TemplateRef(_BlueprintModel):
    """A reference whose stage is a parameter: ``{ref: {stage: {param: …}, …}}``."""

    ref: TemplateTarget


# A node of a template of a component: a fixed value, a parameter, a reference or a mapping.
type Node = str | int | bool | Param | TemplateRef | Mapping[str, Node] | None


def _node(value: object) -> Node:
    if isinstance(value, Mapping):
        if not all(isinstance(key, str) for key in value):
            msg = "a key of a template must be text"
            raise ValueError(msg)
        try:
            if "param" in value:
                return Param.model_validate(value)
            if isinstance(value.get("ref"), Mapping):
                return TemplateRef.model_validate(value)
        except ValidationError:
            msg = "a node {param: …} or {ref: {stage, component, output}} is not valid"
            raise ValueError(msg) from None
        return MappingProxyType({key: _node(item) for key, item in value.items()})
    if value is None or isinstance(value, str | int):  # a bool is an int
        return value
    msg = "a template holds text, whole numbers, true, false, null and mappings only"
    raise ValueError(msg)


def _tree(value: Mapping[str, Any]) -> Mapping[str, Node]:
    node = _node(value)
    if not isinstance(node, Mapping):
        msg = "a template of a component must be a mapping"
        raise ValueError(msg)
    return node


ComponentTemplate = Annotated[Mapping[str, Any], AfterValidator(_tree)]


class Parameter(_BlueprintModel):
    name: ParamName
    kind: ParamKind
    default: ParamValue = None
    description: Note | None = None

    @property
    def required(self) -> bool:
        """Required exactly when the file gives no ``default`` (condition 4 of review r1)."""
        return "default" not in self.model_fields_set


class StageTemplate(_BlueprintModel):
    stage: Param
    data_class: DataClass | Param = Field(alias="dataClass")
    depends_on: Annotated[tuple[Param, ...], Strict(False)] = Field(default=(), alias="dependsOn")
    components: Annotated[tuple[ComponentTemplate, ...], Strict(False), Field(min_length=1)]


class BlueprintMetadata(_BlueprintModel):
    name: Identifier
    maturity: Maturity
    description: Note  # what it makes; the first words of its README (plan Z1.3.10h, D4)


class Blueprint(_BlueprintModel):
    """``src/infra/blueprints/<name>/blueprint.yaml``."""

    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["Blueprint"]
    metadata: BlueprintMetadata
    parameters: Annotated[tuple[Parameter, ...], Strict(False), Field(min_length=1)]
    stages: Annotated[tuple[StageTemplate, ...], Strict(False), Field(min_length=1)]

    def parameter(self, name: str) -> Parameter | None:
        return next((p for p in self.parameters if p.name == name), None)

    def of_kind(self, kind: ParamKind) -> Parameter:
        """The one parameter of a built-in kind (``blueprint_problems`` checks there is one)."""
        found = [p for p in self.parameters if p.kind == kind]
        if len(found) != 1:
            msg = f"a blueprint has one parameter of the kind {kind}"
            raise ValueError(msg)
        return found[0]


# --- the uses of parameters -----------------------------------------------------------------

UseKind = Literal["stage", "dataClass", "dependsOn", "ref", "leaf", "name"]


@dataclass(frozen=True)
class Use:
    """Where a template uses a parameter: the stage template, the component and the path of
    aliases within it (for a leaf, a reference and the name of the component)."""

    param: str
    kind: UseKind
    stage: int
    component: int | None = None
    path: tuple[str, ...] = ()


def _node_uses(node: Node, stage: int, component: int, path: tuple[str, ...]) -> Iterator[Use]:
    if isinstance(node, Param):
        yield Use(node.param, "name" if path == ("name",) else "leaf", stage, component, path)
    elif isinstance(node, TemplateRef):
        if node.ref.stage is not None:
            yield Use(node.ref.stage.param, "ref", stage, component, path)
    elif isinstance(node, Mapping):
        for key, item in node.items():
            yield from _node_uses(item, stage, component, (*path, key))


def uses(blueprint: Blueprint) -> Iterator[Use]:
    """Every use of a parameter, in the order of the file."""
    for index, template in enumerate(blueprint.stages):
        yield Use(template.stage.param, "stage", index)
        if isinstance(template.data_class, Param):
            yield Use(template.data_class.param, "dataClass", index)
        for entry in template.depends_on:
            yield Use(entry.param, "dependsOn", index)
        for number, component in enumerate(template.components):
            yield from _node_uses(component, index, number, ())


def node_at(component: Mapping[str, Node], path: tuple[str, ...]) -> Node:
    """The node at a path of aliases within a template of a component; None when absent."""
    node: Node = component
    for key in path:
        if not isinstance(node, Mapping) or key not in node:
            return None
        node = node[key]
    return node


def build(node: Node, values: Mapping[str, ParamValue]) -> object:
    """The data of a node with the values of the parameters: a reference becomes its text."""
    if isinstance(node, Param):
        return values[node.param]
    if isinstance(node, TemplateRef):
        target = node.ref
        if target.stage is None:
            return {"ref": f"component.{target.component}.{target.output}"}
        return {"ref": f"stage.{values[target.stage.param]}.{target.component}.{target.output}"}
    if isinstance(node, Mapping):
        return {key: build(item, values) for key, item in node.items()}
    return node


_COMPONENT: TypeAdapter[Component] = TypeAdapter(Component)


def build_component(node: Mapping[str, Node], values: Mapping[str, ParamValue]) -> Component:
    """The model of a component of a template; ``ValueError`` with a fixed text when the
    model rejects it (a Pydantic error would carry the values)."""
    try:
        return _COMPONENT.validate_python(build(node, values))
    except ValidationError:
        msg = "a component of the blueprint does not pass its model"
        raise ValueError(msg) from None


def parse_blueprint(text: str) -> Blueprint:
    """The blueprint in ``text``; ``ValueError`` when it is broken (a repeated key too)."""
    try:
        data: Any = YAML(typ="safe", pure=True).load(text)
    except YAMLError as error:
        msg = f"a blueprint file is not valid YAML: {error}"
        raise ValueError(msg) from error
    return Blueprint.model_validate(data)


__all__ = [
    "BUILT_IN",
    "Blueprint",
    "BlueprintMetadata",
    "ComponentTemplate",
    "Maturity",
    "Node",
    "Param",
    "ParamKind",
    "ParamValue",
    "Parameter",
    "StageTemplate",
    "TemplateRef",
    "TemplateTarget",
    "Use",
    "build",
    "build_component",
    "node_at",
    "parse_blueprint",
    "uses",
]
