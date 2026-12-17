"""spec.yaml: the envelope (plan Z1.3.1, D1-D3, D13) and its components (plan Z1.3.2).

Shape and types only. Rules between fields, with the file's place and with client.yaml and
project.yaml are in ``rules.py``: a model validator would report only the first broken rule
(the same split as tenancy, plan Z1.2.1, P8). The model describes the stages a human
writes: ``components`` is required and has no types for the bootstrap stages, which infra
derives from project.yaml without a spec.yaml (Z1.3.10, Z1.5.8). The reservation of
``bootstrap*`` is a rule of the spec.yaml check (plan Z1.3.1, D5).

Field names with more than one word are camelCase (``dataClass``, ``dependsOn``), and
fields validate by alias only, so ``depends_on`` is an unknown field (plan Z1.3.1, D1).
"""

import re
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, Field

from infra.domain.spec.base import _SpecModel
from infra.domain.spec.components import COMPONENT_MODELS, Components
from infra.domain.tenancy.ids import (
    AwsRegion,
    ClientId,
    EnvId,
    Identifier,
    OwnerId,
    ProjectId,
    ScalewayRegion,
    StageId,
)
from infra.domain.tenancy.models import UniqueList

API_VERSION = "infra/v0"
KIND = "Stack"

# Plan Z1.3.1, P2: two values, each with a meaning on every platform (invariant 6). Adding
# a value is a compatible change; removing one or changing its meaning is not (ADR-022).
DataClass = Literal["internal", "personal"]


# A release of infra in PEP 440 form with three numbers, as infra's own versions: no epoch and
# no local part (plan Z1.3.10, D2). No nested repetition; fullmatch, so a final "\n" fails.
_N = "(?:0|[1-9][0-9]*)"
_VERSION = re.compile(rf"{_N}\.{_N}\.{_N}(?:(?:a|b|rc){_N})?(?:\.post{_N})?(?:\.dev{_N})?")
VERSION_MIN, VERSION_MAX = 5, 40
VERSION_FORMAT = (
    f"must be a release of infra of {VERSION_MIN} to {VERSION_MAX} characters, e.g. 1.2.3, "
    "1.0.0rc1 or 0.1.0.dev0"
)


def _check_version(value: str) -> str:
    if not VERSION_MIN <= len(value) <= VERSION_MAX or not _VERSION.fullmatch(value):
        raise ValueError(VERSION_FORMAT)
    return value


ToolVersion = Annotated[
    str,
    AfterValidator(_check_version),
    Field(
        json_schema_extra={
            "pattern": "^" + _VERSION.pattern + "$",
            "minLength": VERSION_MIN,
            "maxLength": VERSION_MAX,
        }
    ),
]


class BlueprintOrigin(_SpecModel):
    """Where a stage came from (decision P6 of 2026-11-26): data, read by no rule."""

    name: Identifier = Field(description="The blueprint the stage was expanded from.")
    version: ToolVersion = Field(
        description="The release of infra that expanded it; blueprints go with infra."
    )


class StackMetadata(_SpecModel):
    client: ClientId
    project: ProjectId
    environment: EnvId
    stage: StageId
    owner: OwnerId = Field(
        description=(
            "Identifier of the team or role that owns the stage (tag infra:owner); "
            "lowercase letters, digits and '-', never an e-mail address."
        )
    )
    # Last, optional and None by default, so a file without it keeps its spec_hash (D2).
    blueprint: BlueprintOrigin | None = Field(
        default=None,
        description=(
            "The blueprint and the release of infra the stage was expanded from; changes no "
            "check, rendering or finding."
        ),
    )


class _StackSpecBase(_SpecModel):
    """The fields every platform's variant of ``spec`` shares (plan Z1.2.8c, D2).

    The order of the fields is the order in the schema and in files infra writes (Z1.3.10,
    ADR-020): cloud, region, dataClass, dependsOn, components. A variant overrides ``cloud``
    and ``region`` only, which keep their place. The base is in no union, so it is not in the
    schema; ``dataClass``, ``dependsOn`` and ``components`` mean the same on every platform
    (invariant 6).
    """

    cloud: str
    region: str
    data_class: DataClass = Field(
        alias="dataClass",
        description=(
            "The highest class of data in the stage: 'personal' when any resource holds "
            "personal data (GDPR), otherwise 'internal'. Says nothing about confidentiality."
        ),
    )
    depends_on: UniqueList[StageId] = Field(
        default=(),
        alias="dependsOn",
        description=(
            "Stages of the same environment whose outputs this stage reads; never itself "
            "and never a bootstrap stage."
        ),
        json_schema_extra={"uniqueItems": True},
    )
    components: Components = Field(
        description=(
            "The resources of the stage, at least one; each with every field of its type and "
            "no defaults. Names are unique within the stage."
        )
    )


class AwsStackSpec(_StackSpecBase):
    cloud: Literal["aws"]
    region: AwsRegion = Field(
        description="Region of the stage's resources; allowed in client.yaml (clouds.aws)."
    )


# The EU provider's variant (ADR-029). No docstrings in the variants: a docstring becomes a
# description in the schema, and the base's is not inherited (condition 4 of review r1).
class ScalewayStackSpec(_StackSpecBase):
    cloud: Literal["scaleway"]
    region: ScalewayRegion = Field(
        description="Region of the stage's resources; allowed in client.yaml (clouds.scaleway)."
    )


# One variant per platform, the tag being the platform's name in the catalogue (plan Z1.2.8c,
# D1, D7): an unknown cloud gives one finding at spec.cloud, and a further platform joins as
# a compatible change (plan Z1.3.1, D2; ADR-022).
StackSpec = Annotated[AwsStackSpec | ScalewayStackSpec, Field(discriminator="cloud")]


class Stack(_SpecModel):
    """spec.yaml: what one stage of one environment holds."""

    api_version: Literal["infra/v0"] = Field(alias="apiVersion")
    kind: Literal["Stack"]
    metadata: StackMetadata
    spec: StackSpec


def _field_names(*models: type[BaseModel]) -> frozenset[str]:
    names: set[str] = set()
    for model in models:
        for name, info in model.model_fields.items():
            names.add(info.alias or name)
    return frozenset(names)


# Every field name of the format: a path segment with one of these names can go into a
# finding (plan Z1.3.1, D8).
FIELD_NAMES = _field_names(
    Stack, StackMetadata, BlueprintOrigin, AwsStackSpec, ScalewayStackSpec, *COMPONENT_MODELS
)

__all__ = [
    "API_VERSION",
    "FIELD_NAMES",
    "KIND",
    "AwsStackSpec",
    "BlueprintOrigin",
    "DataClass",
    "ScalewayStackSpec",
    "Stack",
    "StackMetadata",
    "StackSpec",
    "ToolVersion",
]
