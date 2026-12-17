"""The JSON schema of spec.yaml, for people and editors."""

from typing import Any

from infra.domain.spec.models import Stack


def stack_schema() -> dict[str, Any]:
    """The full schema, with every rule a JSON schema can hold; not the one for a model."""
    return Stack.model_json_schema(by_alias=True)
