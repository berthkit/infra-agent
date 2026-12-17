"""JSON Schema goldens of client.yaml and project.yaml (plan Z1.2.1, P12; ADR-022)."""

import os
from pathlib import Path

import pytest
from pydantic import BaseModel

from infra.domain.serialization import dumps_json
from infra.domain.tenancy.models import Client, Project

GOLDEN = Path(__file__).resolve().parents[1] / "golden"


@pytest.mark.parametrize(("model", "name"), [(Client, "client"), (Project, "project")])
def test_schema_matches_golden(model: type[BaseModel], name: str) -> None:
    path = GOLDEN / f"{name}.schema.json"
    actual = dumps_json(model.model_json_schema(by_alias=True))
    if os.environ.get("INFRA_UPDATE_GOLDEN") == "1":
        path.write_text(actual, encoding="utf-8", newline="\n")
        pytest.fail(
            "Schema golden rewritten; review the diff, then run without INFRA_UPDATE_GOLDEN."
        )
    assert path.read_text(encoding="utf-8") == actual, (
        f"The JSON schema of {name}.yaml changed. If intended, run with INFRA_UPDATE_GOLDEN=1 "
        "and review the diff (ADR-022)."
    )
