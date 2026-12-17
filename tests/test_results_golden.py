"""Stable JSON for the result types: byte goldens, round trips and the schema golden."""

import itertools
import json
import os
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel

from infra.cli.main import build_app, main
from infra.cli.output import Envelope
from infra.domain.results import Blocked, CheckResult, Finding, Location
from infra.domain.serialization import dumps_json

SCHEMA_GOLDEN = Path(__file__).parent / "golden" / "results.schema.json"

FULL = Finding(
    source="guard.account",
    severity="blocked",
    code="GUARD-ACCOUNT-001",
    message="Konto się nie zgadza ✓",
    location=Location(path="stages/bootstrap/spec.yaml", line=12, column=3, field="spec.x"),
)
BARE = Finding(source="cli", severity="error", code="CLI-USAGE-001", message="Missing command.")
WARN = Finding(
    source="tflint",
    severity="warning",
    code="CHECK-LINT-001",
    message="Unused variable.",
    location=Location(address="module.db.aws_db_instance.this"),
)


def _json(model: BaseModel) -> str:
    return dumps_json(model.model_dump(mode="json"))


def test_finding_with_full_location_golden() -> None:
    assert _json(FULL) == (
        "{\n"
        '  "code": "GUARD-ACCOUNT-001",\n'
        '  "location": {\n'
        '    "address": null,\n'
        '    "column": 3,\n'
        '    "field": "spec.x",\n'
        '    "line": 12,\n'
        '    "path": "stages/bootstrap/spec.yaml"\n'
        "  },\n"
        '  "message": "Konto się nie zgadza ✓",\n'
        '  "severity": "blocked",\n'
        '  "source": "guard.account"\n'
        "}\n"
    )


def test_finding_without_location_golden() -> None:
    assert dumps_json(BARE.model_dump(mode="json"), compact=True) == (
        '{"code":"CLI-USAGE-001","location":null,"message":"Missing command.",'
        '"severity":"error","source":"cli"}\n'
    )


def test_check_result_golden_is_the_same_for_every_input_order() -> None:
    expected = (
        '{"check":"probe","findings":['
        '{"code":"CLI-USAGE-001","location":null,"message":"Missing command.",'
        '"severity":"error","source":"cli"},'
        '{"code":"GUARD-ACCOUNT-001","location":{"address":null,"column":3,"field":"spec.x",'
        '"line":12,"path":"stages/bootstrap/spec.yaml"},"message":"Konto się nie zgadza ✓",'
        '"severity":"blocked","source":"guard.account"},'
        '{"code":"CHECK-LINT-001","location":{"address":"module.db.aws_db_instance.this",'
        '"column":null,"field":null,"line":null,"path":null},"message":"Unused variable.",'
        '"severity":"warning","source":"tflint"}'
        '],"passed":false}\n'
    )
    for order in itertools.permutations([FULL, BARE, WARN]):
        result = CheckResult.of("probe", order)
        assert dumps_json(result.model_dump(mode="json"), compact=True) == expected


def test_blocked_envelope_golden(capsys: pytest.CaptureFixture[str]) -> None:
    app = build_app()

    @app.command("probe")
    def probe() -> None:
        raise Blocked(FULL, WARN, data={"stage": "bootstrap"})

    assert main(["--json", "probe"], app=app) == 2
    out = capsys.readouterr().out
    assert out == dumps_json(
        {
            "data": {"stage": "bootstrap"},
            "exit_code": 2,
            "findings": [FULL.model_dump(mode="json"), WARN.model_dump(mode="json")],
            "schema": "infra.cli/v0",
            "status": "blocked",
        }
    )


@pytest.mark.parametrize(
    "model",
    [
        FULL,
        BARE,
        WARN,
        Location(path="a.tf", line=1),
        CheckResult.of("probe", [FULL, BARE, WARN]),
        CheckResult.of("empty", []),
    ],
    ids=["full", "bare", "warn", "location", "check", "empty-check"],
)
def test_round_trip(model: BaseModel) -> None:
    text = dumps_json(model.model_dump(mode="json"))
    assert type(model).model_validate(json.loads(text)) == model


def _schemas() -> dict[str, Any]:
    return {
        "CheckResult": CheckResult.model_json_schema(),
        "Envelope": Envelope.model_json_schema(by_alias=True),
        "Finding": Finding.model_json_schema(),
        "Location": Location.model_json_schema(),
    }


def test_schema_matches_golden() -> None:
    actual = dumps_json(_schemas())
    if os.environ.get("INFRA_UPDATE_GOLDEN") == "1":
        SCHEMA_GOLDEN.parent.mkdir(exist_ok=True)
        SCHEMA_GOLDEN.write_text(actual, encoding="utf-8", newline="\n")
        pytest.fail(
            "Schema golden rewritten; review the diff, then run without INFRA_UPDATE_GOLDEN."
        )
    assert SCHEMA_GOLDEN.read_text(encoding="utf-8") == actual, (
        "The result types' JSON schema changed. If intended, run with INFRA_UPDATE_GOLDEN=1 "
        "and review the diff (ADR-022)."
    )
