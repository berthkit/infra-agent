"""The report of a run, ``infra.run/v0``: the model, its canonical bytes and the strict read."""

import ast
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from infra.domain.approval.resource import RequiredApproval
from infra.domain.results import Finding
from infra.domain.run import report as report_module
from infra.domain.run.report import (
    MAX_REPORT_BYTES,
    RUN_REPORT,
    RUN_SCHEMA,
    RunReport,
    parse_report,
    report_bytes,
    run_report,
)

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "run"
RUN_ID = "3f9a0c1d2e4b5a69"
SPEC = "5" * 64
PLAN = "a" * 64
BUCKET = "module.assets.aws_s3_bucket.this[0]"


def need(address: str, code: str = "POLICY-STATEFUL-001") -> RequiredApproval:
    return RequiredApproval(
        kind="resource-action", address=address, action="forget", policy_codes=(code,)
    )


def report(**changes: Any) -> RunReport:
    fields: dict[str, Any] = {
        "run_id": RUN_ID,
        "kind": "plan",
        "client": "shop",
        "project": "web",
        "environment": "prod",
        "stage": "data",
        "spec_hash": SPEC,
        "plan_hash": PLAN,
        "requirements": [need(BUCKET), need("aws_db_instance.main", "POLICY-STATEFUL-002")],
    }
    return run_report(**(fields | changes))


def blocked() -> RunReport:
    return report(kind="blocked", plan_hash=None, requirements=())


def test_the_list_of_requirements_is_sorted_and_merged() -> None:
    made = report(requirements=[need(BUCKET, "POLICY-B-001"), need("a.b"), need(BUCKET)])
    assert [(r.address, r.policy_codes) for r in made.requirements] == [
        ("a.b", ("POLICY-STATEFUL-001",)),
        (BUCKET, ("POLICY-B-001", "POLICY-STATEFUL-001")),
    ]
    assert made.schema_version == RUN_SCHEMA


@pytest.mark.parametrize(("name", "made"), [("plan", report), ("blocked", blocked)])
def test_the_bytes_are_the_golden_files(name: str, made: Any) -> None:
    data = report_bytes(made())
    assert data == (GOLDEN / f"report-{name}.json").read_bytes()
    assert data.isascii() and data.count(b"\n") == 1 and data.endswith(b"}\n")
    assert parse_report(data) == made()


@pytest.mark.parametrize(
    "changes",
    [
        {"plan_hash": None},  # a plan without its hash
        {"kind": "blocked", "requirements": ()},  # a blocked run with a plan hash
        {"kind": "blocked", "plan_hash": None},  # a blocked run with a resource-action
        {"environment": None},  # no stage data at the project level
        {"stage": "bootstrap-dev"},  # bootstrap-<environment> of another environment
        {"spec_hash": None},
        {"run_id": RUN_ID.upper()},
    ],
    ids=str,
)
def test_a_report_outside_the_rules_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        report(**changes)


def test_the_model_refuses_an_unsorted_list() -> None:
    data = report().model_dump(by_alias=True)
    data["requirements"] = tuple(reversed(report().requirements))
    with pytest.raises(ValidationError, match="sorted"):
        RunReport.model_validate(data)
    assert RunReport.model_validate(report().model_dump(by_alias=True)) == report()


def _object() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(report_bytes(report()))
    return loaded


def _bytes(value: object, separators: tuple[str, str] = (",", ":")) -> bytes:
    return json.dumps(value, sort_keys=True, separators=separators).encode() + b"\n"


def _address(address: str) -> bytes:
    changed = _object()
    changed["requirements"][0]["address"] = address
    return _bytes(changed)


VALID = report_bytes(report())
HOSTILE = {
    "larger than the limit": VALID + b" " * MAX_REPORT_BYTES,
    "bom": b"\xef\xbb\xbf" + VALID,
    "crlf": VALID[:-1] + b"\r\n",
    "spaces": _bytes(_object(), separators=(", ", ": ")),
    "no final newline": VALID[:-1],
    "duplicate key": b'{"client":"zzq",' + VALID[1:],
    "unknown field": _bytes(_object() | {"zzq": "zzq"}),
    "unknown schema": _bytes(_object() | {"schema": "infra.run/v1zzq"}),
    "nan": VALID.replace(b'"client":"shop"', b'"client":NaN'),
    "not utf-8": VALID.replace(b'"shop"', b'"sh\xffzzq"'),
    "unsorted requirements": _bytes(_object() | {"requirements": _object()["requirements"][::-1]}),
    "unsorted keys": json.dumps(dict(reversed(_object().items())), separators=(",", ":")).encode()
    + b"\n",
    "plan as blocked": _bytes(_object() | {"kind": "blocked", "requirements": []}),
    "deep nesting": b"[" * 100_000 + b"]" * 100_000 + b"\n",
    "long number": VALID.replace(b'"shop"', b"9" * 500_000),
    "lone surrogate": VALID.replace(b'"shop"', b'"\\ud800zzq"'),
    "nul at the end": VALID + b"\x00",
    "empty": b"",
    "null": b"null\n",
    "address over 512": _address("zzq." + "b" * 600),
    "address with <": _address("aws_s3_bucket.zzq<b"),
    "address with a backtick": _address("aws_s3_bucket.zzq`b"),
    "address with a bar": _address("aws_s3_bucket.zzq|b"),
    "address with $(": _address("aws_s3_bucket.zzq$(b)"),
}


@pytest.mark.parametrize("data", HOSTILE.values(), ids=HOSTILE.keys())
def test_a_hostile_report_is_one_code_without_its_content(data: bytes) -> None:
    found = parse_report(data)
    assert isinstance(found, Finding)
    assert (found.code, found.severity) == (RUN_REPORT, "error")
    shown = found.model_dump_json()
    assert "zzq" not in shown and "shop" not in shown and "client" not in shown


def test_the_messages_are_fixed() -> None:
    messages = {f.message for f in map(parse_report, HOSTILE.values()) if isinstance(f, Finding)}
    assert len(messages) == 3


def test_the_domain_of_runs_does_no_io_and_never_imports_the_log() -> None:
    package = Path(report_module.__file__).parent
    imported: set[str] = set()
    for path in package.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
    roots = {name.split(".")[0] for name in imported}
    assert roots.isdisjoint({"os", "time", "shutil", "pathlib", "io", "sys"})
    assert not any(name.startswith("infra.domain.log") for name in imported)
