"""The approval document, infra.approval/v0 (plan Z1.8.3a, D1, D3, D4; acceptance "a change
of any field of the document changes the hash"; conditions 3 and 15)."""

import json
import os
from pathlib import Path
from typing import Any, ClassVar, Literal

import pytest
from pydantic import ValidationError

from approval_fakes import BUCKET, PLAN, SPEC, required, resource_document
from infra.domain.approval.document import (
    DOCUMENT_TYPES,
    DocumentBase,
    MfaSetting,
    Need,
    ResourceActionApproval,
    Scope,
    canonical_bytes,
    document_hash,
    prefix,
    raw_document_hash,
)
from infra.domain.log.keys import ChainRef
from log_fakes import BOOT, CLIENT, PROD, PROJECT, exception_document, mfa_document

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "approval"
PROD_BOOT = ChainRef(CLIENT, PROJECT, "prod", "bootstrap-prod")

# Per kind, per JSON field: a changed value and whether the model accepts the change. A field
# with one allowed value gets a value the model rejects: the raw bytes still change the hash
# (condition 3).
MUTATIONS: dict[str, dict[str, tuple[Any, bool]]] = {
    "bootstrap-exception": {
        "schema": ("infra.approval/v1", False),
        "kind": ("mfa-setting", False),
        "client": ("beta", True),
        "project": ("web", True),
        "environment": ("dev", False),
        "stage": ("data", False),
        "op_id": ("f" * 16, True),
        "spec_hash": ("f" * 64, True),
        "plan_hash": ("f" * 64, False),
        "account": ("210987654321", True),
    },
    "mfa-setting": {
        "schema": ("infra.approval/v1", False),
        "kind": ("bootstrap-exception", False),
        "client": ("beta", True),
        "project": ("web", True),
        "environment": ("dev", False),
        "stage": ("data", False),
        "op_id": ("f" * 16, True),
        "spec_hash": ("f" * 64, False),
        "plan_hash": ("f" * 64, False),
        "identity_source": ("okta", False),
    },
    "resource-action": {
        "schema": ("infra.approval/v1", False),
        "kind": ("mfa-setting", False),
        "client": ("beta", True),
        "project": ("web", True),
        "environment": ("dev", True),
        "stage": ("app", True),
        "op_id": ("f" * 16, False),
        "spec_hash": ("f" * 64, True),
        "plan_hash": ("f" * 64, True),
        "address": (BUCKET.replace("[0]", "[1]"), True),
        "action": ("delete", True),
    },
}
EXAMPLES: dict[str, DocumentBase] = {
    "bootstrap-exception": exception_document(PROD_BOOT, op=7),
    "mfa-setting": mfa_document(PROD_BOOT, op=7),
    "resource-action": resource_document(PROD),
}


def _json_fields(model: type[DocumentBase]) -> set[str]:
    return {info.alias or name for name, info in model.model_fields.items()}


@pytest.mark.parametrize("kind", sorted(DOCUMENT_TYPES))
def test_a_change_of_any_field_changes_the_hash(kind: str) -> None:
    model = DOCUMENT_TYPES[kind]
    base = EXAMPLES[kind]
    raw = json.loads(canonical_bytes(base))
    assert raw_document_hash(raw) == document_hash(base)
    assert set(MUTATIONS[kind]) == _json_fields(model)  # no field without a mutation
    for field, (value, accepted) in MUTATIONS[kind].items():
        mutated = raw | {field: value}
        assert raw_document_hash(mutated) != document_hash(base), field
        if accepted:
            changed = model.model_validate(mutated)
            assert document_hash(changed) == raw_document_hash(mutated), field
        else:
            with pytest.raises(ValidationError):
                model.model_validate(mutated)


def test_the_same_document_gives_the_same_hash() -> None:
    first, second = exception_document(op=3), exception_document(op=3)
    assert canonical_bytes(first) == canonical_bytes(second)
    assert document_hash(first) == document_hash(second)
    assert prefix(document_hash(first)) == document_hash(first)[:8]


def test_another_call_gives_another_hash() -> None:
    """One approval per call (D3): op_id differs between calls with the same subject."""
    assert document_hash(exception_document(op=3)) != document_hash(exception_document(op=4))


@pytest.mark.parametrize("kind", sorted(DOCUMENT_TYPES))
def test_canonical_bytes_hold_every_field(kind: str) -> None:
    data = canonical_bytes(EXAMPLES[kind])
    assert data.isascii() and data.count(b"\n") == 1 and data.endswith(b"\n")
    assert b" " not in data
    assert set(json.loads(data)) == _json_fields(DOCUMENT_TYPES[kind])  # null too


def test_golden_bytes_and_hashes() -> None:
    """The same bytes and hashes on every system (invariant 11)."""
    examples = {f"{kind}.json": canonical_bytes(doc) for kind, doc in EXAMPLES.items()}
    hashes = {name: raw_document_hash(json.loads(data)) for name, data in examples.items()}
    hash_file = (json.dumps(hashes, indent=2, sort_keys=True) + "\n").encode("ascii")
    if os.environ.get("INFRA_UPDATE_GOLDEN") == "1":
        for name, data in [*examples.items(), ("hashes.json", hash_file)]:
            (GOLDEN / name).write_bytes(data)
        pytest.fail("Approval goldens rewritten; review the diff, then run without the variable.")
    assert {name: (GOLDEN / name).read_bytes() for name in examples} == examples
    assert (GOLDEN / "hashes.json").read_bytes() == hash_file
    assert hashes == {f"{kind}.json": document_hash(doc) for kind, doc in EXAMPLES.items()}


# --- combinations of fields (hit and miss) ---------------------------------------------------


@pytest.mark.parametrize(
    "chain",
    [BOOT, PROD_BOOT],
    ids=["bootstrap", "bootstrap-environment"],
)
def test_the_bootstrap_stages_are_accepted(chain: ChainRef) -> None:
    assert exception_document(chain).stage == chain.stage
    assert mfa_document(chain).stage == chain.stage


@pytest.mark.parametrize(
    "changes",
    [
        {"environment": "prod", "stage": "data"},  # condition 15: only bootstrap stages
        {"environment": "prod", "stage": "bootstrap-dev"},
        {"environment": "prod", "stage": "bootstrap"},
        {"environment": None, "stage": "bootstrap-prod"},
        {"environment": None, "stage": None},
        {"op_id": None},
        {"spec_hash": None},
        {"plan_hash": "f" * 64},
        {"account": "12345678901"},
        {"extra": 1},
    ],
)
def test_the_bootstrap_exception_rejects(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        exception_document(**changes)


@pytest.mark.parametrize(
    "changes",
    [{"environment": "prod", "stage": "data"}, {"op_id": None}, {"spec_hash": "f" * 64}],
)
def test_the_mfa_setting_rejects(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        mfa_document(**changes)


def test_the_kind_tells_the_models_apart() -> None:
    raw = json.loads(canonical_bytes(EXAMPLES["mfa-setting"]))
    with pytest.raises(ValidationError):
        DOCUMENT_TYPES["bootstrap-exception"].model_validate(raw)
    assert isinstance(MfaSetting.model_validate(raw), MfaSetting)


class _WholeProject(DocumentBase):
    """A kind of the project scope, as Z1.2.5 will add (ADR-029): no stage, no hashes."""

    SCOPE: ClassVar[Scope] = "project"
    OP_ID: ClassVar[Need] = "null"
    SPEC_HASH: ClassVar[Need] = "null"
    PLAN_HASH: ClassVar[Need] = "null"

    kind: Literal["test-project"]


def _whole_project(**changes: Any) -> _WholeProject:
    fields: dict[str, Any] = {
        "schema": "infra.approval/v0",
        "kind": "test-project",
        "client": CLIENT,
        "project": PROJECT,
        "environment": None,
        "stage": None,
        "op_id": None,
        "spec_hash": None,
        "plan_hash": None,
    }
    return _WholeProject(**(fields | changes))


def test_a_project_scope_has_no_environment_and_stage() -> None:
    document = _whole_project()
    assert json.loads(canonical_bytes(document))["stage"] is None
    for changes in (
        {"stage": "bootstrap"},
        {"environment": "prod", "stage": "bootstrap-prod"},
        {"environment": "prod"},
        {"op_id": "f" * 16},
    ):
        with pytest.raises(ValidationError):
            _whole_project(**changes)


# --- resource-action (plan Z1.8.3b, D1) ------------------------------------------------------


def test_a_resource_action_is_built_from_its_requirement() -> None:
    document = resource_document(PROD)
    assert isinstance(document, ResourceActionApproval)
    data = json.loads(canonical_bytes(document))
    assert (data["address"], data["action"], data["op_id"]) == (BUCKET, "forget", None)
    assert (data["spec_hash"], data["plan_hash"]) == (SPEC, PLAN)
    assert (data["environment"], data["stage"]) == ("prod", "data")


@pytest.mark.parametrize(
    "chain", [PROD, BOOT, PROD_BOOT], ids=["stage", "bootstrap", "bootstrap-environment"]
)
def test_a_resource_action_takes_any_stage(chain: ChainRef) -> None:
    assert resource_document(chain).stage == chain.stage


@pytest.mark.parametrize(
    "changes",
    [
        {"op_id": "f" * 16},
        {"spec_hash": None},
        {"plan_hash": None},
        {"stage": None},
        {"environment": None, "stage": None},
        {"environment": None},
        {"address": "data.aws_s3_bucket.this"},
        {"address": 'aws_s3_bucket.this["with space"]'},
        {"action": "replace"},
        {"action": "no-op"},
        {"policy_codes": ["POLICY-STATEFUL-001"]},
    ],
)
def test_the_resource_action_rejects(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        resource_document(PROD, **changes)


def test_a_number_and_a_key_give_two_hashes() -> None:
    """W2: ``[1]`` and ``["1"]`` are two addresses and two documents."""
    number = resource_document(PROD, address="terraform_data.keyed[1]")
    key = resource_document(PROD, address='terraform_data.keyed["1"]')
    assert document_hash(number) != document_hash(key)


def test_another_requirement_gives_another_document() -> None:
    assert resource_document(PROD).address == required().address
    assert document_hash(resource_document(PROD)) != document_hash(
        resource_document(PROD, action="delete")
    )
