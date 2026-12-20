"""The model of an entry, infra.log/v0 (plan Z1.11.7a, D4-D9; conditions 1, 9, 10, 15)."""

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

import infra
from infra.domain import digests
from infra.domain.log import entry as entry_module
from infra.domain.log.entry import ApprovalEntry, ToolVersion, TransitionEntry, complete
from infra.domain.serialization import dumps_json
from log_fakes import BOOT, approval, chain_bytes, transition

SSO_ROLE = (
    "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/eu-central-1/"
    "AWSReservedSSO_Admin_0123456789abcdef"
)


def _second() -> dict[str, Any]:
    data = chain_bytes([transition(), transition(from_="package-ready", to="applied", op=2)])
    result: dict[str, Any] = json.loads(data[1])
    return result


def _valid(model: type[TransitionEntry | ApprovalEntry], data: dict[str, Any]) -> bool:
    try:
        model.model_validate_json(dumps_json(data, compact=True))
    except ValidationError:
        return False
    return True


ACCEPTED: list[tuple[str, Any]] = [
    ("actor.role_arn", SSO_ROLE),
    ("actor.role_arn", "arn:aws:iam::123456789012:role/team/infra-plan"),
    (
        "actor",
        {
            "kind": "aws-role",
            "account": "210987654321",
            "role_arn": "arn:aws-us-gov:iam::210987654321:role/x",
        },
    ),
    ("from", "package-ready"),  # from == to (condition 10)
    ("run_id", "00000000000000ff"),
    ("lineage", "0b1e6f4a-1c2d-4e5f-8a9b-0c1d2e3f4a5b"),
    ("serial", 0),
    ("policy_codes", ["CKV-AWS-001", "GUARD-LOG-001"]),
    ("approvals", ["3" * 64, "4" * 64]),
    ("mfa", "unchecked"),
    ("time", "2028-02-29T23:59:59Z"),
    ("tool_version", "1!2.0.0rc1+local.7"),
]
REJECTED: list[tuple[str, Any]] = [
    ("actor.role_arn", "arn:aws:sts::123456789012:assumed-role/infra-plan/session"),
    ("actor.role_arn", "arn:aws:iam::123456789012:user/alice"),
    ("actor.role_arn", "arn:aws:iam::123456789012:root"),
    ("actor.role_arn", "arn:aws:iam::210987654321:role/infra-plan"),  # account in ARN
    ("actor.role_arn", "arn:aws:iam::123456789012:role/a//b"),
    ("actor.role_arn", "arn:other:iam::123456789012:role/infra-plan"),
    ("actor.kind", "aws-user"),
    ("actor.account", "12345678901"),
    ("prev_hash", None),  # seq 2 without prev_hash
    ("seq", 1),  # seq 1 with prev_hash
    ("seq", True),
    ("seq", 1.0),
    ("seq", "2"),
    ("seq", 0),
    ("seq", 100_000_000),
    ("environment", None),  # only the stage bootstrap has none
    ("state_key", "shop/prod/other.tfstate"),  # condition 15
    ("time", "2026-12-01T10:00:00+00:00"),
    ("time", "2026-12-01T10:00:00.000Z"),
    ("time", "2026-02-30T10:00:00Z"),
    ("policy_codes", ["GUARD-LOG-001", "CKV-AWS-001"]),
    ("policy_codes", ["CKV-AWS-001", "CKV-AWS-001"]),
    ("policy_codes", ["ckv-aws-001"]),
    ("approvals", ["4" * 64, "3" * 64]),
    ("spec_hash", "A" * 64),
    ("spec_hash", "sha256:" + "1" * 57),
    ("op_id", None),
    ("op_id", "0" * 15),
    ("run_id", "0" * 17),
    ("lineage", "0B1E6F4A-1C2D-4E5F-8A9B-0C1D2E3F4A5B"),
    ("serial", -1),
    ("from", "drafted"),
    ("to", "Verified"),
    ("mfa", "present"),
    ("queued", 0),
    ("schema", "infra.log/v1"),
    ("kind", "approval"),
    ("client", "Acme"),
    ("tool_version", "v1.0"),
]


def _set(data: dict[str, Any], path: str, value: Any) -> dict[str, Any]:
    head, _, rest = path.partition(".")
    return data | {head: _set(data[head], rest, value) if rest else value}


@pytest.mark.parametrize(("path", "value"), ACCEPTED)
def test_valid_values_are_accepted(path: str, value: Any) -> None:
    assert _valid(TransitionEntry, _set(_second(), path, value))


@pytest.mark.parametrize(("path", "value"), REJECTED)
def test_invalid_values_are_rejected(path: str, value: Any) -> None:
    assert not _valid(TransitionEntry, _set(_second(), path, value))


@pytest.mark.parametrize("field", sorted(_second()))
def test_every_field_is_required(field: str) -> None:
    """No field of v0 has a default (condition 1)."""
    data = _second()
    del data[field]
    assert not _valid(TransitionEntry, data)


def test_no_model_field_has_a_default() -> None:
    for model in (TransitionEntry, ApprovalEntry):
        assert all(info.is_required() for info in model.model_fields.values()), model


def test_bootstrap_entry_has_no_environment() -> None:
    entry = complete(transition(BOOT, from_="planned", to="planned"), 1, None, True)
    assert (entry.environment, entry.state_key, entry.queued) == (
        None,
        "shop/_bootstrap.tfstate",
        True,
    )
    with pytest.raises(ValidationError):
        transition(BOOT, environment="prod")


def test_approval_has_the_tty_method_only() -> None:
    entry = complete(approval(), 1, None, False)
    assert entry.kind == "approval"
    data = json.loads(chain_bytes([approval()])[0])
    assert not _valid(ApprovalEntry, _set(data, "approval.method", "ssh-sk"))
    assert not _valid(ApprovalEntry, _set(data, "approval.document_hash", None))


def test_the_entry_has_no_uuid_pattern_of_its_own() -> None:
    # impl-rv Z1.11.7a r1, 7: one UUID pattern, the one of the tenancy identifiers
    source = Path(entry_module.__file__).read_text(encoding="utf-8")
    assert 're.compile(r"[0-9a-f]{8}-' not in source
    assert "UUID_PATTERN" in source


def test_the_version_of_infra_fits_tool_version() -> None:
    TypeAdapter(ToolVersion).validate_python(infra.__version__)


@pytest.mark.parametrize("code", ["ckv-aws-001", "CKV-AWS-01", "CKV_AWS-001", "CKV-AWS-001\n", ""])
def test_one_pattern_of_a_policy_code(code: str) -> None:
    # plan Z1.8.3b, D0: the log and a required approval share PolicyCode of infra.domain.digests
    source = Path(entry_module.__file__).read_text(encoding="utf-8")
    assert "[A-Z]+-[A-Z]+-[0-9]{3}" not in source and "PolicyCode = " not in source
    TypeAdapter(digests.PolicyCode).validate_python("CKV-AWS-001")
    with pytest.raises(ValidationError):
        TypeAdapter(digests.PolicyCode).validate_python(code)
