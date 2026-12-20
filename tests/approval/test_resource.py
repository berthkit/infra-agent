"""Required approvals of changes of a plan (plan Z1.8.3b, D2-D4, D10; conditions A4, A6, A7,
W1-W6, W12)."""

import json
import unicodedata
from pathlib import Path
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from infra.cli.exit_codes import ExitCode, exit_code_for
from infra.cli.output import CommandResult, Envelope, render_findings, render_json
from infra.domain.approval.resource import (
    APPROVAL_ACTION,
    APPROVAL_ADDRESS,
    MAX_ADDRESS,
    RequiredApproval,
    ResourceAction,
    ResourceAddress,
    action_of,
    required_from_change,
    requirements_of,
)
from infra.domain.results import Finding
from infra.domain.tenancy.secrets import scan_text

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "plan" / "resource-changes.json"
ADDRESS: TypeAdapter[str] = TypeAdapter(ResourceAddress)
CODE = "POLICY-STATEFUL-001"

HITS = [
    "aws_s3_bucket.this",
    "terraform_data.this[0]",
    "terraform_data.this[10]",
    "module.assets.aws_s3_bucket.this",
    "module.assets.aws_s3_bucket.this[0]",
    'module.assets.aws_s3_bucket.this["key-1"]',
    'module.a[0].module.b["k_2"].aws_s3_bucket.this[123456789]',
    "_private.x-y",
    'terraform_data.keyed["1"]',
]
MISSES = [
    "",
    "aws_s3_bucket",
    'terraform_data.keyed["with space"]',
    'terraform_data.keyed["zażółć"]',
    'terraform_data.keyed["q\\"uote"]',
    'terraform_data.keyed["back\\\\slash"]',
    "AWS_S3_bucket.this",
    "aws_s3_bucket.This",
    "data.aws_s3_bucket.this",
    "module.x.data.t.n",
    "module.x",
    "terraform_data.this\n",
    "terraform_data.this\r",
    "terraform_data.this\x00",
    " terraform_data.this",
    "terraform_data.this ",
    "terraform_data.this.",
    "terraform_data..this",
    "module..terraform_data.this",
    "terraform_data.this[0",
    "terraform_data.this[0][1]",
    "terraform_data.this['k']",
    'terraform_data.this[""]',
    "terraform_d\u0430ta.this",  # Cyrillic a
    unicodedata.normalize("NFD", "terraform_data.thé"),
    "terraform_data.this\x1b[31m",
    "1abc.this",
    "terraform_data.this.extra",
    "module.a.module.b",
]
INDEX_MISSES = ["[00]", "[01]", "[+1]", "[-1]", "[1e3]", "[1.0]", "[ 1]", "[1234567890]", "[0x1]"]


@pytest.mark.parametrize("address", HITS)
def test_the_grammar_accepts(address: str) -> None:
    assert ADDRESS.validate_python(address) == address
    required = required_from_change(address, ["forget"], CODE, deposed=None)
    assert isinstance(required, RequiredApproval)


@pytest.mark.parametrize("address", MISSES + [f"terraform_data.this{i}" for i in INDEX_MISSES])
def test_the_grammar_rejects(address: str) -> None:
    with pytest.raises(ValidationError):
        ADDRESS.validate_python(address)
    finding = required_from_change(address, ["forget"], CODE, deposed=None)
    assert isinstance(finding, Finding) and finding.code == APPROVAL_ADDRESS


def test_a_number_and_a_key_are_two_addresses() -> None:
    number = required_from_change("terraform_data.keyed[1]", ["forget"], CODE, deposed=None)
    key = required_from_change('terraform_data.keyed["1"]', ["forget"], CODE, deposed=None)
    assert isinstance(number, RequiredApproval) and isinstance(key, RequiredApproval)
    assert number != key


def _of_length(length: int) -> str:
    base = "terraform_data.x"
    return base + "a" * (length - len(base))


def test_the_limit_of_length() -> None:
    longest = _of_length(MAX_ADDRESS)
    assert ADDRESS.validate_python(longest) == longest
    finding = required_from_change(_of_length(MAX_ADDRESS + 1), ["forget"], CODE, deposed=None)
    assert isinstance(finding, Finding) and finding.code == APPROVAL_ADDRESS


ACTIONS: list[tuple[list[Any], str]] = [
    (["create"], "create"),
    (["update"], "update"),
    (["delete"], "delete"),
    (["delete", "create"], "delete-create"),
    (["create", "delete"], "create-delete"),
    (["forget"], "forget"),
]
NOT_ACTIONS: list[Any] = [
    ["no-op"],
    ["read"],
    [],
    ["delete", "delete"],
    ["create", "forget"],
    ["forget", "create"],
    ["delete", "create", "delete"],
    ["create", "delete", "forget"],
    [1],
    [None],
    [["delete"]],
    ["Delete"],
    ["replace"],
    ["delete "],
    # S-2: a value of plan.json that is no list is no list of actions
    {"forget": 1},
    {"delete": 0, "create": 1},
    {"forget"},
    None,
    7,
]


@pytest.mark.parametrize(("actions", "action"), ACTIONS)
def test_the_table_of_actions(actions: list[Any], action: str) -> None:
    assert action_of(actions) == action
    assert action_of(tuple(actions)) == action
    required = required_from_change("terraform_data.x", actions, CODE, deposed=None)
    assert isinstance(required, RequiredApproval) and required.action == action


@pytest.mark.parametrize("actions", NOT_ACTIONS)
def test_any_other_list_is_no_action(actions: list[Any]) -> None:
    assert action_of(actions) is None
    finding = required_from_change("terraform_data.x", actions, CODE, deposed=None)
    assert isinstance(finding, Finding) and finding.code == APPROVAL_ACTION
    assert finding.location is not None and finding.location.address == "terraform_data.x"
    assert exit_code_for([finding]) == 2


def test_a_string_is_no_list_of_actions() -> None:
    assert action_of("forget") is None


def test_a_deposed_object_has_no_way_of_approval() -> None:
    """A6, W5: one approval never covers two objects under one address."""
    finding = required_from_change("terraform_data.x", ["delete"], CODE, deposed="00000001")
    assert isinstance(finding, Finding) and finding.code == APPROVAL_ACTION
    assert "deposed" in finding.message
    assert exit_code_for([finding]) == 2


def _fixture() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return data


def test_the_fixture_is_a_trimmed_fragment() -> None:
    """A7, W12: not a plan.json, only resource_changes of terraform_data, a header."""
    assert FIXTURE.name != "plan.json"
    raw = FIXTURE.read_bytes()
    assert raw.isascii() and b"\r" not in raw
    data = _fixture()
    assert "Not from the plan of a client" in data["note"]
    assert not {"prior_state", "planned_values", "configuration", "variables"} & set(data)
    for change in data["resource_changes"]:
        assert change["type"] == "terraform_data" and change["mode"] == "managed"
        assert set(change["change"]) == {"actions"}
    assert scan_text(raw.decode("ascii")) == []


def test_the_requirements_of_the_fixture() -> None:
    results: list[tuple[str, str]] = []
    for change in _fixture()["resource_changes"]:
        result = required_from_change(
            change["address"], change["change"]["actions"], CODE, deposed=change.get("deposed")
        )
        if isinstance(result, RequiredApproval):
            results.append((result.address, result.action))
        else:
            assert result.location is not None
            results.append((result.location.address or "", result.code))
    assert results == [
        ("terraform_data.this[0]", "create"),
        ('terraform_data.keyed["key-1"]', "create"),
        ('terraform_data.keyed["with space"]', APPROVAL_ADDRESS),
        ("module.assets.terraform_data.inner", "create"),
        ("terraform_data.old", "delete"),
        ("terraform_data.replaced", "delete-create"),
        ("terraform_data.replaced_first", "create-delete"),
        ("terraform_data.kept", "forget"),
        ("terraform_data.same", APPROVAL_ACTION),
        ("terraform_data.replaced_first", APPROVAL_ACTION),
    ]


HOSTILE = [
    "terraform_data.x\x1b[2J\x1b[31mred",
    "terraform_data.x\u202egnp.exe",
    "terraform_data." + "z" * 10_000,
    "terraform_data.\u017c\u00f3\u0142w",
    "",
]


@pytest.mark.parametrize("address", HOSTILE)
def test_a_hostile_address_is_cut_and_escaped(address: str) -> None:
    """W6: ASCII without control characters in the text and in --json; never the raw value."""
    finding = required_from_change(address, ["forget"], CODE, deposed=None)
    assert isinstance(finding, Finding) and finding.code == APPROVAL_ADDRESS
    assert finding.location is not None and finding.location.address is not None
    shown = finding.location.address
    assert shown.isascii() and all(" " <= char <= "~" for char in shown)
    assert len(shown) <= MAX_ADDRESS * 10
    if len(address) > MAX_ADDRESS:
        assert address not in shown and address[: MAX_ADDRESS + 1] not in shown
    text = render_findings([finding])
    assert text.isascii() and "\x1b" not in text and "\u202e" not in text
    result = CommandResult(findings=[finding])
    envelope = render_json(Envelope.from_result(ExitCode.BLOCKED, result))
    assert envelope.isascii() and "\x1b" not in envelope


def test_the_message_of_an_action_shows_only_known_values() -> None:
    finding = required_from_change(
        "terraform_data.x", ["delete", "\x1b[31mevil", 7], CODE, deposed=None
    )
    assert isinstance(finding, Finding)
    assert "evil" not in finding.message and "\x1b" not in finding.message
    assert "3 actions" in finding.message


@pytest.mark.parametrize(
    ("actions", "shown"),
    [
        ({"delete": 0, "create": 1}, "a value instead of a list of actions"),
        (None, "a value instead of a list of actions"),
        (["delete"] * 100_000, "100000 actions: delete, delete, delete, delete, delete, ..."),
        (["forget", "create"], "2 actions: forget, create)"),
    ],
    ids=["mapping", "none", "long", "short"],
)
def test_the_message_of_an_action_is_short(actions: Any, shown: str) -> None:
    """S-2: a value that is no list and a long list give a message of a bounded length."""
    finding = required_from_change("terraform_data.x", actions, CODE, deposed=None)
    assert isinstance(finding, Finding) and shown in finding.message
    assert len(finding.message) < 250


def _required(address: str, action: ResourceAction, *codes: str) -> RequiredApproval:
    return RequiredApproval(
        kind="resource-action", address=address, action=action, policy_codes=codes
    )


def test_requirements_are_sorted_and_merged() -> None:
    items = [
        _required("terraform_data.b", "forget", "POLICY-STATEFUL-001"),
        _required("terraform_data.a", "delete", "POLICY-STATEFUL-001"),
        _required("terraform_data.b", "forget", "POLICY-ALPHA-001"),
        _required("terraform_data.a", "create-delete", "POLICY-STATEFUL-001"),
        _required("terraform_data.b", "forget", "POLICY-STATEFUL-001"),
    ]
    expected = (
        _required("terraform_data.a", "create-delete", "POLICY-STATEFUL-001"),
        _required("terraform_data.a", "delete", "POLICY-STATEFUL-001"),
        _required("terraform_data.b", "forget", "POLICY-ALPHA-001", "POLICY-STATEFUL-001"),
    )
    assert requirements_of(items) == expected
    assert requirements_of(reversed(items)) == expected
    assert requirements_of([]) == ()


@pytest.mark.parametrize(
    "codes",
    [(), ("POLICY-B-001", "POLICY-A-001"), ("POLICY-A-001", "POLICY-A-001"), ("policy-a-001",)],
)
def test_the_codes_of_a_requirement(codes: tuple[str, ...]) -> None:
    with pytest.raises(ValidationError):
        _required("terraform_data.a", "forget", *codes)


def test_a_requirement_rejects_other_values() -> None:
    for changes in (
        {"kind": "plan-hash"},
        {"action": "replace"},
        {"address": "data.a.b"},
        {"extra": 1},
    ):
        fields: dict[str, Any] = {
            "kind": "resource-action",
            "address": "terraform_data.a",
            "action": "forget",
            "policy_codes": (CODE,),
        }
        with pytest.raises(ValidationError):
            RequiredApproval(**(fields | changes))
