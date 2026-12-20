"""Bytes of an entry and their strict reading (plan Z1.11.7a, D1-D3; conditions 1-3, 12)."""

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from approval_fakes import BUCKET, resource_document
from infra.domain.approval.document import document_hash, raw_document_hash
from infra.domain.approval.resource import MAX_ADDRESS
from infra.domain.log.codec import (
    GUARD_LOG,
    LOG_ENTRY,
    MAX_ENTRY_BYTES,
    EntryHeader,
    decode,
    encode,
    entry_hash,
    read_header,
)
from infra.domain.log.entry import ApprovalEntry, Entry, TransitionEntry
from infra.domain.results import Finding
from infra.domain.serialization import dumps_json
from log_fakes import BOOT, PROD, approval, chain_bytes, transition

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "log"


def _examples() -> dict[str, bytes]:
    stage = chain_bytes(
        [
            transition(),
            transition(
                from_="package-ready", to="applied", op=2, serial=7, policy_codes=("CKV-AWS-001",)
            ),
        ]
    )
    # The approval in the chain of the bootstrap stage, after two entries (condition 15).
    boot = chain_bytes(
        [
            transition(BOOT, from_="planned", to="package-ready"),
            transition(BOOT, from_="package-ready", to="applied", op=2),
            approval(op=3),
        ],
        queued=True,
    )
    # An approval of one change of a plan, without op_id, in a stage of an environment
    # (plan Z1.8.3b, D1).
    resource = chain_bytes([transition(), approval(PROD, op=3, document=resource_document())])
    return {
        "transition-1.json": stage[0],
        "transition-2.json": stage[1],
        "approval-3.json": boot[2],
        "bootstrap-1.json": boot[0],
        "approval-resource-action.json": resource[1],
    }


def test_golden_bytes() -> None:
    """A change in serialization (Python, Pydantic) shows here before a release (D1, risk 2)."""
    examples = _examples()
    if os.environ.get("INFRA_UPDATE_GOLDEN") == "1":
        for name, data in examples.items():
            (GOLDEN / name).write_bytes(data)
        pytest.fail("Log goldens rewritten; review the diff, then run without INFRA_UPDATE_GOLDEN.")
    assert {name: (GOLDEN / name).read_bytes() for name in examples} == examples


@pytest.mark.parametrize(
    "name",
    [
        "transition-1.json",
        "transition-2.json",
        "approval-3.json",
        "bootstrap-1.json",
        "approval-resource-action.json",
    ],
)
def test_golden_round_trip_with_every_field(name: str) -> None:
    data = (GOLDEN / name).read_bytes()
    entry = decode(data)
    assert isinstance(entry, TransitionEntry | ApprovalEntry)
    assert encode(entry) == data
    assert data.isascii() and data.count(b"\n") == 1 and data.endswith(b"\n")
    fields = {info.alias or field for field, info in type(entry).model_fields.items()}
    assert set(json.loads(data)) == fields  # null and false too (condition 1)


def test_header_and_hash() -> None:
    first, second = chain_bytes([transition(BOOT), approval()])
    header = read_header(second)
    assert header == EntryHeader("infra.log/v0", 2, entry_hash(first), "approval", BOOT)
    assert len(entry_hash(first)) == 64


def _code(data: bytes) -> str:
    result = decode(data)
    return result.code if isinstance(result, Finding) else "entry"


BASE = chain_bytes([transition(), transition(from_="package-ready", to="applied", op=2)])[1]
FIRST = chain_bytes([transition()])[0]

GUARDED: list[bytes] = [
    b"\xef\xbb\xbf" + BASE,  # BOM
    BASE[:-1] + b"\r\n",
    BASE + b"\n",
    BASE[:-1],
    BASE.replace(b'"tool_version":"0.1.0"', '"tool_version":"0.1.é"'.encode()),
    BASE.replace(b'"tool_version":"0.1.0"', b'"tool_version":"0.1.\\u00e9"'),
    BASE.replace(b'"to":"applied"', b'"to":"applied","to":"held"'),
    BASE.replace(b'"seq":2', b'"seq":NaN'),
    BASE.replace(b'"serial":null', b'"serial":1e999'),
    BASE.replace(b'"serial":null', b'"serial":' + b"1" * 4301),
    b"[" * 40_000 + b"\n",
    b"{" * 20_000 + b"\n",
    BASE.replace(b'"seq":2', b'"seq":2.0'),
    BASE.replace(b'"seq":2', b'"seq":true'),
    BASE.replace(b'"seq":2', b'"seq":"2"'),
    BASE.replace(b'"serial":null', b'"serial":1.0'),
    BASE[:-2] + b"," + b'"zz":"' + b"x" * MAX_ENTRY_BYTES + b'"}\n',
    BASE.replace(b'{"actor":', b'{ "actor":'),
    BASE.replace(b'"actor":{"account":"123456789012",', b'"actor":{').replace(
        b'"kind":"aws-role",', b'"kind":"aws-role","account":"123456789012",'
    ),
    BASE.replace(b'"from"', b'"from_"'),
    b"[]\n",
    b"not json\n",
    BASE.replace(b'"schema":"infra.log/v0"', b'"schema":"v0"'),
    BASE.replace(b'"kind":"transition"', b'"kind":"Transition"'),
    BASE.replace(b'"stage":"data"', b'"stage":"Data"'),
    # an unknown field together with another error is GUARD (condition 12)
    BASE.replace(b'"serial":null', b'"sexial":null'),
    BASE.replace(b'"serial":null', b'"serial":-1').replace(
        b'"queued":false', b'"queued":false,"r":1'
    ),
    BASE.replace(b'"queued":false', b'"queued":false, "r":1'),
    BASE.replace(b'"approvals":[]', b'"approvals":[],"zz":1'),  # keys out of order
    # every entry of v0 is canonical JSON, an unknown kind too (impl-rv Z1.11.7a r1, 3)
    BASE.replace(b'"kind":"transition"', b'"kind": "cost"'),
    BASE.replace(b'"kind":"transition"', b'"kind":"cost"').replace(
        b'"approvals":[]', b'"approvals":[],"zz":1'
    ),
    BASE.replace(b'"kind":"transition"', b'"kind":"cost"').replace(
        b'"tool_version":"0.1.0"',
        b'"tool_version":"0.1' + bytes([92]) + b'u0030"',  # JSON escape
    ),
]
UNREADABLE: list[bytes] = [
    BASE.replace(b'"schema":"infra.log/v0"', b'"schema":"infra.log/v1"'),
    BASE.replace(b'"kind":"transition"', b'"kind":"cost"'),
    BASE.replace(b'"queued":false', b'"queued":false,"r":1'),
    BASE.replace(b'"role_arn"', b'"region":"x","role_arn"'),  # nested unknown field
    # another schema is not checked for canonical JSON (impl-rv Z1.11.7a r1, 3)
    BASE.replace(b'"schema":"infra.log/v0"', b'"schema": "infra.log/v1"'),
]


@pytest.mark.parametrize("data", GUARDED, ids=range(len(GUARDED)))
def test_guard_cases(data: bytes) -> None:
    assert _code(data) == GUARD_LOG


@pytest.mark.parametrize("data", UNREADABLE, ids=range(len(UNREADABLE)))
def test_unreadable_cases(data: bytes) -> None:
    assert _code(data) == LOG_ENTRY
    assert isinstance(read_header(data), EntryHeader)  # the chain still reads it


@pytest.mark.parametrize("data", [BASE, FIRST])
def test_canonical_entries_decode(data: bytes) -> None:
    assert isinstance(decode(data), TransitionEntry)


def test_size_limit_is_checked_before_parsing() -> None:
    assert _code(b" " * MAX_ENTRY_BYTES + b"\n") == GUARD_LOG
    assert _code(b"{" + b" " * (MAX_ENTRY_BYTES - 3) + b"}\n") == GUARD_LOG  # parsed, not an entry
    finding = read_header(b"[" * (MAX_ENTRY_BYTES + 1))
    assert isinstance(finding, Finding) and "larger" in finding.message


def test_findings_carry_no_values() -> None:
    secret = b"AKIAIOSFODNN7EXAMPLE/x"
    finding = decode(BASE.replace(b'"tool_version":"0.1.0"', b'"tool_version":"' + secret + b'"'))
    assert isinstance(finding, Finding) and "AKIA" not in finding.model_dump_json()


def test_encode_rejects_bytes_that_break_the_rules() -> None:
    entry: Entry = TransitionEntry.model_validate_json(BASE)
    huge = entry.model_copy(
        update={"policy_codes": tuple(f"AA-BB-{n:03d}" for n in range(1000)) * 6}
    )
    with pytest.raises(ValueError, match="byte rules"):
        encode(huge)


# --- the approval document in the entry (plan Z1.8.3a, D2, condition 2) ---------------------

APPROVAL = (GOLDEN / "approval-3.json").read_bytes()


def _with_document(change: Callable[[dict[str, Any]], None], *, rehash: bool = True) -> bytes:
    """The golden approval with its document changed; ``document_hash`` of the raw changed
    object when ``rehash``, else the hash of the original document."""
    data = json.loads(APPROVAL)
    change(data["approval"]["document"])
    if rehash:
        data["approval"]["document_hash"] = raw_document_hash(data["approval"]["document"])
    return dumps_json(data, compact=True).encode("ascii")


def _set(**values: Any) -> Callable[[dict[str, Any]], None]:
    return lambda document: document.update(values)


def test_the_golden_approval_carries_its_document() -> None:
    entry = decode(APPROVAL)
    assert isinstance(entry, ApprovalEntry)
    assert entry.approval.document_hash == document_hash(entry.approval.document)
    assert (entry.approval.document.stage, entry.prev_hash is not None) == ("bootstrap", True)
    assert _with_document(_set(), rehash=True) == APPROVAL


@pytest.mark.parametrize(
    "change",
    [
        _set(client="beta"),
        _set(project="web"),
        _set(environment="prod", stage="bootstrap-prod"),
        _set(op_id="f" * 16),
        _set(stage="data"),
        _set(account="x"),
    ],
    ids=["client", "project", "stage", "op_id", "not-bootstrap", "bad-value"],
)
def test_a_document_that_does_not_fit_the_entry_is_guarded(
    change: Callable[[dict[str, Any]], None],
) -> None:
    assert _code(_with_document(change)) == GUARD_LOG


def test_the_preliminary_shape_is_guarded() -> None:
    """``{document_hash, method, proof_hash}`` of Z1.11.7a: a missing field, not a newer one."""
    data = json.loads(APPROVAL)
    del data["approval"]["document"]
    assert _code(dumps_json(data, compact=True).encode("ascii")) == GUARD_LOG


def test_a_wrong_document_hash_is_guarded() -> None:
    assert _code(_with_document(_set(spec_hash="f" * 64), rehash=False)) == GUARD_LOG
    data = APPROVAL.replace(b'"document_hash":"e', b'"document_hash":"f')
    assert _code(data) == GUARD_LOG


UNKNOWN_DOCUMENTS: dict[str, Callable[[dict[str, Any]], None]] = {
    "field": _set(zz=1),
    "kind": _set(kind="state-versions"),
    "schema": _set(schema="infra.approval/v1"),
    "kind-and-field": _set(kind="state-versions", versions=["a", "b"]),
}


@pytest.mark.parametrize("name", sorted(UNKNOWN_DOCUMENTS))
def test_an_unknown_document_is_unreadable_with_the_hash_of_the_raw_object(name: str) -> None:
    """Condition 2: LOG-ENTRY-001 only with document_hash of the raw object, else GUARD."""
    change = UNKNOWN_DOCUMENTS[name]
    data = _with_document(change)
    assert _code(data) == LOG_ENTRY
    assert isinstance(read_header(data), EntryHeader)
    assert _code(_with_document(change, rehash=False)) == GUARD_LOG

    def and_a_bad_op_id(document: dict[str, Any]) -> None:
        change(document)
        document["op_id"] = "x"

    # A known document with an unknown field and another error is GUARD; a document of an
    # unknown kind or schema is not read further, so its values give no GUARD.
    expected = GUARD_LOG if name == "field" else LOG_ENTRY
    assert _code(_with_document(and_a_bad_op_id)) == expected


def test_an_unknown_document_with_another_error_of_the_entry_is_guarded() -> None:
    for change in UNKNOWN_DOCUMENTS.values():
        data = _with_document(change).replace(b'"mfa":"not-applicable"', b'"mfa":"maybe"')
        assert _code(data) == GUARD_LOG
        data = _with_document(change).replace(b'"0.1.0"}', b'"0.1.0","zz":1}')
        assert _code(data) == LOG_ENTRY


@pytest.mark.parametrize(
    "change",
    [_set(kind="Cost"), _set(kind=None), _set(schema="v0"), _set(schema=None)],
    ids=["kind-pattern", "kind-null", "schema-pattern", "schema-null"],
)
def test_a_document_without_a_readable_kind_or_schema_is_guarded(
    change: Callable[[dict[str, Any]], None],
) -> None:
    assert _code(_with_document(change)) == GUARD_LOG


RESOURCE = (GOLDEN / "approval-resource-action.json").read_bytes()


def test_the_golden_resource_action_carries_its_document() -> None:
    entry = decode(RESOURCE)
    assert isinstance(entry, ApprovalEntry)
    document = entry.approval.document
    assert (document.kind, document.op_id, entry.op_id is not None) == (
        "resource-action",
        None,
        True,
    )
    assert entry.approval.document_hash == document_hash(resource_document())
    assert (entry.stage, getattr(document, "address", None)) == ("data", BUCKET)


@pytest.mark.parametrize(
    "values",
    [
        {"address": "data.aws_s3_bucket.this"},
        {"address": 'aws_s3_bucket.this["a b"]'},
        {"action": "replace"},
        {"op_id": "f" * 16},
        {"plan_hash": None},
        {"stage": "app"},
    ],
)
def test_a_resource_action_outside_the_format_is_guarded(values: dict[str, Any]) -> None:
    data = json.loads(RESOURCE)
    data["approval"]["document"].update(values)
    data["approval"]["document_hash"] = raw_document_hash(data["approval"]["document"])
    assert _code(dumps_json(data, compact=True).encode("ascii")) == GUARD_LOG


def test_an_entry_with_the_longest_address_fits() -> None:
    """W3: the limit of the address keeps an approval entry below MAX_ENTRY_BYTES."""
    longest = "terraform_data.x" + "a" * (MAX_ADDRESS - len("terraform_data.x"))
    [data] = chain_bytes([approval(PROD, document=resource_document(address=longest))])
    assert len(data) < MAX_ENTRY_BYTES
    assert isinstance(decode(data), ApprovalEntry)
