"""The strict reader of plan.json on documents built here (plan Z1.8.1, D1-D5, D11, D13;
review r1, C1-C9 and C16; review r2, C17 and C18).

Every block has a hit and a miss: ``plan()`` is a plan the reader accepts, and each case
changes one thing in it.
"""

import hashlib
import json
import random
import time
from typing import Any

import pytest

from infra.domain.approval.resource import _shown as approval_shown
from infra.domain.plan import MAX_DEPTH, MAX_PLAN_BYTES, PlanChanges, read_plan
from infra.domain.plan.reader import _KEYS, _TOKEN
from infra.domain.results import Finding

VERSION = "1.13.12"
MARK = "s3cr3t-value"
NINE = [
    ["no-op"],
    ["create"],
    ["update"],
    ["delete"],
    ["delete", "create"],
    ["create", "delete"],
    ["forget"],
    ["forget", "create"],
]


def entry(address: str = "terraform_data.a", actions: Any = ("create",), **fields: Any) -> Any:
    found: dict[str, Any] = {
        "address": address,
        "mode": "managed",
        "type": "terraform_data",
        "name": "a",
        "provider_name": "terraform.io/builtin/terraform",
        "change": {"actions": list(actions), "before": None, "after": {"input": MARK}},
    }
    return found | fields


def plan(*entries: Any, **fields: Any) -> dict[str, Any]:
    found: dict[str, Any] = {
        "format_version": "1.2",
        "terraform_version": VERSION,
        "planned_values": {},
        "prior_state": {"values": {"secret": MARK}},
        "errored": False,
    }
    if entries:
        found["resource_changes"] = list(entries)
    return {k: v for k, v in (found | fields).items() if v is not DROP}


DROP = object()


def read(document: Any) -> PlanChanges | Finding:
    return read_plan(json.dumps(document).encode(), tofu_version=VERSION)


def blocked(result: PlanChanges | Finding, code: str) -> Finding:
    assert isinstance(result, Finding), result
    assert (result.severity, result.code) == ("blocked", code), result
    text = result.model_dump_json() + repr(result) + str(result)
    assert MARK not in text and "\x1b" not in text, text
    return result


def accepted(result: PlanChanges | Finding) -> PlanChanges:
    assert isinstance(result, PlanChanges), result
    result.model_dump_json()  # C1: whatever is accepted serializes
    assert MARK not in result.model_dump_json() + repr(result)
    return result


# --- what the reader accepts ---------------------------------------------------------------


def test_a_plan_without_changes_has_zero_changes() -> None:
    """D11, mutation 8: no resource_changes and no prior_state is a plan without changes."""
    for document in (plan(prior_state=DROP), plan(resource_changes=[])):
        found = accepted(read(document))
        assert found.changes == () and found.counts.model_dump() == dict.fromkeys(
            found.counts.model_dump(), 0
        )


def test_every_list_of_the_table_and_what_a_change_carries() -> None:
    entries = [entry(f"terraform_data.n{i}", actions) for i, actions in enumerate(NINE)]
    remote_state = {"mode": "data", "type": "terraform_remote_state", "name": "r"}
    entries += [
        entry("data.terraform_remote_state.r", ["read"], **remote_state),
        entry("terraform_data.n0", ["delete"], deposed="00000001"),  # C5: next to the current
        entry("terraform_data.moved", ["no-op"], previous_address="terraform_data.old"),
        entry("module.a.module.b.terraform_data.c", module_address="module.a.module.b"),
    ]
    entries[0]["change"]["importing"] = {"id": "imported-id"}
    entries[1] |= {"action_reason": "replace_because_tainted", "index": 0}
    found = accepted(read(plan(*entries, variables={"x": {"value": MARK}}, timestamp="now")))
    assert found.counts.model_dump() == {
        **dict.fromkeys(("create", "update", "delete_create", "create_delete"), 1),
        **dict.fromkeys(("forget", "forget_create", "read", "imports"), 1),
        "no_op": 2,
        "create": 2,
        "delete": 2,
    }
    by_key = {change.key(): change for change in found.changes}
    assert [change.key() for change in found.changes] == sorted(by_key)
    assert by_key[("terraform_data.n0", "")].importing is True
    assert by_key[("terraform_data.n0", "00000001")].action == "delete"
    assert by_key[("terraform_data.moved", "")].previous_address == "terraform_data.old"
    assert by_key[("module.a.module.b.terraform_data.c", "")].module_address == "module.a.module.b"
    assert by_key[("terraform_data.n1", "")].action_reason == "replace_because_tainted"
    remote = by_key[("data.terraform_remote_state.r", "")]
    # Fable review D1: the values of the fields the policies select by, not only the counts.
    assert (remote.mode, remote.type, remote.name, remote.provider_name) == (
        "data",
        "terraform_remote_state",
        "r",
        "terraform.io/builtin/terraform",
    )


def test_the_digest_is_of_the_bytes_as_given() -> None:
    """C7: no strip and no normalisation, before decoding."""
    for raw in (json.dumps(plan()).encode() + b"  \n\n", json.dumps(plan()).encode()):
        assert accepted(read_plan(raw, tofu_version=VERSION)).source_sha256 == (
            hashlib.sha256(raw).hexdigest()
        )


# --- PLAN-FORMAT-002, PLAN-TOFU-001: the gate of the format (D3, D5; C18) -----------------


@pytest.mark.parametrize("value", ["1.1", "1.3", "1.2 ", 1.2, [], {}, None, True, DROP, MARK])
def test_another_format_version_blocks(value: Any) -> None:
    blocked(read(plan(format_version=value)), "PLAN-FORMAT-002")
    # Security D3: the version is checked before the keys, so a newer format says so.
    blocked(read(plan(format_version=value, newer_key=1)), "PLAN-FORMAT-002")
    # Fable review D3: a plan of a later tofu has both; the format is checked first.
    blocked(read(plan(format_version=value, terraform_version="1.14.0")), "PLAN-FORMAT-002")


@pytest.mark.parametrize(
    "value",
    ["1.13.8", "1.13.120", "1.13.12 ", " 1.13.12", "1.13", [], {MARK: 1}, None, True, DROP, MARK],
)
def test_another_version_of_tofu_blocks(value: Any) -> None:
    """D3, mutation 4: equal, not a prefix and not after strip."""
    blocked(read(plan(terraform_version=value)), "PLAN-TOFU-001")


@pytest.mark.parametrize("version", ["", "1.13", "v1.13.12", "1.13.12\n", "1.13.12 ", None, 1])
def test_a_version_of_the_lock_out_of_form_is_a_bug(version: Any) -> None:
    """C16: the caller gives the version of tools.lock.yaml; anything else is a bug."""
    with pytest.raises(ValueError, match="tofu_version"):
        read_plan(json.dumps(plan()).encode(), tofu_version=version)


# --- PLAN-FORMAT-001: the document (C4, D11) ----------------------------------------------

DOCUMENT_REFUSED: dict[str, dict[str, Any]] = {
    "errored": {"errored": True},  # mutation 9
    "errored as text": {"errored": "false"},
    "errored as a number": {"errored": 0},
    "no errored": {"errored": DROP},
    "no planned_values": {"planned_values": DROP},
    "planned_values as a list": {"planned_values": []},
    "resource_changes null": {"resource_changes": None},
    "resource_changes as an object": {"resource_changes": {}},
    "an unknown key": {"deferred_changes": []},  # mutation 18
    "an unknown key with a mark": {f"\x1b[31m{MARK}": 1},
}


@pytest.mark.parametrize("name", sorted(DOCUMENT_REFUSED))
def test_a_document_that_is_no_plan_blocks(name: str) -> None:
    found = blocked(read(plan(**DOCUMENT_REFUSED[name])), "PLAN-FORMAT-001")
    assert found.location is None or "\\" not in (found.location.field or "")


def edited(edit: dict[str, Any]) -> Any:
    """``entry()`` with ``edit``: a key set, dropped (``DROP``), or merged into ``change``."""
    item = entry()
    for key, value in edit.items():
        if value is DROP:
            del item[key]
        elif key == "change":
            item["change"] |= value
        else:
            item[key] = value
    return item


# C4 and C8: one change of a valid entry, each refused; the miss is entry() itself.
ENTRY_REFUSED: dict[str, dict[str, Any]] = {
    "deposed as a number": {"deposed": 1},
    "deposed of 9 digits": {"deposed": "000000001"},
    "deposed in capitals": {"deposed": "0000000A"},
    "actions as text": {"change": {"actions": "delete"}},
    "an action not text": {"change": {"actions": [1]}},
    "importing as text": {"change": {"importing": "x"}},
    "importing with an unknown key": {"change": {"importing": {"id": "x", "other": 1}}},
    "an unknown key in change": {"change": {"after_value": 1}},
    "an unknown key in the entry": {"after": 1},  # mutation 18
    "no change": {"change": DROP},
    "no address": {"address": DROP},
    "no provider_name": {"provider_name": DROP},
    "a mode as a number": {"mode": 1},
    "a type with a space": {"type": "terraform data"},
    "a type with a mark of the terminal": {"type": f"x\x1b{MARK}"},
    "a name with a dot": {"name": "a.b"},
    "a name with a leading digit": {"name": "1a"},
    "a reason in capitals": {"action_reason": "Replace_by_request"},
    "a reason of 65 letters": {"action_reason": "a" * 65},
    "a provider with a space": {"provider_name": "terraform.io/builtin terraform"},
    "a provider of 257 characters": {"provider_name": "p" * 257},
    "an address of 1025 characters": {"address": "terraform_data." + "a" * 1010},
    "an empty address": {"address": ""},
    "an address with a new line": {"address": "terraform_data.a\nb"},
    "a module address with an escape": {"module_address": "module.a\x1b[0m"},
    "a previous address of 1025": {"previous_address": "terraform_data." + "a" * 1010},
    "an index as true": {"index": True},
}


@pytest.mark.parametrize("name", sorted(ENTRY_REFUSED))
def test_an_entry_out_of_form_blocks(name: str) -> None:
    found = blocked(read(plan(edited(ENTRY_REFUSED[name]))), "PLAN-FORMAT-001")
    assert found.location is not None and (found.location.field or "").startswith(
        "resource_changes[0]"
    )


ENTRY_ACCEPTED: dict[str, dict[str, Any]] = {
    "deposed": {"deposed": "0000000a"},
    "a type with capitals and a hyphen": {"type": "Terraform-data_1"},
    "a reason of 64 letters": {"action_reason": "a" * 64},
    "a provider of 256 characters": {"provider_name": "p" * 256},
    "an address of 1024 characters": {"address": "terraform_data." + "a" * 1009},
    "an address with letters beyond ASCII": {"address": 'terraform_data.k["zażółć 😀"]'},
    "an index as text": {"index": "a.b"},
    "importing without id": {"change": {"importing": {}}},
    "generated config": {"change": {"generated_config": "resource {}", "importing": {"id": "x"}}},
}


@pytest.mark.parametrize("name", sorted(ENTRY_ACCEPTED))
def test_an_entry_in_form_passes(name: str) -> None:
    accepted(read(plan(edited(ENTRY_ACCEPTED[name]))))


# Every key OpenTofu v1.13.12 writes (internal/command/jsonplan/plan.go and resource.go, read
# 2026-12-21); a bump of tofu changes this list together with the models (Fable review D2).
PLAN_KEYS = ["format_version", "terraform_version", "variables", "planned_values"]
PLAN_KEYS += ["resource_drift", "resource_changes", "output_changes", "prior_state"]
PLAN_KEYS += ["configuration", "relevant_attributes", "checks", "timestamp", "errored"]
ENTRY_KEYS = ["address", "previous_address", "module_address", "mode", "type", "name"]
ENTRY_KEYS += ["index", "provider_name", "deposed", "change", "action_reason"]
CHANGE_KEYS = ["actions", "before", "after", "after_unknown", "before_sensitive"]
CHANGE_KEYS += ["after_sensitive", "replace_paths", "importing", "generated_config"]
CHANGE_KEYS += ["before_identity", "after_identity"]
IMPORTING_KEYS = ["id", "identity"]


def test_a_plan_with_every_key_of_tofu_passes() -> None:
    importing = {"importing": dict.fromkeys(IMPORTING_KEYS), "actions": ["create"]}
    item = dict.fromkeys(ENTRY_KEYS) | entry(change=dict.fromkeys(CHANGE_KEYS) | importing)
    accepted(read(dict.fromkeys(PLAN_KEYS) | plan(item)))
    assert {*PLAN_KEYS, *ENTRY_KEYS, *CHANGE_KEYS, *IMPORTING_KEYS} == _KEYS


def test_a_repeated_address_and_deposed_key_blocks() -> None:
    """C5, mutation 16: the pair, not the address alone."""
    deposed = entry(deposed="00000001", actions=["delete"])
    accepted(read(plan(entry(), deposed)))
    found = blocked(read(plan(entry(), deposed, entry())), "PLAN-FORMAT-001")
    assert found.location is not None and found.location.address == "terraform_data.a"
    blocked(read(plan(entry(), deposed, dict(deposed))), "PLAN-FORMAT-001")


# --- PLAN-ACTION-001: the tables of actions and modes (D1; C9, C17) -------------------------


@pytest.mark.parametrize("actions", [["open"], [], ["delete", "delete"], ["Create"], [MARK]])
def test_a_list_outside_the_table_blocks(actions: list[str]) -> None:
    """Mutation 2: never a counter "other"."""
    blocked(read(plan(entry(actions=actions))), "PLAN-ACTION-001")


@pytest.mark.parametrize("mode", ["ephemeral", "Managed", "", MARK])
@pytest.mark.parametrize("actions", [*NINE, ["read"]])
def test_a_mode_outside_the_table_blocks_with_every_list(mode: str, actions: list[str]) -> None:
    """C17, mutation 26."""
    blocked(read(plan(entry(actions=actions, mode=mode))), "PLAN-ACTION-001")


@pytest.mark.parametrize("actions", NINE)
def test_a_data_source_that_does_not_read_blocks(actions: list[str]) -> None:
    """Mutations 10 and 17: data only with read, managed never with read."""
    blocked(read(plan(entry(actions=actions, mode="data"))), "PLAN-ACTION-001")
    accepted(read(plan(entry(actions=actions))))
    blocked(read(plan(entry(actions=["read"]))), "PLAN-ACTION-001")


@pytest.mark.parametrize(
    "address", ["terraform_data.a", '\x1b[31mx["\u202e"]', "\x07" * 600, "a\u2028b", ""]
)
def test_the_address_of_a_finding_is_escaped_like_approvals(address: str) -> None:
    """D10: the address of an entry with an unknown list, as approvals would show it; an
    address out of form blocks as such, with the same escaped address."""
    result = read(plan(entry(address, actions=["open"])))
    code = "PLAN-ACTION-001" if address == "terraform_data.a" else "PLAN-FORMAT-001"
    found = blocked(result, code)
    assert found.location is not None and found.location.address == approval_shown(address)


# --- bytes, JSON and limits (C1-C3, D13) ----------------------------------------------------

VALID = json.dumps(plan()).encode()


@pytest.mark.parametrize(
    "raw",
    [
        b"\xef\xbb\xbf" + VALID,  # a byte order mark
        VALID.decode().encode("utf-16"),
        VALID.decode().encode("utf-16-le"),
        VALID.decode().encode("utf-32"),
        VALID[:-1] + b"\xff}",  # not UTF-8
        VALID.replace(b'"errored"', b'"\\ud800errored"'),  # a lone surrogate in a key
        VALID.replace(b'"1.13.12"', b'"1.13.12", "timestamp": "\\udc00"'),  # in a value
        VALID.replace(b'"errored": false', b'"errored": false, "errored": false'),  # mutation 5
        VALID.replace(b'"planned_values": {}', b'"planned_values": {"a": NaN}'),
        VALID.replace(b'"planned_values": {}', b'"planned_values": {"a": Infinity}'),
        VALID.replace(b'"planned_values": {}', b'"planned_values": {"a": 1e400}'),
        VALID.replace(b'"planned_values": {}', b'"planned_values": {"a": ' + b"9" * 5000 + b"}"),
        b"",
        b"null",
        b"[]",
        b'"plan"',
        b"[" * 100_000 + b"]" * 100_000,
        b'{"a": ' + b"[" * 100_000,
        VALID[:-1],
    ],
)
def test_bytes_that_are_no_strict_json_block(raw: bytes) -> None:
    """C1, C2, mutation 20: never an exception, never a different reading than Go's."""
    blocked(read_plan(raw, tofu_version=VERSION), "PLAN-FORMAT-001")


def test_a_surrogate_pair_is_one_character() -> None:
    raw = VALID.replace(b'"planned_values": {}', b'"planned_values": {"a": "\\ud83d\\ude00"}')
    accepted(read_plan(raw, tofu_version=VERSION))


def test_random_bytes_never_raise() -> None:
    """C2: seeded, so a failure repeats."""
    generator = random.Random(181)  # noqa: S311 - a repeatable sample, no secret
    for _ in range(300):
        raw = bytes(generator.randrange(256) for _ in range(generator.randrange(64)))
        cut = VALID[: generator.randrange(len(VALID))]
        for sample in (raw, cut, cut + raw):
            assert isinstance(read_plan(sample, tofu_version=VERSION), Finding)


def _nested(levels: int) -> bytes:
    """A plan whose deepest value is ``levels`` levels deep, the document itself the first."""
    inner = "[" * (levels - 2) + "]" * (levels - 2)
    return VALID.replace(b'"planned_values": {}', f'"planned_values": {{"a": {inner}}}'.encode())


def test_the_limit_of_depth() -> None:
    """C3, mutation 22: checked before parsing, on every platform alike."""
    assert MAX_DEPTH == 128
    accepted(read_plan(_nested(MAX_DEPTH), tofu_version=VERSION))
    blocked(read_plan(_nested(MAX_DEPTH + 1), tofu_version=VERSION), "PLAN-FORMAT-001")
    # Brackets in a text do not count, an escaped quote does not end it.
    text = '"' + '\\"[' * (MAX_DEPTH + 5) + '"'
    raw = VALID.replace(b'"planned_values": {}', f'"planned_values": {{"a": {text}}}'.encode())
    accepted(read_plan(raw, tofu_version=VERSION))


@pytest.mark.parametrize("end", ["\\", "\\\n"])
def test_the_depth_scan_is_linear_on_a_hostile_text(end: str) -> None:
    """Review W2: escaped quotes in a text cut by the end after a lone backslash, also before
    a new line (review r2, D5 and R2-D2: without re.DOTALL the scan is quadratic again)."""
    raw = ("[" * MAX_DEPTH + '"' + '\\"' * 100_000 + end).encode()
    start = time.perf_counter()
    blocked(read_plan(raw, tofu_version=VERSION), "PLAN-FORMAT-001")
    assert time.perf_counter() - start < 2


def _value(generator: random.Random, depth: int) -> Any:
    kind = generator.randrange(4 if depth < 5 else 2)
    if kind == 0:
        return "".join(generator.choice('a"\\[]{}/é\n') for _ in range(generator.randrange(5)))
    if kind == 1:
        return generator.choice([1, -2.5, True, None])
    items = [_value(generator, depth + 1) for _ in range(generator.randrange(4))]
    return items if kind == 2 else {str(item): _value(generator, depth + 1) for item in items}


def _tokens(value: Any, ascii_only: bool) -> list[str]:
    if isinstance(value, str):
        return [json.dumps(value, ensure_ascii=ascii_only)]
    if isinstance(value, list):
        return ["[", *(t for item in value for t in _tokens(item, ascii_only)), "]"]
    if isinstance(value, dict):
        pairs = (t for key, item in value.items() for t in _tokens([key, item], ascii_only)[1:-1])
        return ["{", *pairs, "}"]
    return []


def test_the_depth_scan_takes_the_tokens_of_the_parser() -> None:
    """Review W2: on JSON the scan sees each text whole and the brackets outside texts."""
    generator = random.Random(1812)  # noqa: S311 - a repeatable sample, no secret
    for _ in range(300):
        value = _value(generator, 0)
        for ascii_only in (True, False):
            text = json.dumps(value, ensure_ascii=ascii_only)
            assert [m.group() for m in _TOKEN.finditer(text)] == _tokens(value, ascii_only)


def test_the_limit_of_size() -> None:
    """C3: the limit itself passes, one byte more blocks."""
    assert MAX_PLAN_BYTES == 32 * 1024 * 1024
    padded = VALID + b" " * (MAX_PLAN_BYTES - len(VALID))
    accepted(read_plan(padded, tofu_version=VERSION))
    blocked(read_plan(padded + b" ", tofu_version=VERSION), "PLAN-FORMAT-001")


def test_no_finding_holds_a_value_of_the_file() -> None:
    """C6, C18: the mark as a wrong value of each field and as a key with an escape."""
    cases = [
        plan(entry(mode=MARK)),
        plan(terraform_version=MARK),
        plan(terraform_version={MARK: 1}),
        plan(format_version=MARK),
        plan(entry(actions=[MARK])),
        plan(entry() | {f"\x1b{MARK}": 1}),
        plan(entry(type=MARK + " ")),
        plan(errored=MARK),
    ]
    for document in cases:
        result = read(document)
        assert isinstance(result, Finding)
        blocked(result, result.code)
