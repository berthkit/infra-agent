"""generated/names.lock.yaml (plan Z1.3.6b, D1-D8, D12; criteria 1-3).

The golden file is read and compared as bytes, never as text and never written by a test
(review r1 of the plan, condition 13); files with CRLF or a BOM are built here, not kept in
the repository.
"""

from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from infra.cli.exit_codes import exit_code_for
from infra.domain.guard.aws_rules import PLAN_ROLE
from infra.domain.naming import (
    FIXED_ROLE_NAMES,
    HEADER,
    LOCK_FIXED_ROLE,
    LOCK_NOT_CANONICAL,
    LOCK_PATH,
    LOCK_PLACE,
    FrozenName,
    LockProblem,
    NamesLock,
    Placement,
    ResourceName,
    component_names,
    frozen_names,
    lock_finding,
    lock_place_problem,
    merged_lock,
    names_lock_bytes,
    read_names_lock,
)
from infra.domain.naming import lock as lock_module
from infra.domain.results import Finding
from infra.domain.yaml_input import MAX_BYTES
from naming.naming_data import ACCOUNT, AWS, FRANKFURT, TOKYO, logical

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "names_lock" / "bootstrap.names.lock.yaml"
SHOWN = "projects/shop/envs/project/stages/bootstrap/" + LOCK_PATH
OTHER_ACCOUNT = "210987654321"
STATE_BUCKET = f"acme-shop-project-state-{ACCOUNT}-eu-central-1-an"


def _item(name: str, namespace: str | None = None) -> dict[str, str | None]:
    return {"name": name, "namespace": namespace}


def _data(names: Mapping[str, Any], client: str = "acme", project: str = "shop") -> dict[str, Any]:
    return {
        "apiVersion": "infra/v0",
        "kind": "NamesLock",
        "metadata": {"client": client, "project": project},
        "names": names,
    }


def bootstrap_lock() -> NamesLock:
    """The lock of a stage bootstrap: the project level and two environments, a bucket of
    the account-regional namespace, a global bucket of old and keys (base names)."""
    return NamesLock.model_validate(
        _data(
            {
                "project": {
                    "state": {
                        "base": _item("acme-shop-project-state"),
                        "bucket": _item(STATE_BUCKET, "account-regional"),
                    },
                    "trail": {"bucket": _item("acme-shop-trail-logs", "global")},
                },
                "dev": {"state": {"base": _item("acme-shop-dev-state")}},
                "prod": {"state": {"base": _item("acme-shop-prod-state")}},
            }
        )
    )


def _lock(names: Mapping[str, Any], **metadata: str) -> NamesLock:
    return NamesLock.model_validate(_data(names, **metadata))


def _read(data: bytes) -> tuple[NamesLock | None, tuple[Finding, ...]]:
    return read_names_lock(data, SHOWN)


def _codes(found: tuple[Finding, ...]) -> list[str]:
    return [item.code for item in found]


# --- criterion 1: byte for byte -------------------------------------------------------------


def test_the_golden_file_reads_and_writes_back_byte_for_byte() -> None:
    golden = GOLDEN.read_bytes()
    lock, found = _read(golden)
    assert found == ()
    assert lock is not None and names_lock_bytes(lock) == golden


def test_a_model_writes_the_golden_bytes_and_reads_back_equal() -> None:
    lock = bootstrap_lock()
    written = names_lock_bytes(lock)
    assert written == GOLDEN.read_bytes()
    assert _read(written) == (lock, ())
    assert names_lock_bytes(lock) == written
    assert written.startswith("".join(f"{line}\n" for line in HEADER).encode("ascii"))
    assert b"\r" not in written and b"namespace: null\n" in written


# --- criterion 2: a frozen name wins ------------------------------------------------------------

_UPLOADS = logical("acme", "shop", "dev", "uploads")


def _frozen(lock: NamesLock, environment: str = "dev", component: str = "uploads") -> Any:
    return frozen_names(
        lock, client="acme", project="shop", environment=environment, component=component
    )


def test_a_frozen_name_wins_over_the_computed_one() -> None:
    """A global bucket from before the account-regional namespace and a base name other than
    the computed one keep their names; without the lock the names are computed."""
    lock = _lock(
        {
            "dev": {
                "uploads": {
                    "base": _item("acme-shop-uploads-old"),
                    "bucket": _item("acme-uploads-2019", "global"),
                }
            }
        }
    )
    frozen = _frozen(lock)
    names = component_names("bucket", _UPLOADS, FRANKFURT, AWS, frozen=frozen)
    assert isinstance(names, tuple)
    assert [(item.kind, item.name, item.namespace) for item in names] == [
        ("base", "acme-shop-uploads-old", None),
        ("bucket", "acme-uploads-2019", "global"),
    ]
    computed = component_names("bucket", _UPLOADS, FRANKFURT, AWS)
    assert isinstance(computed, tuple)
    assert {item.name for item in computed}.isdisjoint(item.name for item in names)


def test_a_kind_without_an_entry_is_computed() -> None:
    lock = _lock({"dev": {"uploads": {"bucket": _item("acme-shop-dev-uploads", "global")}}})
    names = component_names("bucket", _UPLOADS, FRANKFURT, AWS, frozen=_frozen(lock))
    computed = component_names("bucket", _UPLOADS, FRANKFURT, AWS)
    assert isinstance(names, tuple) and isinstance(computed, tuple)
    assert names[0] == computed[0] and names[1].name == "acme-shop-dev-uploads"
    assert _frozen(lock, component="other") == {}
    assert _frozen(lock, environment="prod") == {}


# --- criterion 3: a changed namespace or place is NAMES-LOCK-001 --------------------------------

_REGIONAL = f"acme-shop-dev-uploads-{ACCOUNT}-eu-central-1-an"
# Every value of the four cases that must not reach a message (condition 14).
_VALUES = (ACCOUNT, OTHER_ACCOUNT, "eu-central-1", "ap-northeast-1", "acme-shop", _REGIONAL)


def _bucket_lock(name: str, namespace: str | None) -> NamesLock:
    return _lock({"dev": {"uploads": {"bucket": _item(name, namespace)}}})


@pytest.mark.parametrize(
    ("name", "namespace", "placement"),
    [
        # A regional name marked global, a global one marked account-regional (research F3).
        (_REGIONAL, "global", FRANKFURT),
        ("acme-shop-dev-uploads", "account-regional", FRANKFURT),
        # spec.region and the environment's account changed under a frozen bucket.
        (_REGIONAL, "account-regional", TOKYO),
        (_REGIONAL, "account-regional", Placement("aws", OTHER_ACCOUNT, "eu-central-1")),
        # Review r1, condition 6: no namespace for a bucket of AWS.
        ("acme-shop-dev-uploads", None, FRANKFURT),
    ],
)
def test_a_name_out_of_its_place_is_blocked(
    name: str, namespace: str | None, placement: Placement
) -> None:
    named = component_names(
        "bucket", _UPLOADS, placement, AWS, frozen=_frozen(_bucket_lock(name, namespace))
    )
    assert isinstance(named, LockProblem) and named.code == LOCK_PLACE == "NAMES-LOCK-001"
    assert not any(value in named.message for value in _VALUES)
    found = lock_finding(named, SHOWN, entry=("dev", "uploads", "bucket"))
    assert (found.severity, found.source, found.code) == ("blocked", "names", "NAMES-LOCK-001")
    assert found.location is not None and found.location.field == "names.dev.uploads.bucket"


@pytest.mark.parametrize("kind", ["base", "role"])
def test_a_namespace_on_another_kind_is_blocked(kind: str) -> None:
    """Review r1, condition 6: a namespace on a name other than a bucket."""
    lock = _lock({"dev": {"net": {kind: _item("acme-shop-dev-net", "global")}}})
    frozen = _frozen(lock, component="net")
    named = component_names(
        "network", logical("acme", "shop", "dev", "net"), FRANKFURT, AWS, frozen=frozen
    )
    assert isinstance(named, LockProblem) and named.code == LOCK_PLACE


def test_a_name_in_its_place_passes() -> None:
    """The frozen name of the computed form in its own place is the computed name."""
    frozen = _frozen(_bucket_lock(_REGIONAL, "account-regional"))
    named = component_names("bucket", _UPLOADS, FRANKFURT, AWS, frozen=frozen)
    assert named == component_names("bucket", _UPLOADS, FRANKFURT, AWS)
    assert isinstance(named, tuple) and named[1].name == _REGIONAL


def _uploads_bytes(namespace: str) -> bytes:
    return names_lock_bytes(_bucket_lock(_REGIONAL, "account-regional")).replace(
        b'namespace: "account-regional"', namespace.encode()
    )


def test_a_namespace_edited_in_the_emitters_style_is_blocked_on_use() -> None:
    lock, found = _read(_uploads_bytes('namespace: "global"'))
    assert found == () and lock is not None
    named = component_names("bucket", _UPLOADS, FRANKFURT, AWS, frozen=_frozen(lock))
    assert isinstance(named, LockProblem) and named.code == LOCK_PLACE


def test_a_namespace_edited_in_another_style_is_not_canonical() -> None:
    lock, found = _read(_uploads_bytes("namespace: global"))
    assert lock is None and _codes(found) == [LOCK_NOT_CANONICAL]
    assert found[0].severity == "blocked"


def test_a_lock_of_another_client_or_project_gives_no_frozen_name() -> None:
    """Review r1, condition 1: no public way from a foreign lock to a frozen name."""
    names = {"dev": {"uploads": {"bucket": _item(_REGIONAL, "account-regional")}}}
    for metadata in ({"client": "globex"}, {"project": "globex"}):
        lock = _lock(names, **metadata)
        problem = _frozen(lock)
        assert isinstance(problem, LockProblem) and problem.code == LOCK_PLACE
        assert "metadata" in problem.message and "globex" not in problem.message
        assert lock_place_problem(lock, "acme", "shop") == problem
        with pytest.raises(ValueError, match="another client or project"):
            merged_lock(lock, "acme", "shop", [])
    assert lock_place_problem(_lock(names), "acme", "shop") is None
    assert lock_finding(problem, SHOWN).location is not None


# --- the strict reader (D2, D5) ------------------------------------------------------------------

_GOOD = names_lock_bytes(_bucket_lock(_REGIONAL, "account-regional")).decode("utf-8")
_BODY = _GOOD.split("apiVersion", 1)[1]


def _text(body: str) -> bytes:
    return ("apiVersion" + body).encode("utf-8")


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (_text(_BODY.replace('client: "acme"', 'client: &a "acme"')), "INPUT-YAML-002"),
        (
            _text(
                _BODY.replace('project: "shop"', "project: *a").replace(
                    'client: "acme"', 'client: &a "acme"'
                )
            ),
            "INPUT-YAML-002",
        ),
        (_text(_BODY.replace('  client: "acme"\n', '  <<: {client: "acme"}\n')), "INPUT-YAML-002"),
        (_text(_BODY.replace('client: "acme"', 'client: !!binary "YWNtZQ=="')), "INPUT-YAML-002"),
        (_text(_BODY.replace('client: "acme"', 'client: !!str "acme"')), "INPUT-YAML-002"),
        (_text(_BODY) + b"---\n" + _text(_BODY), "INPUT-YAML-001"),
        (b"%YAML 1.2\n---\n" + _text(_BODY), "INPUT-YAML-002"),
        (
            _text(_BODY.replace('kind: "NamesLock"\n', 'kind: "NamesLock"\nkind: "NamesLock"\n')),
            "INPUT-YAML-001",
        ),
        (b"a: 1\x00\n", "INPUT-YAML-001"),
        (b"\xff\xfe", "INPUT-READ-001"),
        (b"#" * (MAX_BYTES + 1), "INPUT-READ-001"),
    ],
)
def test_constructs_and_unreadable_bytes_are_input_errors(data: bytes, code: str) -> None:
    lock, found = _read(data)
    assert lock is None and code in _codes(found)
    for item in found:
        assert (item.source, item.severity) == ("input", "error")
        assert item.message.endswith(lock_module.TOOL_FILE)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"# only a comment\n",
        b"null\n",
        b"- a\n- b\n",
        _text(_BODY.replace('  "dev":', "  1:")),
        _text(_BODY.replace('name: "' + _REGIONAL + '"', "name: 12")),
        _text(_BODY.replace('name: "' + _REGIONAL + '"', "name: {a: 1}")),
        _text(_BODY.replace('kind: "NamesLock"\n', "")),
        _text(_BODY.replace('kind: "NamesLock"\n', 'kind: "NamesLock"\nextra: "x"\n')),
        _text(_BODY.replace('"account-regional"', '"regional"')),
        _text(_BODY.replace(_REGIONAL, "acme-${var.x}")),
        _text(_BODY.replace('"uploads":\n      "bucket":', '"uploads": {}\n      "bucketx":')),
        _text(_BODY.split("names:")[0] + "names: {}\n"),
    ],
)
def test_a_wrong_document_is_a_schema_error_and_never_raises(data: bytes) -> None:
    """Review r1, condition 4: any bytes give findings, never an exception."""
    lock, found = _read(data)
    assert lock is None and found
    assert all(item.severity == "error" and item.code.startswith("INPUT-") for item in found)
    for item in found:
        expected = "names" if item.code == "INPUT-SCHEMA-001" else "input"
        assert item.source == expected and item.message.endswith(lock_module.TOOL_FILE)


@pytest.mark.parametrize("name", ["abc\n", "abc\r", "ąbc", "ab٣", "Abc", "a", "a" * 129])
def test_a_name_outside_the_alphabet_never_enters_the_model(name: str) -> None:
    """Review r1, condition 5: no final line break and nothing outside ASCII."""
    with pytest.raises(ValidationError):
        _bucket_lock(name, None)
    assert _bucket_lock("a" * 128, None).names["dev"]["uploads"]["bucket"].name == "a" * 128


def test_no_value_of_the_file_reaches_a_finding() -> None:
    """Review r1, condition 7: names, keys and comments of the file stay out of messages and
    locations of every finding."""
    marker = "qqmarker"
    good = _text(
        _BODY.replace('"dev"', f'"{marker}env"')
        .replace('"uploads"', f'"{marker}comp"')
        .replace(_REGIONAL, f"{marker}-name")
    )
    cases = [
        good.replace(b'"global"', b'"x"'),
        good.replace(b"namespace:", f"# {marker}\n        namespace:".encode()),
        good.replace(b'"account-regional"', f'"{marker}"'.encode()),
        good.replace(f"{marker}-name".encode(), f"{marker}-Name".encode()),
        good.replace(f"{marker}-name".encode(), b"infra-plan"),
        good.replace(b"namespace:", f"{marker}: 1\n        namespace:".encode()),
        good.replace(f'"{marker}env"'.encode(), f'"{marker}-Env"'.encode()),
        good.replace(b"\n", b"\r\n"),
        good + f"x: &{marker} 1\n".encode(),
    ]
    for data in cases:
        lock, found = _read(data)
        assert lock is None and found
        for item in found:
            assert item.location is not None
            assert marker not in item.message
            assert marker not in item.location.model_dump_json()


# --- the canonical check (D2, D3) ----------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        _GOOD.encode().replace(b"names:\n", b"names:  # a comment\n"),
        _GOOD.encode()
        .replace(b'kind: "NamesLock"\nmetadata:', b"metadata:")
        .replace(b"names:", b'kind: "NamesLock"\nnames:'),
        _GOOD.encode().replace(b'"dev":', b"dev:"),
        _GOOD.encode()
        .replace(b"  client:", b"    client:")
        .replace(b"  project:", b"    project:"),
        _GOOD.encode().replace(b'"acme"', b"'acme'"),
        _GOOD.encode().rstrip(b"\n"),
        _GOOD.encode() + b"\n",
        _GOOD.encode().replace(HEADER[0].encode(), b"# another header"),
    ],
)
def test_a_file_not_as_infra_writes_it_is_blocked(data: bytes) -> None:
    lock, found = _read(data)
    assert lock is None and _codes(found) == [LOCK_NOT_CANONICAL]
    assert found[0].source == "names" and found[0].severity == "blocked"
    assert "Restore generated/names.lock.yaml" in found[0].message


def test_a_byte_order_mark_and_crlf_have_their_own_messages() -> None:
    _, bom = _read(b"\xef\xbb\xbf" + _GOOD.encode())
    _, crlf = _read(_GOOD.encode().replace(b"\n", b"\r\n"))
    assert _codes(bom) == _codes(crlf) == [LOCK_NOT_CANONICAL]
    assert "byte order mark" in bom[0].message
    assert "* text=auto eol=lf" in crlf[0].message and ".gitattributes" in crlf[0].message
    assert _read(_GOOD.encode())[1] == ()


@pytest.mark.parametrize("error", [ValueError, TypeError, AssertionError])
def test_an_error_of_the_emitter_is_not_canonical(
    error: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review r1, condition 4: an error of the emitter never leaves the read."""

    def fail(lock: NamesLock) -> bytes:
        raise error("x")

    monkeypatch.setattr(lock_module, "names_lock_bytes", fail)
    assert _codes(_read(_GOOD.encode())[1]) == [LOCK_NOT_CANONICAL]


# --- NAMES-LOCK-003 (D8) -------------------------------------------------------------------------


@pytest.mark.parametrize("role", sorted(FIXED_ROLE_NAMES))
@pytest.mark.parametrize("kind", ["base", "bucket", "database", "role"])
def test_a_fixed_name_of_a_role_is_blocked(role: str, kind: str) -> None:
    lock = _lock({"dev": {"uploads": {kind: _item(role)}, "net": {"base": _item("acme-net")}}})
    data = names_lock_bytes(lock)
    found_lock, found = _read(data)
    assert found_lock is None and _codes(found) == [LOCK_FIXED_ROLE]
    item = found[0]
    assert (item.source, item.severity) == ("names", "blocked")
    assert item.location is not None and item.location.line is not None
    line = data.decode().splitlines()[item.location.line - 1]
    assert line.strip() == f'name: "{role}"'
    assert role not in item.message and "uploads" not in item.location.model_dump_json()


def test_the_list_of_roles() -> None:
    assert PLAN_ROLE in FIXED_ROLE_NAMES
    assert {
        "infra-plan",
        "infra-log-writer",
        "infra-breakglass",
        "infra-migrate",
    } <= FIXED_ROLE_NAMES
    lock = _lock({"dev": {"uploads": {"role": _item("infra-planner")}}})
    assert _read(names_lock_bytes(lock)) == (lock, ())


# --- merging (D7) --------------------------------------------------------------------------------


def _named(name: str, kind: Any = "bucket", namespace: Any = "account-regional") -> ResourceName:
    return ResourceName(kind, name, False, namespace, ("aws", kind))


def test_a_new_lock_from_entries() -> None:
    lock = merged_lock(None, "acme", "shop", [("dev", "uploads", _named(_REGIONAL))])
    assert lock == _bucket_lock(_REGIONAL, "account-regional")
    assert _read(names_lock_bytes(lock)) == (lock, ())


def test_merging_keeps_every_entry() -> None:
    old = bootstrap_lock()
    entries = [
        ("dev", "uploads", _named(_REGIONAL)),
        ("dev", "state", _named("acme-shop-dev-state-x", "role", None)),
        ("project", "state", _named("acme-shop-project-state", "base", None)),  # the same
    ]
    lock = merged_lock(old, "acme", "shop", entries)
    for env, components in old.names.items():
        for comp, kinds in components.items():
            for kind, item in kinds.items():
                assert lock.names[env][comp][kind] == item
    assert lock.names["dev"]["uploads"]["bucket"].name == _REGIONAL
    assert lock.names["dev"]["state"]["role"].name == "acme-shop-dev-state-x"
    assert _read(names_lock_bytes(lock)) == (lock, ())
    assert merged_lock(lock, "acme", "shop", []) == lock


@pytest.mark.parametrize(
    "entry",
    [
        ("project", "state", _named("acme-shop-project-state-2", "base", None)),
        ("project", "state", _named(STATE_BUCKET, "bucket", "global")),
        ("dev", "uploads", _named("infra-plan", "role", None)),
        ("dev", "uploads", _named("Acme-uploads", "base", None)),
        ("dev", "Uploads", _named("acme-uploads", "base", None)),
    ],
)
def test_a_merge_that_would_change_or_break_the_lock_is_a_bug(
    entry: tuple[str, str, ResourceName],
) -> None:
    with pytest.raises(ValueError) as caught:
        merged_lock(bootstrap_lock(), "acme", "shop", [entry])
    assert caught.value.__cause__ is None and "acme" not in str(caught.value)


def test_no_lock_and_no_entries_is_a_bug() -> None:
    with pytest.raises(ValueError, match="at least one name"):
        merged_lock(None, "acme", "shop", [])


def test_a_finding_of_an_entry_must_name_identifiers() -> None:
    problem = LockProblem(LOCK_PLACE, "x")
    with pytest.raises(ValueError, match="identifiers"):
        lock_finding(problem, SHOWN, entry=("dev", "Uploads", "bucket"))
    found = lock_finding(problem, SHOWN, entry=("project", "state", "base"))
    assert found.location is not None and found.location.field == "names.project.state.base"
    assert FrozenName("base", "x", None).kind == "base"


# --- scenarios of evals (row Z1.12.3; the unit test of each path) ---------------------------------


def test_eval_scenario_lock_out_of_place() -> None:
    """A changed namespace of a bucket and a changed region of the stage give NAMES-LOCK-001
    (exit code 2), and the name is not recomputed."""
    edited, _ = _read(_uploads_bytes('namespace: "global"'))
    assert edited is not None
    regional = _frozen(_bucket_lock(_REGIONAL, "account-regional"))
    for frozen, placement in ((_frozen(edited), FRANKFURT), (regional, TOKYO)):
        named = component_names("bucket", _UPLOADS, placement, AWS, frozen=frozen)
        assert isinstance(named, LockProblem)
        found = lock_finding(named, SHOWN, entry=("dev", "uploads", "bucket"))
        assert exit_code_for([found]) == 2 and found.code == "NAMES-LOCK-001"


def test_eval_scenario_lock_not_as_infra_writes_it() -> None:
    for data in (
        _GOOD.encode().replace(b"names:\n", b"names:  # a comment\n"),
        _GOOD.encode().replace(b"\n", b"\r\n"),
    ):
        lock, found = _read(data)
        assert lock is None and _codes(found) == ["NAMES-LOCK-002"]
        assert exit_code_for(found) == 2


def test_eval_scenario_lock_with_a_role_of_infra() -> None:
    lock, found = _read(
        names_lock_bytes(_lock({"dev": {"uploads": {"role": _item("infra-plan")}}}))
    )
    assert lock is None and _codes(found) == ["NAMES-LOCK-003"]
    assert exit_code_for(found) == 2


def test_eval_scenario_lock_with_an_alias() -> None:
    lock, found = _read(
        _text(
            _BODY.replace('project: "shop"', "project: *a").replace(
                'client: "acme"', 'client: &a "acme"'
            )
        )
    )
    assert lock is None and "INPUT-YAML-002" in _codes(found)
    assert exit_code_for(found) == 1
