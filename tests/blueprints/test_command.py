"""The rules of ``infra blueprint expand`` without files (plan Z1.3.10c, D1, D3, D4, D9; R5).

Every text of ``--set`` here carries a marker: no message may repeat it (invariant 9).
"""

from typing import Any

import pytest

from blueprints.blueprint_data import CATALOGS, DATA, blueprint, values, with_days, with_field
from infra.domain.blueprints import Target, expand, moved_findings, resolve
from infra.domain.blueprints.command import (
    EXISTING,
    SET,
    STAGE_TAKEN,
    existing_failed,
    network_hint,
    parse_sets,
    stage_collisions,
    stage_taken,
    unknown_blueprint,
)
from infra.domain.blueprints.params import NEVER, PARAM_DOMAIN, PARAM_UNKNOWN
from infra.domain.context import ENV_REQUIRED, Context, environment_required
from infra.domain.results import Failed, Finding, Location
from infra.domain.spec.layout import StageEntry, StageListing

TARGET = Target(client="acme", project="shop", environment="dev")
STAGES = "projects/shop/envs/dev/stages"
KELVIN = chr(0x212A)  # casefold() gives "k"


def _failed(call: Any, *args: Any) -> list[Finding]:
    with pytest.raises(Failed) as caught:
        call(*args)
    return list(caught.value.findings)


def test_set_splits_at_the_first_equals_and_types_by_the_leaf() -> None:
    sets = ["owner=a=b", "postgresVersion=17", "postgresHighAvailability=true", "cidr=x"]
    assert parse_sets(DATA, sets) == {
        "owner": "a=b",
        "postgresVersion": "17",  # a text leaf: never a number (D1)
        "postgresHighAvailability": True,
        "cidr": "x",
    }


def _with_number() -> Any:
    """data with a parameter of an int leaf (storageGb): data itself has none (R5)."""
    return blueprint(with_field("storage", 0, "storageGb", default=20))


@pytest.mark.parametrize(("text", "number"), [("20", 20), ("0", 0), ("100", 100)])
def test_decimal_ascii_digits_are_a_number(text: str, number: int) -> None:
    assert parse_sets(_with_number(), [f"storage={text}"]) == {"storage": number}


@pytest.mark.parametrize(
    "text", ["07", "-1", "+7", "1_000", " 7", "7 ", chr(0x663), chr(0xFF11), "0x10", "20.0"]
)
def test_other_numbers_stay_text_and_the_domain_rejects_them(text: str) -> None:
    numbered = _with_number()
    assert parse_sets(numbered, [f"storage={text}"]) == {"storage": text}
    found = _failed(resolve, numbered, values(storage=text), CATALOGS)
    assert [(f.code, f.location and f.location.field) for f in found] == [
        (PARAM_DOMAIN, "parameters.storage")
    ]


def test_null_alone_is_never_for_a_number_that_takes_null() -> None:
    days = blueprint(with_days())
    assert parse_sets(days, ["days=null"]) == {"days": None}
    assert resolve(days, values(days=None), CATALOGS)["days"] is None
    numbered = _with_number()  # storageGb takes no null: an error, without the hint
    (found,) = _failed(
        resolve, numbered, values(**parse_sets(numbered, ["storage=null"])), CATALOGS
    )
    assert (found.code, NEVER in found.message) == (PARAM_DOMAIN, False)


@pytest.mark.parametrize("text", ["0", "never", "Null", "NULL", "~", "-1", "36501"])
def test_another_word_for_never_is_an_error_with_the_hint(text: str) -> None:
    days = blueprint(with_days())
    (found,) = _failed(resolve, days, values(**parse_sets(days, [f"days={text}"])), CATALOGS)
    assert (found.code, found.location) == (PARAM_DOMAIN, Location(field="parameters.days"))
    assert found.message.endswith(NEVER)


def test_null_for_another_kind_stays_text() -> None:
    names = ("postgresHighAvailability", "postgresVersion", "egress", "cidr", "dataClass")
    parsed = parse_sets(DATA, [f"{name}=null" for name in names])
    assert set(parsed.values()) == {"null"}
    found = _failed(resolve, DATA, values(**parsed), CATALOGS)
    assert [f.code for f in found] == [PARAM_DOMAIN] * len(names)
    # A stage named null is what it was before: an identifier like any other.
    stage = parse_sets(DATA, ["dataStage=null"])
    assert resolve(DATA, values(**stage), CATALOGS)["dataStage"] == "null"


@pytest.mark.parametrize("text", ["True", "TRUE", "1", "yes"])
def test_only_true_and_false_are_a_bool(text: str) -> None:
    parsed = parse_sets(DATA, [f"postgresHighAvailability={text}"])
    assert parsed == {"postgresHighAvailability": text}
    found = _failed(resolve, DATA, values(**parsed), CATALOGS)
    assert [f.code for f in found] == [PARAM_DOMAIN]


@pytest.mark.parametrize(
    ("sets", "numbers"),
    [
        (["MARKER"], [1]),
        (["=MARKER"], [1]),
        (["owner=MARKER", "egressMARKER="], [2]),
        (["owner=MARKER1", "region=x", "owner=MARKER2"], [3]),
        (["MARKER", "=MARKER", "owner="], [1, 2, 3]),
    ],
)
def test_a_bad_set_names_its_number_and_never_its_text(sets: list[str], numbers: list[int]) -> None:
    found = _failed(parse_sets, DATA, sets)
    assert [f.code for f in found] == [SET] * len(numbers)
    assert all(f.location == Location(field="--set") for f in found)
    assert [f.message.split()[3] for f in found] == [str(n) for n in numbers]
    assert not any("MARKER" in f.message for f in found)


def test_an_unknown_name_passes_the_parse_and_the_domain_hides_it() -> None:
    parsed = parse_sets(DATA, ["nameMARKER=1"])
    assert parsed == {"nameMARKER": "1"}
    found = _failed(resolve, DATA, values(**parsed), CATALOGS)
    assert [f.code for f in found] == [PARAM_UNKNOWN]
    assert "MARKER" not in found[0].message


def test_an_unknown_blueprint_names_the_package_only() -> None:
    (found,) = unknown_blueprint(["data"]).findings
    assert found.code == "BLUEPRINT-NAME-001"
    assert found.location == Location(field="NAME")
    assert found.message.endswith("use one of data.")


EXPANSION = expand(DATA, values(netStage="kit"), TARGET, CATALOGS, tool_version="0.1.0")


def _listing(*entries: tuple[str, bool, bool]) -> StageListing:
    return StageListing(tuple(StageEntry(*entry) for entry in entries))


@pytest.mark.parametrize(
    ("entry", "existing"),
    [
        (("data", True, True), True),
        (("Data", True, True), True),
        (("DATA", True, False), False),
        (("data", False, False), False),
    ],
    ids=["stage", "case", "no-spec", "file"],
)
def test_an_entry_of_the_name_of_a_new_stage_collides(
    entry: tuple[str, bool, bool], existing: bool
) -> None:
    (found,) = stage_collisions(DATA, EXPANSION, _listing(("data2", True, True), entry))
    assert found.code == STAGE_TAKEN
    assert found.location == Location(path=f"{STAGES}/{entry[0]}", field="parameters.dataStage")
    assert ("already exists" in found.message) is existing


def test_the_kelvin_sign_folds_to_k_and_collides() -> None:
    (found,) = stage_collisions(DATA, EXPANSION, _listing((KELVIN + "it", True, True)))
    assert found.location == Location(path=f"{STAGES}/{KELVIN}it", field="parameters.netStage")


def test_other_entries_do_not_collide() -> None:
    listing = _listing(("data2", True, True), ("bootstrap", True, True), ("net", False, False))
    assert stage_collisions(DATA, EXPANSION, listing) == []


def test_a_name_that_is_not_canonical_gets_no_path() -> None:
    found = stage_taken("parameters.dataStage", f"{STAGES}/da ta.", existing=False)
    assert found.location == Location(field="parameters.dataStage")


def test_the_stages_for_the_validation() -> None:
    listing = _listing(
        ("bootstrap-dev", True, True),
        ("data", True, True),
        ("empty", True, False),
        ("file", False, False),
        ("net", True, True),
    )
    assert listing.stages() == ("data", "net")


def test_findings_of_the_expansion_move_and_others_keep_their_path() -> None:
    path = EXPANSION.stages[0].path
    ours = Finding(
        source="spec",
        severity="error",
        code="SPEC-NAME-001",
        message="x",
        location=Location(path=path, line=3, column=1, field="spec.components[0].name"),
    )
    theirs = ours.model_copy(update={"location": Location(path=f"{STAGES}/net/spec.yaml")})
    moved, kept = moved_findings([ours, theirs], EXPANSION)
    assert moved.location == Location(field="stages.kit.spec.components[0].name")
    assert kept == theirs


def test_the_existing_stages_finding_is_info_without_a_location() -> None:
    found = existing_failed()
    assert (found.code, found.severity, found.location) == (EXISTING, "info", None)
    assert "unrelated" not in found.message


@pytest.mark.parametrize(
    ("project", "environment", "missing"),
    [("shop", "dev", False), ("shop", None, True), (None, None, True)],
)
def test_the_command_needs_an_environment(
    project: str | None, environment: str | None, missing: bool
) -> None:
    context = Context("acme", project, environment, None, None)
    found = environment_required(context)
    assert (found is not None) is missing
    if found is not None:
        assert (found.code, found.location) == (ENV_REQUIRED, Location(field="environment"))


def _rule(code: str) -> Finding:
    where = Location(path=f"{STAGES}/net/spec.yaml", field="spec.components[0].cidr")
    return Finding(source="spec", severity="error", code=code, message="m", location=where)


@pytest.mark.parametrize(
    ("codes", "hint"),
    [
        (["SPEC-NETWORK-001"], True),
        (["SPEC-NETWORK-001", "SPEC-NAME-001"], False),
        (["SPEC-NAME-001"], False),
        (["SPEC-DEPENDS-002"], False),
    ],
)
def test_the_network_hint_only_without_a_name_collision(codes: list[str], hint: bool) -> None:
    """D12: a new block helps only when no name of a resource collides."""
    found = network_hint(DATA, [_rule(code) for code in codes])
    assert (found is not None) == hint
    if found is not None:
        assert (found.code, found.severity) == ("BLUEPRINT-NETWORK-001", "info")
        assert found.location == Location(field="parameters.cidr")
