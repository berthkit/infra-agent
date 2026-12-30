"""docs/formats/readiness.md against the model: fields, words and repositories."""

import re
from pathlib import Path
from typing import get_args, get_origin

from infra.domain.readiness import analysis as a
from infra.domain.readiness import analysis_rules, rules, switches
from infra.domain.readiness import models as m
from infra.domain.readiness import values as v

PAGE = Path(__file__).parents[2] / "docs" / "formats" / "readiness.md"
TEXT = PAGE.read_text(encoding="utf-8")
CODE = re.compile(r"`([A-Za-z]+)`")
# The table under each heading holds the fields of these models.
TABLES: dict[str, list[type[m.Model]]] = {
    "The file": [m.Readiness],
    "`meta`": [m.Meta],
    "`scope`": [m.Scope],
    "`inventory`": [m.Inventory],
    "Resource": [m.Item],
    "`mapping`": [m.Mapping],
    "`gaps`": [m.Gap],
    "`dataAndState`": [m.DataAndState],
    "`cost`": [m.Cost],
    "`exitPlan`": [m.ExitPlan],
    "`testPlan`": [m.TestCase],
    "`evidence`": [m.Evidence],
    "`limitations` and `attestation`": [m.Limitations, m.Attestation],
    "`analysis`": [a.Analysis],
}
SUPPORT: list[type[m.Model]] = [m.ModuleSupport, m.PlannedSupport, m.OutsideSupport]


def names(model: type[m.Model]) -> frozenset[str]:
    return frozenset(info.alias or name for name, info in model.model_fields.items())


def rows(heading: str) -> list[list[str]]:
    [section] = [s for s in re.split(r"^#+ ", TEXT, flags=re.M) if s.startswith(heading + "\n")]
    lines = [line for line in section.splitlines() if line.startswith("| ")]
    return [line.strip("| ").split(" | ") for line in lines[2:]]


def models(base: type[m.Model] = m.Model) -> set[type[m.Model]]:
    """Every model with a place in the file: not a base, whose name starts with "_"."""
    children: list[type[m.Model]] = base.__subclasses__()
    own = {child for child in children if not child.__name__.startswith("_")}
    return own.union(*map(models, children))


def test_the_tables_are_the_models() -> None:
    for heading, expected in TABLES.items():
        listed = [name for row in rows(heading) for name in CODE.findall(row[0])]
        assert len(listed) == len(set(listed)), heading
        assert set(listed) == {name for model in expected for name in names(model)}, heading
    for model in SUPPORT:
        for status in get_args(model.model_fields["status"].annotation):
            [row] = [row for row in rows("Support by infra") if row[0] == f"`{status}`"]
            assert {"status", *CODE.findall(row[1])} == names(model), status
    assert "no component and no milestone for this target" in row[2]  # the last one: outside


def test_every_other_model_is_an_object_in_the_text() -> None:
    objects = {
        frozenset(part.split(":")[0].strip() for part in body.split(","))
        for body in re.findall(r"\{([^{}]+)\}", TEXT)
    }
    others = models() - {model for found in TABLES.values() for model in found} - {*SUPPORT}
    assert objects == {names(model) for model in others}


def test_the_words_are_the_words_of_the_code() -> None:
    listed = {row[0].strip("*"): re.findall(r"`([^`]+)`", row[1]) for row in rows("Words")}
    for name, words in listed.items():
        assert words == list(get_args(getattr(v, name))), name
    assert set(re.findall(r"(?<!\*)\*([A-Z][A-Za-z]+)\*", TEXT)) == set(listed)


def test_every_rule_is_on_both_pages() -> None:
    code = re.compile(r"READINESS-[A-Z]+-\d{3}")
    names = [*vars(rules).values(), *vars(switches).values()]
    known = {x for x in names if isinstance(x, str) and code.fullmatch(x)}
    assert len(known) == 11
    assert {row[0].strip("`") for row in rows("Rules between the sections")} == known
    of_analysis = {x for x in vars(analysis_rules).values() if isinstance(x, str) and code.match(x)}
    assert len(of_analysis - known) == 5
    assert {row[0].strip("`") for row in rows("Checks of the analysis")} == of_analysis
    index = (PAGE.parents[1] / "codes.md").read_text(encoding="utf-8")
    listed = set(re.findall(r"^\| `(READINESS-[^`]+)` \|", index, flags=re.M))
    others = {"READINESS-SECRET-001", "READINESS-SECRET-002", "READINESS-WRITE-001"}
    assert listed == known | of_analysis | others


def test_the_repositories_are_those_of_the_code() -> None:
    [line] = [line for line in TEXT.splitlines() if line.startswith("- `<owner>/<repository>@")]
    assert re.findall(r"`([a-z-]+/[a-z-]+)`", line) == sorted(v.REPOSITORIES)


def test_every_key_is_written_but_the_listed_ones() -> None:
    optional = {
        (model.__name__, name)
        for model in models()
        for name, info in model.model_fields.items()
        if not info.is_required()
    }
    attributes = {("Attributes", name) for name in m.Attributes.model_fields}
    assert optional == attributes | {("Mapping", "target_region"), ("Source", "via")}


def test_every_model_is_frozen_and_every_row_has_its_sort_key() -> None:
    for model in models():
        assert model.model_config.get("frozen") and model.model_config.get("strict")
        for info in model.model_fields.values():
            row = get_args(info.annotation)[0] if get_origin(info.annotation) is tuple else None
            if isinstance(row, type) and issubclass(row, m.Model):
                assert set(row.ORDER) <= set(row.model_fields), row.__name__
