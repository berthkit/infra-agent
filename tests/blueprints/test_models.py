"""blueprint.yaml: the model, parse_blueprint and blueprint_problems (plan Z1.3.10e, D1, D5)."""

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any, get_args

import pytest
from pydantic import ValidationError

from blueprints.blueprint_data import (
    CATALOGS,
    DATA,
    blueprint,
    commands,
    data,
    readme,
    text,
    values,
    with_days,
    with_field,
)
from infra.adapters.blueprints import load_blueprints
from infra.domain.blueprints import Target, blueprint_problems, expand, parse_blueprint
from infra.domain.blueprints import problems as problems_module
from infra.domain.blueprints.models import Param, TemplateRef, build, node_at
from infra.domain.blueprints.params import domain_problem
from infra.domain.blueprints.problems import DELETES_DATA, MAX_FIELDS, times_named
from infra.domain.catalog.sizes import SIZES
from infra.domain.spec.platform import COMPONENT_TYPES, LEAVES


def test_the_packaged_data_parses_and_has_no_problems() -> None:
    assert DATA.metadata.name == "data"
    assert DATA.metadata.maturity == "beta"
    assert [p.name for p in DATA.parameters] == [
        "cloud",
        "region",
        "owner",
        "netStage",
        "dataStage",
        "dataClass",
        "cidr",
        "egress",
        "postgresVersion",
        "postgresSize",
        "postgresHighAvailability",
    ]
    assert blueprint_problems(DATA) == []


def test_the_nodes_of_a_template() -> None:
    postgres = DATA.stages[1].components[0]
    assert node_at(postgres, ("version",)) == Param(param="postgresVersion")
    ref = node_at(postgres, ("network",))
    assert isinstance(ref, TemplateRef)
    assert ref.ref.stage == Param(param="netStage")
    assert node_at(postgres, ("backup", "retentionDays")) == 7
    assert node_at(postgres, ("backup", "absent")) is None


def test_required_is_the_absence_of_default_not_a_default_of_null() -> None:
    value = data()
    value["parameters"][7]["default"] = None  # egress: default null
    del value["parameters"][6]["default"]  # cidr: required
    changed = blueprint(value)
    assert changed.parameters[7].required is False
    assert changed.parameters[7].default is None
    assert changed.parameters[6].required is True
    # cloud has no default (P3 of Z1.3.10c): the defaults of the fields are still checked
    # (test_each_problem_of_a_blueprint, cidr), with the region left to the client.
    assert [p.name for p in DATA.parameters if p.required] == [
        "cloud",
        "region",
        "owner",
        "dataClass",
    ]


def _set(path: tuple[Any, ...], new: object) -> Callable[[Any], None]:
    def edit(value: Any) -> None:
        node = value
        for step in path[:-1]:
            node = node[step]
        node[path[-1]] = new

    return edit


NET = ("stages", 0, "components", 0)
DB = ("stages", 1, "components", 0)


BROKEN = [
    _set(("extra",), 1),
    _set(("parameters", 0, "extra"), 1),
    _set(("stages", 0, "extra"), 1),
    _set(("metadata", "maturity"), "alpha"),
    _set(("parameters", 0, "kind"), "account"),
    _set(("parameters", 0, "name"), "Cloud"),
    _set((*NET, "cidr"), {"param": "cidr", "other": 1}),
    _set((*NET, "cidr"), 1.5),
    _set((*NET, "cidr"), ["10.0.0.0/20"]),
    _set((*DB, "network"), {"ref": {"param": "netStage"}}),
    _set((*DB, "network", "ref", "extra"), 1),
    _set(("stages", 0, "components"), []),
    lambda value: value["metadata"].pop("description"),
]


@pytest.mark.parametrize("edit", BROKEN, ids=[f"broken{i}" for i in range(len(BROKEN))])
def test_a_broken_model_is_a_value_error(edit: Callable[[Any], None]) -> None:
    value = data()
    edit(value)
    with pytest.raises(ValidationError):
        blueprint(value)


def test_a_repeated_key_and_broken_yaml_are_value_errors() -> None:
    with pytest.raises(ValueError, match="not valid YAML"):
        parse_blueprint(text().replace('kind: "Blueprint"', 'kind: "Blueprint"\nkind: "Blueprint"'))
    with pytest.raises(ValueError, match="not valid YAML"):
        parse_blueprint("a: [")


def _param(name: str, kind: str, **more: object) -> dict[str, object]:
    return {"name": name, "kind": kind, "description": "A test parameter.", **more}


def _add(parameter: dict[str, object]) -> Callable[[Any], None]:
    return lambda value: value["parameters"].append(parameter)


def _drop(index: int) -> Callable[[Any], None]:
    return lambda value: value["parameters"].pop(index)


def _both(*edits: Callable[[Any], None]) -> Callable[[Any], None]:
    def edit(value: Any) -> None:
        for one in edits:
            one(value)

    return edit


@pytest.mark.parametrize(
    ("edit", "problem"),
    [
        (_add(_param("cidr", "field", default="10.1.0.0/20")), "repeat: cidr"),
        (_drop(0), "one parameter cloud"),
        (_set(("parameters", 2, "name"), "team"), "one parameter owner"),
        (_set(("parameters", 1, "default"), "eu-west-1"), "region must have no default"),
        (_set((*NET, "egress"), {"param": "nope"}), "nope is not declared"),
        (_set(("stages", 1, "dependsOn"), [{"param": "cidr"}]), "cannot be used as dependsOn"),
        (_set(("stages", 1, "dataClass"), {"param": "region"}), "cannot be used as dataClass"),
        (_add(_param("spare", "field", default=1)), "spare is not used"),
        (
            _set(
                ("stages", 1, "components", 1, "versioning"), {"param": "postgresHighAvailability"}
            ),
            "postgresHighAvailability of the kind field needs one use",
        ),
        (_both(_drop(6), _add(_param("cidr", "field"))), "cidr of cidr needs a default"),
        (
            _both(
                _add(_param("extra", "stage", default="extra")),
                _set(("stages", 1, "dependsOn"), [{"param": "extra"}]),
            ),
            "extra must give the stage of exactly one template",
        ),
        (_set(("stages", 0, "dependsOn"), [{"param": "dataStage"}]), "dependsOn may point only"),
        (
            _set((*DB, "network", "ref", "stage"), {"param": "dataStage"}),
            "ref may point only to an earlier stage",
        ),
        (_set((*NET, "name"), {"param": "cidr"}), "cidr of the kind field cannot be used as name"),
        (_set((*NET, "name"), {"param": "netStage"}), "of the kind stage cannot be used as name"),
        (
            _both(
                _add(_param("core", "component", default="core")),
                _set((*NET, "name"), {"param": "core"}),
                _set((*DB, "name"), {"param": "core"}),
            ),
            "core must name exactly one component",
        ),
        (
            _both(
                _add(_param("core", "component", default="log")),
                _set((*NET, "name"), {"param": "core"}),
            ),
            "default of core is not valid",
        ),
        (_set(("parameters", 5, "default"), "internal"), "dataClass must have no default"),
        (
            _set(("metadata", "description"), "Kept 7 days; files 190 days."),
            "name lifecycle.noncurrentExpireAfterDays: 90 days",
        ),
        (
            _set(("stages", 1, "components", 1, "lifecycle", "expireAfterDays"), 9),
            "name lifecycle.expireAfterDays: 9 days",
        ),
        (  # the 7 days of the backups do not name the 7 days of the files
            _set(("stages", 1, "components", 1, "lifecycle", "noncurrentExpireAfterDays"), 7),
            "name lifecycle.noncurrentExpireAfterDays: 7 days",
        ),
        (_set((*NET, "type"), {"param": "cidr"}), "type is not a field"),
        (_set((*DB, "network"), {"param": "cidr"}), "network is not a field"),
        (_set(("parameters", 4, "default"), "net"), "netStage and dataStage share a default"),
        (_set(("parameters", 6, "default"), "10.0.0.1/20"), "default of cidr is not valid"),
        (_set(("parameters", 0, "default"), "gcp"), "default of cloud is not valid"),
        (_set(("parameters", 3, "default"), "bootstrap"), "default of netStage is not valid"),
        (_set((*DB, "storageGb"), "20"), "component 0 does not pass its model"),
        (_set((*NET, "type"), "queue"), "cidr is not a field"),
    ],
    ids=lambda value: value if isinstance(value, str) else "edit",
)
def test_each_problem_of_a_blueprint(edit: Callable[[Any], None], problem: str) -> None:
    value = data()
    edit(value)
    found = blueprint_problems(blueprint(value))
    assert any(problem in text for text in found), found


def test_the_fields_that_delete_data_are_assigned_for_every_type() -> None:
    """A new field of a component fails here until a human assigns it (ADR-026)."""
    assert {kind: set(fields) for kind, fields in DELETES_DATA.items()} == {
        kind: {leaf.key for leaf in leaves} for kind, leaves in LEAVES.items()
    }
    deleting = {(kind, key) for kind, keys in DELETES_DATA.items() for key in keys if keys[key]}
    nullable = set()
    for kind, leaves in LEAVES.items():
        for leaf in leaves:
            model, info = COMPONENT_TYPES[kind], None
            for name in leaf.names:
                info = model.model_fields[name]
                model = info.annotation  # type: ignore[assignment]
            if info is not None and type(None) in get_args(info.annotation):
                nullable.add((kind, leaf.key))
    assert set() < nullable <= deleting


def test_a_field_without_a_decision_about_data_is_a_problem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(problems_module, "DELETES_DATA", {**DELETES_DATA, "bucket": {}})
    assert "versioning of the type bucket has no decision about data" in blueprint_problems(DATA)


def test_only_the_exact_number_of_days_is_named() -> None:
    assert times_named(7, "Deleted after 7 days, backups after 7 days.") == 2
    for other in ("17 days", "1-7 days", "0.7 days", "1,7 days", "7 hours"):
        assert times_named(7, f"Deleted after {other}.") == 0, other


RETENTION = (0, "backup", "retentionDays")


@pytest.mark.parametrize(
    ("value", "problem"),
    [
        (with_days(), None),
        (with_field("days", *RETENTION), None),  # takes no null: the stand-in fits it too
        (with_field("days", *RETENTION, default=7), "days of backup.retentionDays can delete"),
        (
            with_field("days", 1, "lifecycle", "expireAfterDays", default=None),
            "days of lifecycle.expireAfterDays can delete data: no default",
        ),
    ],
    ids=["previous", "backups", "backups-default", "current-null"],
)
def test_a_parameter_that_can_delete_data_has_no_default(value: Any, problem: str | None) -> None:
    value["parameters"].pop(8)  # room for a fifth field: postgresVersion is fixed
    value["stages"][1]["components"][0]["version"] = "17"
    found = blueprint_problems(blueprint(value))
    assert [text for text in found if problem is None or problem not in text] == []
    assert bool(found) == (problem is not None)


def test_a_sixth_field_parameter_is_a_problem() -> None:
    assert sum(p.kind == "field" for p in DATA.parameters) == MAX_FIELDS
    found = blueprint_problems(blueprint(with_field("storage", 0, "storageGb", default=20)))
    assert found == ["more than 5 parameters of the kind field: make a new blueprint"]


def test_a_readme_names_the_description_the_parameters_and_what_is_deleted() -> None:
    for name, packaged in load_blueprints().items():
        page = readme(name)
        assert page.startswith(f"# Blueprint `{name}`\n\n{packaged.metadata.description}")
        table = page.partition("## Parameters")[2].splitlines()
        for p in packaged.parameters:
            (row,) = [x for x in table if x.startswith(f"| `{p.name}` |")]
            assert ("| \u2013 (required) |" in row) == p.required, row
        body = page.partition(packaged.metadata.description)[2]
        for component in (c for template in packaged.stages for c in template.components):
            for key, deletes in DELETES_DATA[str(component["type"])].items():
                node = node_at(component, tuple(key.split(".")))
                if deletes and isinstance(node, int):
                    assert times_named(node, body), (name, key)


def test_the_texts_warn_about_the_loss_of_data() -> None:
    """The warnings a person and the model read before they choose (ADR-026)."""
    for name, packaged in load_blueprints().items():
        components = [c for template in packaged.stages for c in template.components]
        if any(c.get("versioning") is False for c in components):
            assert packaged.metadata.description.startswith("Weaker protection of data"), name
        for p in packaged.parameters:
            if p.kind == "field" and domain_problem(packaged, p, None, "aws", CATALOGS) is None:
                assert (p.description or "").endswith("; null: never."), p.name
    for name in ("bucket", "bucket-scratch"):
        assert "personal data stay" in readme(name)
        assert "take the number of days from your retention rules" in readme(name)
        assert "or add `--project` and `--env`" in readme(name)
    assert "Files that are to stay belong in [bucket]" in readme("bucket-scratch")
    assert "Two of them delete data" in readme("data")
    codes = Path(__file__).resolve().parents[2] / "docs" / "codes.md"
    assert "to never delete by age, give `null`, not `0`" in codes.read_text(encoding="utf-8")


def test_no_readme_chooses_the_days_or_the_class_of_data_for_the_client() -> None:
    """A copied command must not take a number of days or a class nobody chose (ADR-026)."""
    for name, packaged in load_blueprints().items():
        assert not re.search(r"dataClass=(?!<internal-or-personal>)", readme(name)), name
        # A field without a default is one that deletes data (blueprint_problems).
        for days in (p.name for p in packaged.parameters if p.kind == "field" and p.required):
            assert not re.search(rf"{days}\W{{1,3}}\d", readme(name)), name
            assert len(commands(name)) == 2
            assert all(f" --set {days}=<days-or-null>" in x for x in commands(name)), name


def test_the_sizes_in_the_description_are_the_neutral_sizes() -> None:
    size = DATA.parameter("postgresSize")
    assert size is not None
    shown = re.findall(r"(\w+) \((\d+) vCPU, (?:at least )?(\d+) GB", size.description or "")
    assert shown == [(name, str(s.vcpu), str(s.memory_gb)) for name, s in SIZES.items()]


def test_the_readme_of_data_names_the_second_expansion() -> None:
    page = readme()
    second = page.partition("## Second expansion")[2]
    assert all(f"`{name}`" in second for name in ("netStage", "dataStage", "cidr"))
    assert "SPEC-NETWORK-001" in second


def test_only_no_field_is_a_problem_and_another_value_error_passes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """O6 (impl-rv Z1.3.10e r2): a bug in a domain is not reported as an unused parameter."""

    def broken(*_args: object) -> None:
        msg = "another bug"
        raise ValueError(msg)

    monkeypatch.setattr(problems_module, "domain_problem", broken)
    with pytest.raises(ValueError, match="another bug"):
        blueprint_problems(DATA)


def test_a_reference_without_a_stage_builds_and_passes_the_check() -> None:
    """O4: {ref: {component, output}} is a component of the same stage."""
    ref = TemplateRef.model_validate({"ref": {"component": "inner", "output": "privateNetwork"}})
    assert build(ref, {}) == {"ref": "component.inner.privateNetwork"}
    value = data()
    inner = {"type": "network", "name": "inner", "cidr": "10.1.0.0/20", "egress": "none"}
    value["stages"][1]["components"].append(inner)
    value["stages"][1]["components"][0]["network"] = ref.model_dump()
    target = Target(client="acme", project="shop", environment="dev")
    expansion = expand(blueprint(value), values(), target, CATALOGS, tool_version="0.1.0")
    assert b'ref: "component.inner.privateNetwork"' in expansion.stages[1].content
