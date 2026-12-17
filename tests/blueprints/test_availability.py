"""The availability of a blueprint per stage (plan Z1.3.10e, D3; criterion 2; conditions 3, 5,
10 and 11 and conditions 3 and 4 of the implementation)."""

import importlib
import traceback
from typing import Any

import pytest

from blueprints.blueprint_data import CATALOGS, DATA, blueprint, values
from blueprints.blueprint_data import data as blueprint_data
from catalog.catalog_data import catalog, postgres_fields
from catalog.catalog_data import data as catalog_data
from infra.domain.blueprints import Gap, Target, expand, gap_findings, gaps
from infra.domain.blueprints.availability import FIXED, PLATFORM_GAP
from infra.domain.blueprints.params import SPEC_VARIANTS
from infra.domain.catalog.models import Catalogs
from infra.domain.results import Failed
from infra.domain.spec.models import AwsStackSpec
from infra.domain.spec.platform import NO_CATALOG, region_message
from spec.eu_data import eu_catalogs

# The module, not the function the package exports under its name.
EXPAND_MODULE = importlib.import_module("infra.domain.blueprints.expand")
RELEASE = {"tool_version": "0.1.0"}


def _aws(edit: Any) -> Catalogs:
    value = catalog_data("aws")
    edit(value)
    return {"aws": catalog(value), "scaleway": CATALOGS["scaleway"]}


def _fields(found: tuple[Gap, ...]) -> list[tuple[str, str, str | None, str]]:
    return [(gap.stage, gap.field, gap.parameter, gap.code) for gap in found]


def test_the_defaults_of_data_are_available_on_aws() -> None:
    assert gaps(DATA, values(), CATALOGS) == ()
    assert gaps(DATA, values(dataClass="personal", region="eu-west-1"), CATALOGS) == ()


def test_scaleway_lacks_the_planned_components_with_the_milestones_of_its_catalogue() -> None:
    """The bucket has a module at Scaleway from Z1.3.4b; the network and postgres are
    planned for MD.6."""
    found = gaps(DATA, values(cloud="scaleway", region="fr-par"), CATALOGS)
    assert _fields(found) == [
        ("net", "spec.components[0].type", "cloud", "SPEC-CATALOG-001"),
        ("data", "spec.components[0].type", "cloud", "SPEC-CATALOG-001"),
    ]
    assert [(gap.component, gap.index) for gap in found] == [("main", 0), ("db", 0)]
    for gap in found:
        assert "(planned: MD.6)" in gap.message
    findings = gap_findings(found)
    assert [(f.code, f.severity, f.source) for f in findings] == [
        (PLATFORM_GAP, "error", "blueprint")
    ] * 2
    assert [f.location.model_dump(exclude_none=True) for f in findings if f.location] == [
        {"field": "stages.net.spec.components[0].type"},
        {"field": "stages.data.spec.components[0].type"},
    ]
    assert all(
        f.message == g.message + " Change the parameter cloud."
        for f, g in zip(findings, found, strict=True)
    )


def test_a_version_outside_the_catalogue_names_its_parameter() -> None:
    found = gaps(DATA, values(postgresVersion="14"), CATALOGS)
    assert _fields(found) == [
        ("data", "spec.components[0].version", "postgresVersion", "SPEC-CATALOG-003")
    ]
    assert 'use one of "15", "16", "17"' in found[0].message
    (finding,) = gap_findings(found)
    assert finding.location is not None
    assert finding.location.field == "stages.data.spec.components[0].version"
    assert finding.message.endswith("Change the parameter postgresVersion.")


def test_a_region_not_allowed_for_the_class_of_data() -> None:
    found = gaps(DATA, values(dataClass="personal", region="us-east-1"), CATALOGS)
    assert _fields(found) == [("data", "spec.region", "region", "SPEC-REGION-002")]
    assert found[0].message == region_message(CATALOGS["aws"], "personal")
    assert "eu-central-1" in found[0].message


def test_a_class_of_data_without_an_entry_allows_no_region() -> None:
    """Condition 10: the second branch of the message of SPEC-REGION-002."""
    catalogs = _aws(lambda value: value["regions"]["dataClasses"].pop("personal"))
    found = gaps(DATA, values(dataClass="personal"), catalogs)
    assert _fields(found) == [("data", "spec.region", "region", "SPEC-REGION-002")]
    assert "allows no region" in found[0].message


def test_a_fixed_value_outside_the_platform_has_no_parameter() -> None:
    catalogs = _aws(lambda value: postgres_fields(value)["storageGb"].update(min=25))
    found = gaps(DATA, values(), catalogs)
    assert _fields(found) == [("data", "spec.components[0].storageGb", None, "SPEC-CATALOG-003")]
    (finding,) = gap_findings(found)
    assert finding.message.endswith(" " + FIXED)


def test_a_platform_without_a_catalogue_is_a_gap_of_each_stage() -> None:
    found = gaps(DATA, values(region="nowhere-1"), {"scaleway": CATALOGS["scaleway"]})
    assert _fields(found) == [
        ("net", "spec.cloud", "cloud", "SPEC-CATALOG-001"),
        ("data", "spec.cloud", "cloud", "SPEC-CATALOG-001"),
    ]
    assert {gap.message for gap in found} == {NO_CATALOG}


def test_the_gaps_keep_the_order_of_stages_components_and_fields() -> None:
    """The order of the producer (Gap), not Finding.sort_key: spec.region would sort last."""
    catalogs = _aws(lambda value: postgres_fields(value)["storageGb"].update(min=25))
    given = values(dataClass="personal", region="us-east-1", postgresVersion="14")
    found = gaps(DATA, given, catalogs)
    assert [gap.field for gap in found] == [
        "spec.region",
        "spec.components[0].version",
        "spec.components[0].storageGb",
    ]
    assert gaps(DATA, given, catalogs) == found


def test_an_error_of_a_parameter_stops_before_the_gaps() -> None:
    """Condition 11: no field of a gap from a stage identifier outside its domain."""
    with pytest.raises(Failed) as caught:
        gaps(DATA, values(cloud="scaleway", region="fr-par", netStage="Bad Stage"), CATALOGS)
    assert [(f.code, f.location and f.location.field) for f in caught.value.findings] == [
        ("BLUEPRINT-PARAM-003", "parameters.netStage")
    ]


def test_custom_stage_identifiers_reach_the_field_of_a_finding() -> None:
    found = gaps(DATA, values(cloud="scaleway", region="pl-waw", netStage="on"), CATALOGS)
    assert next(f.location.field for f in gap_findings(found) if f.location) == (
        "stages.on.spec.components[0].type"
    )


def test_a_component_outside_its_model_is_an_error_of_infra_without_the_value() -> None:
    """Condition 7 of the plan (review of the implementation r1, note 3): build_component in
    gaps gives a ValueError with a fixed text, no cause and no value of the blueprint."""
    value = blueprint_data()
    value["stages"][1]["components"][0]["storageGb"] = "leak4242"
    with pytest.raises(ValueError) as caught:
        gaps(blueprint(value), values(), CATALOGS)
    assert str(caught.value) == "a component of the blueprint does not pass its model"
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__
    shown = "".join(traceback.format_exception(caught.value))
    assert "leak" not in shown
    assert "4242" not in shown


def test_a_platform_with_modules_expands_to_its_variant_of_spec() -> None:
    """Plan Z1.2.8c, D6 (review r1, condition 10): gaps come from the catalogue alone, none
    on a trial catalogue of the EU provider with modules for every type; the files are the
    variant scaleway of spec, the same bytes in two runs."""
    catalogs = eu_catalogs()
    given = values(cloud="scaleway", region="fr-par")
    assert gaps(DATA, given, catalogs) == ()
    target = Target(client="acme", project="shop", environment="eu")
    first, second = (
        [(s.path, s.content) for s in expand(DATA, given, target, catalogs, **RELEASE).stages]
        for _ in range(2)
    )
    assert first == second
    assert first
    for path, content in first:
        assert b'\n  cloud: "scaleway"\n  region: "fr-par"\n' in content, path
        assert b'"aws"' not in content, path


def test_a_platform_without_a_variant_of_spec_is_a_bug(monkeypatch: pytest.MonkeyPatch) -> None:
    """D6: a platform of the catalogue without a variant of spec stays an error of infra;
    the union of spec is untouched, only the expansion's view of it."""
    monkeypatch.setattr(EXPAND_MODULE, "SPEC_VARIANTS", {"aws": AwsStackSpec})
    target = Target(client="acme", project="shop", environment="eu")
    given = values(cloud="scaleway", region="fr-par")
    with pytest.raises(ValueError, match="no variant of spec"):
        expand(DATA, given, target, eu_catalogs(), **RELEASE)
    assert "scaleway" in SPEC_VARIANTS
