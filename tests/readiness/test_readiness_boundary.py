"""The report and the catalogue: no import, and the same words (plan Z2.7b.2a, D2, W3, W4)."""

import ast
import shutil
from pathlib import Path
from typing import Any, Literal, get_args

import grimp
import pytest
from pydantic import TypeAdapter
from test_readiness_check import data, findings, written

import infra.domain.catalog
import infra.domain.spec
from infra.adapters.catalog import load_catalogs
from infra.cli.main import main
from infra.domain.catalog import models as catalog
from infra.domain.catalog.sizes import SIZES
from infra.domain.readiness import values as v
from infra.domain.readiness.models import (
    AspectEffect,
    DataClass,
    Meta,
    Profile,
    ProtectionEffect,
    Switch,
    SwitchOption,
)
from infra.domain.spec.components import COMPONENT_MODELS
from infra.domain.spec.models import DataClass as SpecDataClass


def words(annotation: Any) -> set[str]:
    assert annotation is not None and get_args(annotation)
    return set(get_args(annotation))


PRICES = (
    "domain.pricing.scaleway",
    "ports.price_list",
    "adapters.scaleway.price_list",
    "adapters.price_list",
    "app.readiness_price",
)


def test_the_report_never_reaches_the_catalogue() -> None:
    graph = grimp.build_graph("infra", cache_dir=None)
    ours = ("domain.readiness", "app.readiness_render", "adapters.report", *PRICES)
    for name in (*ours, "adapters.fs.readiness_files"):
        assert graph.find_modules_directly_imported_by(f"infra.{name}") or name == ours[0]
        for other in ("domain.catalog", "adapters.catalog", "domain.spec.platform"):
            assert f"infra.{other}" in graph.modules
            chain = {"importer": f"infra.{name}", "imported": f"infra.{other}"}
            assert not graph.chain_exists(**chain, as_packages=True), chain


def test_the_command_works_without_a_catalogue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object) -> None:
        raise AssertionError("the report read the catalogue")

    monkeypatch.setattr("infra.cli.main.load_catalogs", broken)
    monkeypatch.setattr("infra.adapters.catalog.catalog_dir", broken)
    load_catalogs.cache_clear()
    source = tmp_path / "readiness.yaml"
    shutil.copy(Path(__file__).parents[1] / "fixtures/readiness/synthetic.yaml", source)
    assert main(["readiness", "render", str(source)]) == 0


def test_outside_is_a_word_of_the_report_only() -> None:
    def constants(package: Any) -> set[object]:
        files = sorted(Path(package.__file__).parent.rglob("*.py"))
        trees = [ast.parse(file.read_text(encoding="utf-8")) for file in files]
        return {n.value for t in trees for n in ast.walk(t) if isinstance(n, ast.Constant)}

    assert "outside" in constants(infra.domain.readiness)
    assert "outside" not in constants(infra.domain.catalog) | constants(infra.domain.spec)


def test_every_source_of_the_catalogues_fits_the_report() -> None:
    sources = [pair for c in load_catalogs().values() for pair in c.sources.items()]
    assert len(sources) > 30
    for name, source in sources:
        assert TypeAdapter(v.Id).validate_python(name) == name
        assert TypeAdapter(v.Ref).validate_python(source.ref) == source.ref
        assert TypeAdapter(v.Text).validate_python(source.title) == source.title


# The words that both sides have today. Parameters, their states, priorities and aspects join
# this list with the catalogue that has them.
def test_the_words_shared_with_the_catalogue() -> None:
    assert words(Meta.model_fields["target"].annotation) <= set(catalog.PLATFORMS)
    fact, boundary = catalog.DifferenceFact.model_fields, catalog.DifferenceBoundary.model_fields
    kinds = words(fact["kind"].annotation) | words(boundary["kind"].annotation)
    assert words(v.DifferenceKind) == kinds
    assert words(v.SizeClass) == {*SIZES, "no_neutral_class"}
    assert words(DataClass.model_fields["value"].annotation) == words(SpecDataClass)
    fields = [m.model_fields["type"] for m in COMPONENT_MODELS if "type" in m.model_fields]
    types = {word for field in fields for word in get_args(field.annotation)}
    assert types and words(v.Component) == types | {"service"}
    setting, state = catalog.Switch.model_fields, catalog.SwitchOption.model_fields
    assert words(v.SwitchState) == words(state["state"].annotation)
    assert words(v.SwitchBasis) == words(get_args(state["basis"].annotation)[0])
    assert words(v.SwitchAspect) == words(catalog.SwitchAspect) != words(v.Aspect)
    # The fields of a setting too: the field aws of the catalogue is awsSources here.
    assert set(SwitchOption.model_fields) == set(state)
    assert set(Switch.model_fields) == {*setting} - {"aws"} | {"aws_sources", "origin"}


def test_the_settings_of_the_catalogue_fit_the_report() -> None:
    """All of them with one gap and no assessment, so no limit or known form stops a fact."""
    [found] = [one for one in load_catalogs().values() if one.switches]
    changed = data()
    changed["switches"] = {
        key: {
            **{"row": one.row, "group": one.group, "name": one.name, "origin": "catalog"},
            **{"appliesTo": [*one.applies_to], "aspects": [*one.aspects]},
            "awsSources": [*one.aws.sources],
            "options": {name: option.model_dump() for name, option in one.options.items()},
        }
        for key, one in found.switches.items()
        if "s3" in one.applies_to
    }
    names = list(changed["switches"])
    assert len(names) >= 40
    for key, source in found.sources.items():
        changed["sources"][key] = {**source.model_dump(mode="json", exclude_none=True)}
    unread = {"used": "unknown", "origin": "manual", "sources": []}
    changed["mapping"][0]["switches"]["rows"] = [{**unread, "switch": name} for name in names]
    changed["switchAssessments"] = []
    changed["gaps"][3]["switches"], changed["gaps"][5]["switches"] = names, []
    assert findings(written(changed)) == []


def test_the_words_of_a_profile_are_those_of_the_catalogue() -> None:
    assert set(Profile.model_fields) - {"origin", "claim"} == set(catalog.Profile.model_fields)
    assert words(v.ProfileAspect) == set(catalog.Profile.model_fields)
    for own, theirs, word in (
        (AspectEffect, catalog.AspectEffect, v.Effect),
        (ProtectionEffect, catalog.ProtectionEffect, v.ProtectionEffect),
    ):
        assert set(own.model_fields) == set(theirs.model_fields)
        assert words(theirs.model_fields["effect"].annotation) == words(word)


def test_the_conditions_and_profiles_of_the_catalogue_fit_the_report() -> None:
    """Every option with one of them, with made-up gaps and nothing read or assessed."""
    count = 0
    for found in load_catalogs().values():
        for service, equivalent in found.equivalents.items():
            for option in equivalent.options:
                chosen = [one for _, one in equivalent.recommended.items() if one]
                conditions = {
                    c for one in chosen if one.option == option.id for c in one.conditions
                }
                if option.profile is None:
                    assert not conditions
                    continue
                made = data()
                made["switchAssessments"] = []
                for gap in made["gaps"]:
                    gap["severity"], gap["consent"] = "redesign", None
                made["sources"] |= {
                    key: one.model_dump(mode="json", exclude_none=True)
                    for key, one in found.sources.items()
                }
                for key in option.differences:
                    made["differences"][key] = {
                        **{"kind": found.differences[key].kind, "text": "Made-up: a difference."},
                        "sources": ["made-up-page"],
                    }
                for number, name in ((3, "made-up-service"), (4, service)):
                    made["inventory"]["items"][number]["awsService"] = name
                unread = {"met": "unknown", "origin": "customer", "sources": []}
                profile = option.profile.model_dump(mode="json")
                made["mapping"][4] |= {
                    **{"option": option.id, "differences": [*option.differences]},
                    "conditions": [{**unread, "condition": key} for key in sorted(conditions)],
                    "profile": {**profile, "origin": "catalog", "claim": "assessment"},
                }
                made["gaps"][8]["conditions"] += sorted(conditions)
                assert findings(written(made)) == [], (service, option.id)
                count += 1
    assert count >= 4


def test_the_ratings_are_those_of_the_catalogue() -> None:
    option: Any = getattr(catalog, "EquivalentOption", None)
    if option is None:
        pytest.skip("the catalogue has no equivalents yet")
    assert words(v.Rating) == words(option.model_fields["value"].annotation)


def test_the_report_has_one_state_more_than_the_catalogue() -> None:
    assert len(v.PARAMETERS) == 7
    catalogue = Literal["same", "differs", "absent", "not-assessed"]
    assert words(v.ParameterState) - words(catalogue) == {"not-applicable"}
