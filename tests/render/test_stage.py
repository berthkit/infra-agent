"""A stage as calls of modules: the block, the structure without values, the order and the
table of mappings (plan Z1.5.2a, T2, T3, T5, T7, T8)."""

import re

import pytest

from infra.adapters.catalog import load_catalogs
from infra.cli.exit_codes import exit_code_for
from infra.domain.catalog.models import PLATFORMS, ModuleSupport
from infra.domain.render import StageMapping, stage_mapping
from infra.domain.render.mapping.stage import MAPPINGS
from infra.domain.results import Blocked
from infra.domain.serialization import dumps_json
from infra.domain.spec.components import Bucket
from infra.domain.spec.platform import COMPONENT_TYPES
from render.render_data import (
    ACCOUNT,
    OTHER,
    OTHER_REGION,
    PATH,
    REGION,
    Checked,
    bucket,
    checked,
    other_stage,
    stage,
    stage_text,
)
from spec.eu_data import eu_stage, eu_tenancy, shown
from spec.spec_repo import DATA_SHOWN, DATA_TEXT, tenancy
from spec.test_environment import network, postgres

NAME = f"acme-shop-dev-assets-{ACCOUNT}-{REGION}-an"


def inputs_json(found: StageMapping) -> str:
    return dumps_json({name: dict(values) for name, values in found.inputs.items()})


def blocked_at(case: Checked) -> list[str | None]:
    """The fields of the findings of a blocked stage, each with the code and the advice."""
    with pytest.raises(Blocked) as caught:
        case.mapping()
    findings = caught.value.findings
    assert {(f.source, f.severity, f.code) for f in findings} == {
        ("render", "blocked", "RENDER-SUPPORT-001")
    }
    assert all("keep it and render the stage with a later version" in f.message for f in findings)
    assert exit_code_for(findings) == 2
    assert all(f.location is not None and f.location.line for f in findings)
    return [f.location.field for f in findings if f.location is not None]


# --- the result, as agreed with Z1.5.3a -----------------------------------------------------


def test_one_bucket() -> None:
    found = stage(bucket("assets")).mapping()
    (call,) = found.calls
    assert (call.component, call.variable, call.module) == (
        "assets",
        "component_assets",
        "aws/s3-bucket",
    )
    assert found.inputs == {
        "component_assets": {
            "alarm_actions": [],
            "base_name": "acme-shop-dev-assets",
            "bucket_name": NAME,
            "bucket_namespace": "account-regional",
            "expire_after_days": None,
            "noncurrent_expire_after_days": 30,
            "versioning": True,
        }
    }
    assert [name for name, _ in call.fields] == list(found.inputs["component_assets"])
    assert [(env, component, name.kind, name.name) for env, component, name in found.names] == [
        ("dev", "assets", "base", "acme-shop-dev-assets"),
        ("dev", "assets", "bucket", NAME),
    ]


# --- what this version cannot render --------------------------------------------------------

REF = "component.main.privateNetwork"


def test_unsupported_types_block_the_whole_stage() -> None:
    field = "spec.components[{}].type".format
    main = network("main", "10.0.0.0/20")
    assert blocked_at(stage(main)) == [field(0)]
    assert blocked_at(stage(bucket("assets"), main, postgres(REF))) == [field(1), field(2)]


def test_a_stage_with_postgres_and_a_bucket_gives_nothing_for_the_bucket() -> None:
    """The stage data reads the stage net, so dependsOn blocks it too (plan Z1.5.3a, P6)."""
    found = blocked_at(checked(DATA_TEXT, DATA_SHOWN, tenancy()))
    assert found == ["spec.components[0].type", "spec.dependsOn"]


def test_postgres_alone_is_blocked() -> None:
    """The stage data of the fixture without its bucket."""
    text = DATA_TEXT[: DATA_TEXT.index('    - type: "bucket"')]
    found = blocked_at(checked(text, DATA_SHOWN, tenancy()))
    assert found == ["spec.components[0].type", "spec.dependsOn"]


# Plan Z1.5.3a, D6 and T7: remote_state.tf comes with Z1.5.4a, and a stage never goes out
# without its tags infra:* (deferral 513).
DEPENDS = '  dependsOn: ["net"]\n  components:\n'
MESSAGES = {
    "spec.dependsOn": "cannot render a stage that reads other stages",
    "spec.cloud": "has no rules of tags for the platform of this stage",
}


def test_a_stage_that_reads_another_stage_is_blocked() -> None:
    text = stage_text(bucket("assets")).replace("  components:\n", DEPENDS)
    case = checked(text, PATH, tenancy())
    assert blocked_at(case) == ["spec.dependsOn"]
    with pytest.raises(Blocked) as caught:
        case.mapping()
    (finding,) = caught.value.findings
    assert MESSAGES["spec.dependsOn"] in finding.message and "net" not in finding.message
    assert stage(bucket("assets")).mapping().calls  # the same stage without dependsOn


def test_a_platform_without_rules_of_tags_is_blocked_at_the_cloud() -> None:
    """Only a changed catalogue has tags: null for a platform with a mapping (research F29)."""
    catalogs = load_catalogs()
    untagged = {**catalogs, "aws": catalogs["aws"].model_copy(update={"tags": None})}
    for case, at in (
        (stage(bucket("assets"), network("main", "10.0.0.0/20")), ["spec.cloud"]),
        (
            checked(
                stage_text(bucket("assets")).replace("  components:\n", DEPENDS), PATH, tenancy()
            ),
            ["spec.cloud", "spec.dependsOn"],
        ),
    ):
        with pytest.raises(Blocked) as caught:
            stage_mapping(
                case.stack,
                case.tenancy,
                untagged,
                case.dirs,
                lock=None,
                lock_path="generated/names.lock.yaml",
                locate=case.locate,
            )
        findings = caught.value.findings
        assert [f.location.field for f in findings if f.location is not None] == at
        assert {f.code for f in findings} == {"RENDER-SUPPORT-001"}
        assert exit_code_for(findings) == 2
        assert MESSAGES["spec.cloud"] in findings[0].message
        assert "keep it and render the stage with a later version" in findings[0].message


def test_the_eu_provider_is_blocked_once_at_the_cloud() -> None:
    text = eu_stage("files", bucket("assets"), bucket("logs"))
    assert blocked_at(checked(text, shown("files", "eu"), eu_tenancy())) == ["spec.cloud"]


def test_every_pair_has_a_mapping_or_a_block() -> None:
    """A type or a platform added later blocks until it has a mapping."""
    assert set(MAPPINGS) == {("aws", "bucket")}
    assert set(MAPPINGS) <= {(name, kind) for name in PLATFORMS for kind in COMPONENT_TYPES}
    supported = load_catalogs()["aws"].components["bucket"].supported
    assert isinstance(supported, ModuleSupport) and supported.module == "aws/s3-bucket"


# --- the structure has no values ------------------------------------------------------------


def test_the_structure_depends_on_the_identifiers_only() -> None:
    one = stage(bucket("assets"), bucket("logs")).mapping()
    two = other_stage(
        bucket("assets", versioning=False, expire=1, noncurrent=None),
        bucket("logs", expire=36_500, noncurrent=1),
    ).mapping()
    assert one.calls == two.calls
    values = {*OTHER, *OTHER.values(), REGION, OTHER_REGION, "36500"}
    assert [value for value in sorted(values) if value in repr(one.calls)] == []
    for variable in ("component_assets", "component_logs"):
        assert one.inputs[variable] != two.inputs[variable]
    assert "globex-crm-dev-assets-444455556666-eu-central-1-an" in inputs_json(two)


def test_the_order_of_the_components_changes_nothing() -> None:
    parts = [bucket("assets"), bucket("logs", expire=5), bucket("media", versioning=False)]
    one, two = stage(*parts).mapping(), stage(*reversed(parts)).mapping()
    assert one == two
    assert inputs_json(one) == inputs_json(two)
    assert [call.component for call in one.calls] == ["assets", "logs", "media"]


# --- past the validation of spec.yaml -------------------------------------------------------


@pytest.mark.parametrize("names", [['${file("main.tf")}'], ["assets", "assets"], []])
def test_an_unchecked_component_gives_no_result(names: list[str]) -> None:
    case = stage(bucket("assets"))
    (valid,) = case.stack.spec.components
    assert isinstance(valid, Bucket)
    wrong = [valid.model_copy(update={"name": name}) for name in names]
    with pytest.raises(ValueError, match=re.compile("identifiers")) as caught:
        case.with_components(*wrong).mapping()
    assert "file(" not in str(caught.value) and "assets" not in str(caught.value)
