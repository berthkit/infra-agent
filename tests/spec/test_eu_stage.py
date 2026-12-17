"""Stages of the EU provider in spec.yaml (plan Z1.2.8c): the acceptance criterion and the
eval scenarios of Z1.12.3 on the level of spec.yaml.

The criterion: a stage ``cloud: scaleway`` with a bucket in an environment with the section
scaleway passes on a catalogue with modules for every type (the trial catalogue of
``eu_data``) and, from Z1.3.4c, on the packaged catalogue, its bucket named with the suffix
of the project (plan Z1.3.4c, D1; before it SPEC-NAME-002 at ``spec.cloud``); a field of the
bucket assessed unsupported gives SPEC-CATALOG-002 (Z1.3.4b, on the trial catalogue); in an
environment without the section it gives SPEC-CONTEXT-003 (Z1.2.8b). No message carries a
value of a file (review r1, condition 9): the identifiers below start with ``zq``.
"""

from collections.abc import Sequence
from types import MappingProxyType

import pytest

from catalog.catalog_data import catalog
from infra.cli.exit_codes import exit_code_for
from infra.domain.naming import (
    LockProblem,
    LogicalName,
    NamesLock,
    Placement,
    component_names,
    frozen_names,
    lock_finding,
)
from infra.domain.results import Failed, Finding
from infra.domain.spec import names, rules
from infra.domain.spec.check import check_stack_text, stack_findings, stack_in
from infra.domain.spec.environment import StageFile, stacks_in
from infra.domain.spec.names import NAME_COLLISION
from infra.domain.spec.platform import CATALOG_FIELD, CATALOG_TYPE, REGION_DATA, catalog_problems
from spec.eu_data import (
    EU_ACCOUNT,
    EU_ORGANIZATION,
    EU_PROJECT,
    eu_catalog,
    eu_catalog_data,
    eu_catalogs,
    eu_file,
    eu_stage,
    eu_tenancy,
    shown,
    stage_file,
)
from spec.spec_repo import TODAY, catalogs
from spec.test_environment import bucket, network, postgres
from spec.test_names import coded

EU, AWS_STAGE, TWIN = "zqeu", "zqaws", "zqtwin"
DATA, WEB = "zqdata", "zqweb"
TYPE = "spec.components[{}].type"
# Values of the files, never in an output: the stages only in the location's path.
_OWN = (DATA, WEB, EU_PROJECT, EU_ORGANIZATION, EU_ACCOUNT)


def _at(findings: Sequence[Finding]) -> set[tuple[str, str | None]]:
    return {(f.code, f.location.field if f.location else None) for f in findings}


def _no_value(findings: Sequence[Finding], *extra: str) -> None:
    """Condition 9: no identifier, name of a component or stage, or region outside the
    catalogue in a message; regions the catalogue lists are data of infra."""
    for finding in findings:
        for value in (*_OWN, EU, AWS_STAGE, TWIN, *extra):
            assert value not in finding.message, (finding.code, value)
        assert finding.location is not None
        for value in (*_OWN, *extra):
            assert value not in (finding.location.field or ""), (finding.code, value)


def _failed(files: Sequence[StageFile]) -> tuple[Finding, ...]:
    with pytest.raises(Failed) as caught:
        stacks_in(files, eu_tenancy(), eu_catalogs(), today=TODAY)
    return caught.value.findings


# --- the helpers (review r1, condition 3) ---------------------------------------------------


def test_the_tenancy_of_both_sections_passes_its_rules() -> None:
    """``eu_tenancy`` goes through every rule of tenancy (it raises with any finding)."""
    eu = eu_tenancy().project.environments["eu"]
    assert eu.aws is not None
    assert eu.scaleway is not None
    assert (eu.aws.account, eu.scaleway.project_id) == (EU_ACCOUNT, EU_PROJECT)


def test_the_trial_catalogue_matches_the_models() -> None:
    """Review r1 of plan Z1.3.4b, condition 6: the bucket, its list and the differences are
    those of the package, and no list of AWS stays under a name of scaleway."""
    trial, packaged = eu_catalog(), catalogs()["scaleway"]
    assert catalog_problems(trial) == []
    assert trial.platform == "scaleway"
    assert trial.regions == packaged.regions
    assert trial.components["bucket"] == packaged.components["bucket"]
    assert trial.modules["scaleway/bucket"] == packaged.modules["scaleway/bucket"]
    assert dict(trial.differences) == dict(packaged.differences)
    assert sorted(trial.modules) == [
        "scaleway/bucket",
        "scaleway/rds-postgres",
        "scaleway/vpc-baseline",
    ]
    # Plan Z1.3.4c, D8: the rules of names of the bucket are those of the package.
    assert trial.naming is not None and packaged.naming is not None
    assert trial.naming.kinds["bucket"] == packaged.naming.kinds["bucket"]
    assert trial.naming.components["bucket"] == packaged.naming.components["bucket"]
    assert (trial.naming.bucket_namespace, trial.naming.bucket_suffix) == (
        packaged.naming.bucket_namespace,
        packaged.naming.bucket_suffix,
    )


# --- the acceptance criterion ---------------------------------------------------------------


def test_eval_scenario_eu_stage_passes() -> None:
    """Criterion 1 (review r1, condition 1): (a) the trial catalogue gives the model without
    findings or warnings, and names placed in the environment's project; (b) the packaged
    one too, from Z1.3.4c: one name of the kind bucket, the logical name and the first 8
    characters of the project (plan Z1.3.4c, criterion)."""
    file = eu_file(EU, bucket(DATA))
    validated = stack_in(file.check, eu_tenancy(), eu_catalogs(), today=TODAY)
    assert validated.warnings == ()
    assert validated.value.spec.cloud == "scaleway"
    together = stacks_in([file], eu_tenancy(), eu_catalogs(), today=TODAY)
    assert (list(together.value), together.warnings) == ([EU], ())
    dirs = rules.stage_dirs(shown(EU, "eu"))
    place = names.name_place(validated.value, eu_tenancy(), dirs)
    assert place is not None
    assert place[1] == Placement("scaleway", EU_PROJECT, "fr-par")
    named, problems = names.stack_names(validated.value, eu_tenancy(), eu_catalogs(), dirs)
    assert named
    assert problems == []
    assert stack_findings(file.check, eu_tenancy(), catalogs(), today=TODAY) == []
    packaged = stacks_in([file], eu_tenancy(), catalogs(), today=TODAY)
    assert (list(packaged.value), packaged.warnings) == ([EU], ())
    named, problems = names.stack_names(packaged.value[EU], eu_tenancy(), catalogs(), dirs)
    assert problems == []
    client = eu_tenancy().client.metadata.id
    assert [(index, n.kind, n.name) for index, n in named] == [
        (0, "bucket", f"{client}-shop-eu-{DATA}-{EU_PROJECT[:8]}")
    ]


_LIFECYCLE = "        {}: null\n"


@pytest.mark.parametrize(
    ("key", "before", "after"),
    [
        ("versioning", None, None),
        ("lifecycle.expireAfterDays", _LIFECYCLE.format("expireAfterDays"), "30"),
        (
            "lifecycle.noncurrentExpireAfterDays",
            _LIFECYCLE.format("noncurrentExpireAfterDays"),
            "30",
        ),
    ],
)
def test_an_unsupported_field_of_the_eu_bucket(
    key: str, before: str | None, after: str | None
) -> None:
    """The criterion of Z1.3.4b on the trial catalogue (no field of the bucket is unsupported
    at Scaleway): a field assessed unsupported with a value gives exactly one SPEC-CATALOG-002
    at its path, with the milestone; the same field null gives nothing (review r1,
    condition 10). versioning takes no null, so it always has a value."""
    value = eu_catalog_data()
    value["components"]["bucket"]["supported"]["fields"][key] = {
        "kind": "unsupported",
        "reason": "Trial: not supported.",
        "milestone": "MD.7",
    }
    trial = MappingProxyType({"aws": catalogs()["aws"], "scaleway": catalog(value)})
    text = bucket(DATA)
    if before is not None:
        assert after is not None
        text = text.replace(before, before.replace("null", after), 1)
        null = stack_findings(eu_file(EU, bucket(DATA)).check, eu_tenancy(), trial, today=TODAY)
        assert null == []
    found = stack_findings(eu_file(EU, text).check, eu_tenancy(), trial, today=TODAY)
    assert [(f.code, f.location.field) for f in found if f.location] == [
        (CATALOG_FIELD, f"spec.components[0].{key}")
    ]
    assert len(found) == 1
    assert "Not supported on scaleway (planned: MD.7): Trial: not supported." in found[0].message
    assert exit_code_for(found) == 1
    _no_value(found)


def test_eval_scenario_eu_stage_without_the_section() -> None:
    """Criterion 2: the same stage in dev (AWS alone) gives SPEC-CONTEXT-003 at spec.cloud
    with the platform's name, no finding of names and no RuntimeError; exit code 1."""
    found = _failed([eu_file(EU, bucket(DATA), env="dev")])
    assert [(f.code, f.location.field) for f in found if f.location] == [
        (rules.NO_SECTION, "spec.cloud")
    ]
    assert "no section scaleway in project.yaml" in found[0].message
    assert exit_code_for(found) == 1
    _no_value(found)


# --- the eval scenarios of Z1.12.3 ----------------------------------------------------------


def test_eval_scenario_same_component_on_aws_and_the_eu_provider() -> None:
    """One environment with both sections: the same bucket and network on AWS and at the EU
    provider is no collision (review r1, condition 2: both models come back and every
    component of the EU stage has a name); two AWS stages with them collide at both."""
    aws = stage_file(AWS_STAGE, bucket(DATA), network(WEB, "10.1.0.0/20"), env="eu")
    eu = eu_file(EU, bucket(DATA), network(WEB, "10.2.0.0/20"))
    validated = stacks_in([aws, eu], eu_tenancy(), eu_catalogs(), today=TODAY)
    assert sorted(validated.value) == [AWS_STAGE, EU]
    assert validated.warnings == ()
    dirs = rules.stage_dirs(shown(EU, "eu"))
    named, _ = names.stack_names(validated.value[EU], eu_tenancy(), eu_catalogs(), dirs)
    assert {index for index, _ in named} == {0, 1}
    twin = stage_file(TWIN, bucket(DATA), network(WEB, "10.2.0.0/20"), env="eu")
    found = _failed([aws, twin])
    field = "spec.components[{}].name"
    assert coded(found, NAME_COLLISION) == [
        (NAME_COLLISION, stage, field.format(index))
        for stage in (AWS_STAGE, TWIN)
        for index in (0, 1)
    ]
    _no_value(found)


def test_eval_scenario_postgres_on_the_eu_provider() -> None:
    """postgres is planned at the EU provider: SPEC-CATALOG-001 at its type with the
    milestone of the catalogue (MD.6), exit code 1. Beside a bucket on the packaged
    catalogue: only SPEC-CATALOG-001, no finding of names and no ValueError for the planned
    types without kinds of names; the bucket keeps its name (plan Z1.3.4c, D6, D10 (3))."""
    file = eu_file(
        EU, network(WEB), postgres(f"component.{WEB}.privateNetwork", "zqdb"), bucket(DATA)
    )
    found = stack_findings(file.check, eu_tenancy(), catalogs(), today=TODAY)
    assert coded(found, CATALOG_TYPE) == [(CATALOG_TYPE, EU, TYPE.format(i)) for i in (0, 1)]
    assert {f.code for f in found} == {CATALOG_TYPE}
    (planned,) = [f for f in found if f.location and f.location.field == TYPE.format(1)]
    assert "MD.6" in planned.message
    assert exit_code_for(found) == 1
    _no_value(found, "zqdb")
    stack = file.check[0]
    assert stack is not None
    dirs = rules.stage_dirs(shown(EU, "eu"))
    named, problems = names.stack_names(stack, eu_tenancy(), catalogs(), dirs)
    assert problems == []
    assert [(index, n.kind) for index, n in named] == [(2, "bucket")]


def test_eval_scenario_eu_lock_of_another_project() -> None:
    """Plan Z1.3.4c, D5, D10 (2): a lock whose bucket of the EU provider ends with the suffix
    of another project gives NAMES-LOCK-001 (exit code 2), and the name is not recomputed;
    the message holds no project, its start or the name."""
    client = eu_tenancy().client.metadata.id
    taken = f"{client}-shop-eu-{DATA}-0c000000"
    lock = NamesLock.model_validate(
        {
            "apiVersion": "infra/v0",
            "kind": "NamesLock",
            "metadata": {"client": client, "project": "shop"},
            "names": {"eu": {DATA: {"bucket": {"name": taken, "namespace": None}}}},
        }
    )
    frozen = frozen_names(lock, client=client, project="shop", environment="eu", component=DATA)
    assert not isinstance(frozen, LockProblem)
    stack = eu_file(EU, bucket(DATA)).check[0]
    assert stack is not None
    place = names.name_place(stack, eu_tenancy(), rules.stage_dirs(shown(EU, "eu")))
    assert place is not None
    members, placement = place
    logical = LogicalName(*members, DATA)
    named = component_names("bucket", logical, placement, catalogs()["scaleway"], frozen=frozen)
    assert isinstance(named, LockProblem)
    found = lock_finding(named, shown(EU, "eu"), entry=("eu", DATA, "bucket"))
    assert (found.code, exit_code_for([found])) == ("NAMES-LOCK-001", 2)
    for value in (taken, "0b000000", "0c000000"):
        assert value not in found.message


def test_eval_scenario_reference_across_platforms() -> None:
    """postgres of an EU stage reads the network of an AWS stage: SPEC-REF-006 at the
    reference (a field with same_place), on the trial catalogue with modules."""
    aws = stage_file(AWS_STAGE, network(WEB), env="eu")
    text = eu_stage(EU, postgres(f"stage.{AWS_STAGE}.{WEB}.privateNetwork", DATA)).replace(
        "  components:", f'  dependsOn: ["{AWS_STAGE}"]\n  components:', 1
    )
    eu = StageFile(shown(EU, "eu"), check_stack_text(text, shown(EU, "eu")))
    found = _failed([aws, eu])
    assert [(f.code, f.location.field) for f in found if f.location] == [
        (rules.REF_PLACE, "spec.components[0].network.ref")
    ]
    assert exit_code_for(found) == 1
    _no_value(found)


@pytest.mark.parametrize(
    ("region", "codes"),
    [
        ("fr-pra", {rules.REGION, REGION_DATA}),  # in neither list
        ("pl-waw", {rules.REGION}),  # of scaleway, outside client.yaml
    ],
)
def test_eval_scenario_eu_regions(region: str, codes: set[str]) -> None:
    """Review r1, condition 8: the full set of codes at spec.region, one finding each; the
    region of the file in no message."""
    file = eu_file(EU, bucket(DATA), region=region)
    found = stack_findings(file.check, eu_tenancy(), eu_catalogs(), today=TODAY)
    at_region = [f for f in found if f.location and f.location.field == "spec.region"]
    assert sorted(f.code for f in at_region) == sorted(codes)
    (allowed,) = [f for f in at_region if f.code == rules.REGION]
    assert "clouds.scaleway.regions" in allowed.message
    assert exit_code_for(found) == 1
    _no_value(found, region)
