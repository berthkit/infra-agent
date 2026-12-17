"""The eval scenarios of blueprints (row Z1.12.3, plan Z1.3.10e, P6): each through the same
path as the future command, without bytes of a result and without a value from the input."""

from collections.abc import Mapping

import pytest

from blueprints.blueprint_data import CATALOGS, DATA, values
from infra.domain.blueprints import Target, expand, gap_findings, gaps, resolve
from infra.domain.blueprints.models import ParamValue
from infra.domain.results import Failed, Finding

TARGET = Target(client="acme", project="shop", environment="dev")


def _expanded(given: Mapping[str, object]) -> tuple[Finding, ...]:
    """The expansion raises the findings instead of giving bytes."""
    with pytest.raises(Failed) as caught:
        expand(DATA, given, TARGET, CATALOGS, tool_version="0.1.0")  # type: ignore[arg-type]
    return caught.value.findings


def _failed(given: Mapping[str, object]) -> tuple[Finding, ...]:
    """The errors of the parameters stop resolve, gaps and expand alike."""
    with pytest.raises(Failed) as caught:
        resolve(DATA, given, CATALOGS)  # type: ignore[arg-type]
    with pytest.raises(Failed) as again:
        gaps(DATA, given, CATALOGS)  # type: ignore[arg-type]
    assert again.value.findings == caught.value.findings == _expanded(given)
    return caught.value.findings


def _unavailable(given: Mapping[str, ParamValue]) -> tuple[Finding, ...]:
    """The findings of the gaps, the same the expansion raises."""
    findings = gap_findings(gaps(DATA, given, CATALOGS))
    assert _expanded(given) == findings
    return findings


def _codes(findings: tuple[Finding, ...]) -> list[tuple[str, str | None]]:
    return [(f.code, f.location.field if f.location else None) for f in findings]


def test_eval_scenario_scaleway_with_an_aws_region() -> None:
    findings = _failed(values(cloud="scaleway", region="eu-west-1"))
    assert _codes(findings) == [("BLUEPRINT-PARAM-003", "parameters.region")]
    assert "eu-west-1" not in findings[0].message


def test_eval_scenario_owner_missing() -> None:
    given = values()
    del given["owner"]
    assert _codes(_failed(given)) == [("BLUEPRINT-PARAM-002", "parameters.owner")]


def test_eval_scenario_a_bootstrap_stage() -> None:
    findings = _failed(values(netStage="bootstrap-x"))
    assert _codes(findings) == [("BLUEPRINT-PARAM-003", "parameters.netStage")]
    assert "bootstrap-x" not in findings[0].message


def test_eval_scenario_two_stages_alike() -> None:
    assert _codes(_failed(values(netStage="data"))) == [
        ("BLUEPRINT-STAGE-001", "parameters.dataStage"),
        ("BLUEPRINT-STAGE-001", "parameters.netStage"),
    ]


def test_eval_scenario_unknown_names() -> None:
    findings = _failed(values(secretToken="x", otherName=1))
    assert _codes(findings) == [("BLUEPRINT-PARAM-001", "parameters")]
    assert "secretToken" not in findings[0].message
    assert "otherName" not in findings[0].message


def test_eval_scenario_data_on_scaleway() -> None:
    findings = _unavailable(values(cloud="scaleway", region="fr-par"))
    assert _codes(findings) == [
        ("BLUEPRINT-PLATFORM-001", "stages.net.spec.components[0].type"),
        ("BLUEPRINT-PLATFORM-001", "stages.data.spec.components[0].type"),
    ]
    for finding in findings:  # the bucket has a module at Scaleway from Z1.3.4b
        assert "(planned: MD.6)" in finding.message
        assert finding.message.endswith("Change the parameter cloud.")


def test_eval_scenario_a_version_aws_does_not_offer() -> None:
    (finding,) = _unavailable(values(postgresVersion="14"))
    assert _codes((finding,)) == [
        ("BLUEPRINT-PLATFORM-001", "stages.data.spec.components[0].version")
    ]
    assert '"15", "16", "17"' in finding.message
    assert finding.message.endswith("Change the parameter postgresVersion.")


def test_eval_scenario_personal_data_outside_the_listed_regions() -> None:
    (finding,) = _unavailable(values(dataClass="personal", region="us-east-1"))
    assert _codes((finding,)) == [("BLUEPRINT-PLATFORM-001", "stages.data.spec.region")]
    assert "us-east-1" not in finding.message
    assert finding.message.endswith("Change the parameter region.")
