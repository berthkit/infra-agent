"""The blueprints bucket and bucket-scratch (plan Z1.3.10h): the golden files, both platforms
and the identifier of the bucket. Rewrite the golden files with INFRA_UPDATE_GOLDEN=1 and
review the diff. The eval scenarios go through the command (tests/app/test_blueprint_expand.py).
"""

import os
from pathlib import Path

import pytest

from blueprints.blueprint_data import CATALOGS, values
from infra.adapters.blueprints import load_blueprints
from infra.domain.blueprints import Expansion, Target, expand, resolve
from infra.domain.blueprints.models import ParamValue
from infra.domain.blueprints.params import PARAM_DOMAIN
from infra.domain.results import Failed, Location

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "blueprints"
TARGET = Target(client="acme", project="shop", environment="dev")
DAYS = {"bucket": "noncurrentExpireAfterDays", "bucket-scratch": "expireAfterDays"}
REGIONS = {"aws": "eu-central-1", "scaleway": "fr-par"}
# The defaults with a number of days, and every other choice with null: never deleted.
CASES: dict[str, dict[str, ParamValue]] = {
    "aws": {},
    "scaleway": {"dataClass": "personal", "stage": "reports", "component": "archive"},
}
BOTH = pytest.mark.parametrize("name", list(DAYS))


def _expand(name: str, cloud: str, days: int | None, **changes: ParamValue) -> Expansion:
    given = values(cloud=cloud, region=REGIONS[cloud], **{DAYS[name]: days}, **changes)
    return expand(load_blueprints()[name], given, TARGET, CATALOGS, tool_version="0.1.0")


@BOTH
@pytest.mark.parametrize("case", list(CASES))
def test_the_bytes_equal_the_golden_files(name: str, case: str) -> None:
    expansion = _expand(name, case, 30 if case == "aws" else None, **CASES[case])
    (stage,) = expansion.stages
    golden = GOLDEN / name / case / f"{stage.stage}.spec.yaml"
    if os.environ.get("INFRA_UPDATE_GOLDEN") == "1":
        golden.parent.mkdir(parents=True, exist_ok=True)
        golden.write_bytes(stage.content)
    assert stage.content == golden.read_bytes(), "run with INFRA_UPDATE_GOLDEN=1, review"
    assert expansion.warnings == ()


@BOTH
@pytest.mark.parametrize("data_class", ["internal", "personal"])
@pytest.mark.parametrize("days", [1, 36500, None])
def test_both_platforms_give_the_same_components(
    name: str, data_class: str, days: int | None
) -> None:
    aws, scaleway = (_expand(name, cloud, days, dataClass=data_class) for cloud in REGIONS)
    assert aws.warnings == scaleway.warnings == ()
    assert aws.stages[0].stack.spec.components == scaleway.stages[0].stack.spec.components


@BOTH
def test_the_number_of_days_is_the_one_field(name: str) -> None:
    assert load_blueprints()[name].metadata.maturity == "beta"
    parameters = load_blueprints()[name].parameters
    assert [p.name for p in parameters if p.kind == "field"] == [DAYS[name]]
    assert [p.name for p in parameters if p.required] == [*values(), DAYS[name]]


@BOTH
@pytest.mark.parametrize("value", ["null", "log", "state", "trail", "Files", "f", "a" * 21, "nul"])
def test_an_identifier_a_bucket_cannot_have(name: str, value: str) -> None:
    given = values(component=value, **{DAYS[name]: None})
    with pytest.raises(Failed) as caught:
        resolve(load_blueprints()[name], given, CATALOGS)
    (found,) = caught.value.findings
    assert (found.code, found.location) == (PARAM_DOMAIN, Location(field="parameters.component"))
    assert resolve(load_blueprints()[name], {**given, "component": "a" * 20}, CATALOGS)
