"""The parameters of a blueprint and their domains (plan Z1.3.10e, D2; conditions 2, 6 and 9
of the implementation, conditions 1, 3 and 6 of the plan)."""

from collections.abc import Callable, Mapping
from typing import Any

import pytest

from blueprints.blueprint_data import CATALOGS, DATA, blueprint, data, values, with_days
from infra.domain.blueprints import blueprint_problems, gaps, resolve
from infra.domain.blueprints.models import ParamValue
from infra.domain.blueprints.params import (
    NEVER,
    NO_FIELD,
    PARAM_DOMAIN,
    PARAM_MISSING,
    PARAM_UNKNOWN,
    STAGE_SAME,
)
from infra.domain.catalog.models import Catalogs
from infra.domain.results import Failed, Finding
from infra.domain.spec.components import CIDR_HOST_BITS


def _failed(given: Mapping[str, object], catalogs: Catalogs = CATALOGS) -> tuple[Finding, ...]:
    with pytest.raises(Failed) as caught:
        resolve(DATA, given, catalogs)  # type: ignore[arg-type]  # values outside ParamValue
    return caught.value.findings


def _found(given: Mapping[str, object]) -> list[tuple[str, str | None]]:
    return [(f.code, f.location.field if f.location else None) for f in _failed(given)]


def test_the_defaults_fill_every_parameter_in_the_order_of_the_blueprint() -> None:
    assert dict(resolve(DATA, values(), CATALOGS)) == {
        "cloud": "aws",
        "region": "eu-central-1",
        "owner": "team-data",
        "netStage": "net",
        "dataStage": "data",
        "dataClass": "internal",
        "cidr": "10.0.0.0/20",
        "egress": "none",
        "postgresVersion": "17",
        "postgresSize": "small",
        "postgresHighAvailability": False,
    }
    assert list(resolve(DATA, values(), CATALOGS)) == [p.name for p in DATA.parameters]


def test_unknown_names_give_one_finding_without_the_names() -> None:
    findings = _failed(values(leakyNameOne=1, leakyNameTwo="x"))
    assert [(f.code, f.location and f.location.field) for f in findings] == [
        (PARAM_UNKNOWN, "parameters")
    ]
    assert "leaky" not in findings[0].model_dump_json()
    assert "postgresHighAvailability" in findings[0].message


@pytest.mark.parametrize("name", ["region", "owner", "dataClass"])
def test_a_required_parameter_missing_or_null(name: str) -> None:
    given = values()
    del given[name]
    assert _found(given) == [(PARAM_MISSING, f"parameters.{name}")]
    assert _found(values(**{name: None})) == [(PARAM_MISSING, f"parameters.{name}")]


@pytest.mark.parametrize("empty", ["", 0, False], ids=["text", "zero", "false"])
@pytest.mark.parametrize("name", ["region", "owner", "dataClass"])
def test_an_empty_value_of_a_required_parameter_is_not_a_missing_one(
    name: str, empty: ParamValue
) -> None:
    """The typed path, which --set cannot reach: the domain refuses the value."""
    given = values(**{name: empty})
    assert _found(given) == [(PARAM_DOMAIN, f"parameters.{name}")]
    del given[name]
    assert _found(given) == [(PARAM_MISSING, f"parameters.{name}")]


def test_a_required_field_is_missing_only_without_its_name() -> None:
    """The typed path, which --set cannot reach: only None is never, no value is missing."""
    days = blueprint(with_days())
    assert resolve(days, values(days=None), CATALOGS)["days"] is None
    assert resolve(days, values(days=30), CATALOGS)["days"] == 30
    for given, code in [
        (values(), PARAM_MISSING),
        *((values(days=wrong), PARAM_DOMAIN) for wrong in (0, False, True, "", "30")),
    ]:
        with pytest.raises(Failed) as caught:
            resolve(days, given, CATALOGS)
        (found,) = caught.value.findings
        assert (found.code, found.location and found.location.field) == (code, "parameters.days")
        assert found.message.endswith(NEVER)


def test_null_for_a_parameter_with_a_default_goes_through_its_domain() -> None:
    assert _found(values(egress=None)) == [(PARAM_DOMAIN, "parameters.egress")]
    assert _found(values(netStage=None)) == [(PARAM_DOMAIN, "parameters.netStage")]


@pytest.mark.parametrize(
    ("changes", "field"),
    [
        ({"cloud": "gcp"}, "cloud"),
        ({"cloud": "scaleway", "region": "eu-west-1"}, "region"),
        ({"region": "fr-par"}, "region"),
        ({"region": "EU"}, "region"),
        ({"owner": "Team"}, "owner"),
        ({"owner": "t"}, "owner"),
        ({"netStage": "bootstrap-x"}, "netStage"),
        ({"dataStage": "bootstrap"}, "dataStage"),
        ({"netStage": "-net"}, "netStage"),
        ({"dataClass": "secret"}, "dataClass"),
        ({"cidr": "10.0.0.1/20"}, "cidr"),
        ({"cidr": "10.0.0.0/16"}, "cidr"),
        ({"postgresVersion": "9"}, "postgresVersion"),
        ({"postgresVersion": 16}, "postgresVersion"),
        ({"postgresHighAvailability": "true"}, "postgresHighAvailability"),
        ({"postgresHighAvailability": 1}, "postgresHighAvailability"),
        ({"egress": "NAT"}, "egress"),
        ({"postgresSize": "huge"}, "postgresSize"),
    ],
    ids=lambda value: "-".join(map(str, value.values())) if isinstance(value, dict) else value,
)
def test_a_value_outside_the_domain(changes: dict[str, ParamValue], field: str) -> None:
    """One PARAM-003 and no model of a stage built (condition 2): resolve builds none."""
    assert _found(values(**changes)) == [(PARAM_DOMAIN, f"parameters.{field}")]


@pytest.mark.parametrize(
    "changes",
    [
        {"cloud": "scaleway", "region": "fr-par"},
        {"region": "us-gov-west-1"},
        {"owner": "platform-team"},
        {"netStage": "on", "dataStage": "no"},
        {"dataClass": "personal"},
        {"cidr": "192.168.16.0/24"},
        {"postgresVersion": "16"},
        {"postgresHighAvailability": True},
        {"egress": "nat"},
        {"postgresSize": "large"},
    ],
    ids=lambda value: "-".join(map(str, value.values())),
)
def test_a_value_within_the_domain(changes: dict[str, ParamValue]) -> None:
    assert resolve(DATA, values(**changes), CATALOGS)


def test_region_is_not_checked_when_cloud_has_no_domain_or_no_catalogue() -> None:
    assert _found(values(cloud="gcp", region="nowhere")) == [(PARAM_DOMAIN, "parameters.cloud")]
    only_aws = {"aws": CATALOGS["aws"]}
    assert resolve(DATA, values(cloud="scaleway", region="eu-west-1"), only_aws)


@pytest.mark.parametrize("value", [1.5, ["a"], {"a": 1}], ids=["float", "list", "mapping"])
@pytest.mark.parametrize("name", ["owner", "cidr", "netStage"])
def test_a_value_of_no_parameter_type_is_a_finding(name: str, value: object) -> None:
    assert _found({**values(), name: value}) == [(PARAM_DOMAIN, f"parameters.{name}")]


def _no_field_egress(value: Any) -> None:
    value["stages"][0]["components"][0]["egress"] = {"param": "undeclared"}


def _no_model_net(value: Any) -> None:
    value["stages"][0]["components"][0]["type"] = "queue"


@pytest.mark.parametrize("edit", [_no_field_egress, _no_model_net], ids=["no-use", "no-model"])
def test_a_field_parameter_in_no_field_is_an_error_of_infra(edit: Callable[[Any], None]) -> None:
    """D1 (review of the implementation r1, note 1): a broken blueprint is a ValueError of
    infra with a fixed text, never BLUEPRINT-PARAM-003 of a client."""
    value = data()
    edit(value)
    broken = blueprint(value)
    for call in (resolve, gaps):
        with pytest.raises(ValueError) as caught:
            call(broken, values(), CATALOGS)
        assert str(caught.value) == NO_FIELD
        assert not isinstance(caught.value, Failed)
        assert caught.value.__cause__ is None
    assert blueprint_problems(broken)  # the adapter's check names it first (Z1.3.10c)


def test_two_stages_with_the_same_identifier() -> None:
    assert _found(values(netStage="data")) == [
        (STAGE_SAME, "parameters.dataStage"),
        (STAGE_SAME, "parameters.netStage"),
    ]


def test_the_messages_of_a_field_are_the_fixed_texts() -> None:
    """Condition 9: the branches string_type and value_error, through human_file with SPEC."""
    (version,) = _failed(values(postgresVersion=13))
    assert version.message == (
        'The parameter postgresVersion: Must be text: put the value in quotes, e.g. "16".'
    )
    (cidr,) = _failed(values(cidr="10.0.0.1/20"))
    assert cidr.message == f"The value of the parameter cidr {CIDR_HOST_BITS}."


def test_every_error_at_once_in_canonical_order_without_a_value() -> None:
    given: dict[str, object] = {
        "cloud": "aws",
        "region": "xq-leak-9",
        "owner": "Leak-Owner",
        "dataClass": "leakclass",
        "netStage": "bootstrap-leakstage",
        "cidr": "10.99.99.99/21",
        "egress": "leakegress",
        "postgresVersion": "7",
        "postgresSize": 4242.5,
        "postgresHighAvailability": "leakyes",
        "leakUnknown": 1,
    }
    findings = _failed(given)
    assert list(findings) == sorted(findings, key=Finding.sort_key)
    assert len(findings) == 10
    text = " ".join(f.model_dump_json() for f in findings).lower()
    for value in ("leak", "xq-", "10.99", "4242", "bootstrap-"):
        assert value not in text
    assert findings == _failed(given)
