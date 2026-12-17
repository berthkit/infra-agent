"""The expansion of data into spec.yaml bytes (plan Z1.3.10e, D4; criteria 1 and 3; conditions
4, 7, 8 and 10 of the plan, condition 5 of the implementation).

The golden files are the bytes on every system (LF by .gitattributes); CI runs this on Linux
and Windows, and on macOS arm64 by workflow_dispatch. Rewrite them with INFRA_UPDATE_GOLDEN=1
and review the diff.
"""

import importlib
import os
import re
import string
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

from blueprints.blueprint_data import CATALOGS, DATA, blueprint, data, values
from infra.domain.blueprints import HEADER, Expansion, Target, expand
from infra.domain.blueprints.models import ParamValue
from infra.domain.results import Failed
from infra.domain.spec.canonical import spec_hash
from infra.domain.spec.check import check_stack_text
from infra.domain.spec.environment import StageFile, environment_rules

# The module, not the function the package exports under the same name.
expand_module = importlib.import_module("infra.domain.blueprints.expand")
GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "blueprints" / "data"
TARGET = Target(client="acme", project="shop", environment="dev")
VERSION = "0.1.0"  # a constant of the test, not infra.__version__ (assumption 1)
# Every parameter but cloud differs from its default (scaleway gives gaps, not bytes); cloud
# has none (P3 of Z1.3.10c).
CASES: dict[str, dict[str, ParamValue]] = {
    "defaults": values(),
    "custom": {
        "cloud": "aws",
        "region": "eu-west-1",
        "owner": "platform-team",
        "netStage": "on",
        "dataStage": "no",
        "dataClass": "personal",
        "cidr": "172.16.4.0/22",
        "egress": "nat",
        "postgresVersion": "16",
        "postgresSize": "medium",
        "postgresHighAvailability": True,
    },
}


def _expand(case: str) -> Expansion:
    return expand(DATA, CASES[case], TARGET, CATALOGS, tool_version=VERSION)


def test_the_custom_case_changes_every_parameter_but_cloud() -> None:
    defaults = {p.name: p.default for p in DATA.parameters if not p.required}
    custom = CASES["custom"]
    assert set(custom) == {p.name for p in DATA.parameters}
    assert all(custom[name] != value for name, value in defaults.items() if name in custom)
    assert all(custom[name] != CASES["defaults"][name] for name in ("region", "owner", "dataClass"))


@pytest.mark.parametrize("case", list(CASES))
def test_the_bytes_equal_the_golden_files(case: str) -> None:
    expansion = _expand(case)
    assert [s.stage for s in expansion.stages] == (
        ["net", "data"] if case == "defaults" else ["on", "no"]
    )
    for stage in expansion.stages:
        golden = GOLDEN / case / f"{stage.stage}.spec.yaml"
        if os.environ.get("INFRA_UPDATE_GOLDEN") == "1":
            golden.parent.mkdir(parents=True, exist_ok=True)
            golden.write_bytes(stage.content)
        assert stage.content == golden.read_bytes(), "run with INFRA_UPDATE_GOLDEN=1, review"
    assert expansion.warnings == ()
    assert (expansion.blueprint, expansion.version) == ("data", VERSION)


@pytest.mark.parametrize("case", list(CASES))
def test_two_expansions_give_the_same_bytes(case: str) -> None:
    assert [s.content for s in _expand(case).stages] == [s.content for s in _expand(case).stages]


@pytest.mark.parametrize("case", list(CASES))
def test_each_file_passes_the_checks_of_a_human_file(case: str) -> None:
    """Criterion 3 (``on`` and ``no``) and conditions 4 and 8 of the plan."""
    files = []
    for stage in _expand(case).stages:
        assert stage.path == f"projects/shop/envs/dev/stages/{stage.stage}/spec.yaml"
        stack, findings, parsed = check_stack_text(stage.content.decode("utf-8"), stage.path)
        assert findings == []
        assert stack == stage.stack
        assert stack is not None
        assert isinstance(stack.metadata.stage, str)
        assert stack.metadata.stage == stage.stage
        assert spec_hash(stack) == stage.spec_hash
        assert stack.metadata.blueprint is not None
        assert (stack.metadata.blueprint.name, stack.metadata.blueprint.version) == (
            "data",
            VERSION,
        )
        reader = YAML(typ="safe", pure=True)
        reader.version = (1, 1)
        dumped = stage.stack.model_dump(mode="json", by_alias=True, exclude_defaults=True)
        assert reader.load(stage.content.decode("utf-8")) == dumped
        files.append(StageFile(stage.path, (stack, findings, parsed)))
    assert environment_rules(files) == []


@pytest.mark.parametrize("case", list(CASES))
def test_the_header_is_fixed_ascii_without_parameters(case: str) -> None:
    """Condition 10: the same header for every value of the parameters."""
    printable = set(string.printable) - set("\t\n\r\x0b\x0c")
    for line in HEADER:
        assert set(line) <= printable
        assert line == line.rstrip()
        assert line.startswith("#")
        assert VERSION not in line
    for stage in _expand(case).stages:
        head = stage.content.decode("utf-8").splitlines()[: len(HEADER)]
        assert tuple(head) == HEADER
        header = "\n".join(head)
        for value in CASES[case].values():
            assert not re.search(rf"{re.escape(str(value))}", header), value


@pytest.mark.parametrize(
    ("client", "project", "environment"),
    [("Acme", "shop", "dev"), ("acme", "s", "dev"), ("acme", "shop", "project"), (1, "a", "b")],
)
def test_a_target_with_an_invalid_identifier(client: Any, project: Any, environment: Any) -> None:
    with pytest.raises(ValueError, match="not a valid identifier") as caught:
        Target(client, project, environment)
    assert "Acme" not in str(caught.value)


def test_errors_of_infra_are_value_errors_without_a_value(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="form of a release") as caught:
        expand(DATA, values(), TARGET, CATALOGS, tool_version="9.9.9-leak")
    assert "leak" not in str(caught.value)
    assert caught.value.__cause__ is None
    monkeypatch.setattr(expand_module, "SPEC_VARIANTS", {})
    with pytest.raises(ValueError, match="no variant of spec"):
        expand(DATA, values(), TARGET, CATALOGS, tool_version=VERSION)


def test_gaps_and_errors_of_parameters_give_no_bytes() -> None:
    with pytest.raises(Failed) as caught:
        expand(
            DATA, values(cloud="scaleway", region="fr-par"), TARGET, CATALOGS, tool_version=VERSION
        )
    assert {f.code for f in caught.value.findings} == {"BLUEPRINT-PLATFORM-001"}
    with pytest.raises(Failed) as caught:
        expand(DATA, values(owner=None), TARGET, CATALOGS, tool_version=VERSION)
    assert [f.code for f in caught.value.findings] == ["BLUEPRINT-PARAM-002"]


def test_a_finding_of_the_checks_moves_to_its_stage_without_a_file() -> None:
    """Condition 5: a reference to a component the stage of the network does not have."""
    value = data()
    value["stages"][1]["components"][0]["network"]["ref"]["component"] = "other"
    with pytest.raises(Failed) as caught:
        expand(blueprint(value), values(), TARGET, CATALOGS, tool_version=VERSION)
    (finding,) = caught.value.findings
    assert finding.code == "SPEC-REF-001"
    assert finding.location is not None
    assert finding.location.model_dump(exclude_none=True) == {
        "field": "stages.data.spec.components[0].network.ref"
    }
