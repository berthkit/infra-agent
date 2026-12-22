"""The scope of a run report against the context of a call (plan Z1.8.3e, D4, A4, W1)."""

import re
from typing import Any

import pytest

from infra.domain.results import Finding
from infra.domain.run.scope import RUN_CONTEXT, scope_finding, stage_dir_finding
from run_reports import report

# The report: client shop, project web, environment prod, stage data.
SAME: dict[str, Any] = {"client": "shop", "project": "web", "environment": "prod", "stage": "data"}
REPORT_VALUES = ("shop", "web", "prod", "data")


def _shows_no_value(finding: Finding) -> None:
    words = set(re.findall(r"[a-z0-9-]+", finding.message))
    assert words.isdisjoint(REPORT_VALUES), finding.message
    assert finding.location is None


@pytest.mark.parametrize(
    ("changes", "level"),
    [
        ({"client": "other"}, "client"),
        ({"project": "api"}, "project"),
        ({"environment": "dev"}, "environment"),
        ({"stage": "app"}, "stage"),
        ({"client": "other", "project": "api"}, "client"),
    ],
)
def test_another_level_blocks_and_names_only_the_level(changes: dict[str, Any], level: str) -> None:
    found = scope_finding(report(), **(SAME | changes))
    assert found is not None
    assert (found.code, found.severity, found.source) == (RUN_CONTEXT, "blocked", "run")
    assert f"another {level} " in found.message
    _shows_no_value(found)


@pytest.mark.parametrize(
    "given",
    [
        SAME,
        {"client": "shop", "project": None, "environment": None, "stage": None},
        {"client": "shop", "project": "web", "environment": None, "stage": None},
        {"client": "shop", "project": "web", "environment": "prod", "stage": None},
    ],
)
def test_levels_the_context_does_not_give_pass(given: dict[str, Any]) -> None:
    assert scope_finding(report(), **given) is None


def test_the_bootstrap_stage_of_the_project() -> None:
    boot = report(environment=None, stage="bootstrap", requirements=[])
    at_boot: dict[str, Any] = {
        "client": "shop",
        "project": "web",
        "environment": None,
        "stage": "bootstrap",
    }
    assert scope_finding(boot, **at_boot) is None
    found = scope_finding(boot, **(at_boot | {"environment": "prod", "stage": None}))
    assert found is not None and "another environment " in found.message
    found = scope_finding(report(), **at_boot)
    assert found is not None and "another stage " in found.message


def test_the_directory_of_the_stage() -> None:
    found = stage_dir_finding()
    assert (found.code, found.severity, found.location) == (RUN_CONTEXT, "blocked", None)
    assert "directory of the stage" in found.message
