"""Statuses of a stage and the key of its state (plan Z1.11.7a, D8, D18)."""

import pytest

from infra.domain.stage import STATUSES, state_key


def test_eight_statuses_in_the_order_of_adr_013() -> None:
    assert STATUSES == (
        "planned",
        "expanded",
        "spec-approved",
        "package-ready",
        "applied",
        "verified",
        "held",
        "retired",
    )


def test_state_key_of_both_forms() -> None:
    assert state_key("shop", None, "bootstrap") == "shop/_bootstrap.tfstate"
    assert state_key("shop", "prod", "data") == "shop/prod/data.tfstate"
    assert state_key("shop", "prod", "bootstrap-prod") == "shop/prod/bootstrap-prod.tfstate"


@pytest.mark.parametrize(
    ("project", "environment", "stage"),
    [
        ("shop", None, "data"),  # no environment for an ordinary stage
        ("shop", "prod", "bootstrap"),  # an environment for the project's bootstrap
        ("shop", "project", "data"),  # reserved environment
        ("Shop", "prod", "data"),
        ("shop", "prod", "../data"),
        ("shop", "prod", "x"),
        # The pairs of the tags of a stage (plan Z1.5.3c, D7).
        ("shop", "prod", "bootstrap-staging"),
        ("shop", "prod", "bootstrapx"),
        ("shop", "prod", "bootstrap-"),
        ("shop", None, "bootstrap-prod"),
    ],
)
def test_state_key_rejects_input_that_names_no_stage(
    project: str, environment: str | None, stage: str
) -> None:
    with pytest.raises(ValueError, match=r"must|environment|belongs|bootstrap"):
        state_key(project, environment, stage)
