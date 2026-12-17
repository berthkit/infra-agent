"""The classification of a change against the reference (plan Z1.3.10b, D4, D5; proof 2;
review r1, conditions 3-5)."""

from typing import Any, get_args

import pytest

from bootstrap.bootstrap_data import DEV_ROUTES, MONITORING_TEXT, PROJECT_TEXT, edit, specs
from field_syntax import check_fields, in_scope
from infra.cli.exit_codes import ExitCode, exit_code_for
from infra.domain.bootstrap import classify as c
from infra.domain.bootstrap import fields
from infra.domain.bootstrap.classify import ConfirmedReference, MissingReference, classify
from infra.domain.bootstrap.spec import BootstrapStack
from infra.domain.results import Blocked, Finding

PROJECT_FILE = "projects/shop/project.yaml"


def stack(stage: str = "bootstrap") -> BootstrapStack:
    return specs()[stage]


def variant(base: BootstrapStack, path: str, value: object) -> BootstrapStack:
    """``base`` with the value at ``path`` replaced (``None`` removes it), validated again."""
    data: dict[str, Any] = base.model_dump(mode="json", by_alias=True, exclude_defaults=True)
    *parents, last = path.split(".")
    node = data
    for step in parents:
        node = node[step]
    if value is None:
        del node[last]
    else:
        node[last] = value
    return BootstrapStack.model_validate(data)


def against(
    current: BootstrapStack, reference: BootstrapStack
) -> list[tuple[str, str, str | None]]:
    found = classify(current, ConfirmedReference(reference))
    return [(f.code, f.severity, f.location.field if f.location else None) for f in found]


@pytest.mark.parametrize("reason", get_args(c.MissingReason))
@pytest.mark.parametrize("stage", ["bootstrap", "bootstrap-dev"])
def test_no_confirmed_reference_blocks_whatever_the_change(
    reason: c.MissingReason, stage: str
) -> None:
    found = classify(stack(stage), MissingReference(reason))
    assert [(f.code, f.severity) for f in found] == [(c.REFERENCE, "blocked")]
    assert found[0].location is not None and found[0].location.path == PROJECT_FILE
    assert f"There is no confirmed reference of {stage}: " in found[0].message
    assert "infra verify and infra stage hold work despite this block" in found[0].message
    assert exit_code_for(found) == ExitCode.BLOCKED
    Blocked(*found)  # a block, never a failure


def test_the_four_reasons_have_their_own_message() -> None:
    reasons = get_args(c.MissingReason)
    messages = {classify(stack(), MissingReference(r))[0].message for r in reasons}
    assert len(messages) == len(reasons) == 4


def test_no_change_gives_nothing() -> None:
    assert classify(stack(), ConfirmedReference(stack())) == ()
    assert classify(stack("bootstrap-dev"), ConfirmedReference(stack("bootstrap-dev"))) == ()


ROLE = {"account": "111122223333", "permission_set": "InfraOperator"}
QA = {
    "production": False,
    "aws": {"account": "111122223333", "region": "eu-west-1"},
    "budget": {"amount": 5, "currency": "USD"},
}
TRUST_CHANGES = {
    "aws.account": (
        "spec.environments.dev.aws.account",
        "111122223333",
        "environments.dev.aws.account",
    ),
    "aws.region": (
        "spec.environments.dev.aws.region",
        "eu-central-1",
        "environments.dev.aws.region",
    ),
    "production": ("spec.environments.dev.production", True, "environments.dev.production"),
    "added environment": ("spec.environments.qa", QA, "environments.qa"),
    "removed environment": ("spec.environments.prod", None, "environments.prod"),
    "backend.account": ("spec.backend.account", "123456789012", "backend.account"),
    "backend.region": ("spec.backend.region", "eu-west-1", "backend.region"),
    "metadata.id": ("metadata.project", "other", "metadata.id"),
}


@pytest.mark.parametrize(
    ("path", "value", "field"), TRUST_CHANGES.values(), ids=TRUST_CHANGES.keys()
)
def test_a_change_of_a_trust_field_blocks(path: str, value: object, field: str) -> None:
    reference = stack()
    current = variant(reference, path, value)
    assert against(current, reference) == [(c.TRUST, "blocked", field)]
    (found,) = classify(current, ConfirmedReference(reference))
    assert in_scope(found)  # the field is written by hand here (plan Z1.3.9, R2-1)
    check_fields([found])
    assert exit_code_for([found]) == ExitCode.BLOCKED
    if field.startswith(("backend.", "metadata.")):  # condition 4
        assert "revert this change in project.yaml" in found.message
        assert "Generate and apply" not in found.message
    else:
        assert "Generate and apply the package of the stage bootstrap" in found.message


def _plan_assumers(base: BootstrapStack, roles: list[dict[str, str]]) -> BootstrapStack:
    return variant(base, "spec.identities.aws.plan_assumers", roles)


def test_adding_a_human_blocks_and_removing_one_says_the_cloud_still_trusts_it() -> None:
    reference = stack("bootstrap-dev")
    aws = reference.spec.identities.aws
    assert aws is not None
    old = [role.model_dump(exclude_defaults=True) for role in aws.plan_assumers]
    added = _plan_assumers(reference, sorted([*old, ROLE], key=lambda r: tuple(r.values())))
    field = "identities.aws.plan_assumers"
    assert against(added, reference) == [(c.TRUST, "blocked", field)]
    assert against(reference, added) == [(c.TRUST_REMOVED, "blocked", field)]
    (removed,) = classify(reference, ConfirmedReference(added))
    assert "still trusted by the roles in the cloud" in removed.message
    replaced = _plan_assumers(reference, [ROLE, *old[1:]])
    assert against(replaced, reference) == [
        (c.TRUST, "blocked", field),
        (c.TRUST_REMOVED, "blocked", field),
    ]


WARNINGS = {
    "owner": ("metadata.owner", "other-team", "metadata.owner"),
    "backend budget": ("spec.backend.budget.amount", 60, "backend.budget.amount"),
    "environment budget": (
        "spec.environments.prod.budget.amount",
        2,
        "environments.prod.budget.amount",
    ),
}


@pytest.mark.parametrize(("path", "value", "field"), WARNINGS.values(), ids=WARNINGS.keys())
def test_a_budget_or_the_owner_only_warns(path: str, value: object, field: str) -> None:
    reference = stack()
    current = variant(reference, path, value)
    assert against(current, reference) == [(c.CHANGE, "warning", field)]
    (found,) = classify(current, ConfirmedReference(reference))
    assert exit_code_for([found]) == ExitCode.OK
    # Condition 4: no promise without the reservation of the reference.
    assert "convenient" not in found.message
    assert "counts against the last confirmed reference" in found.message


def test_a_mixed_change_gives_both() -> None:
    reference = stack()
    current = variant(
        variant(reference, "metadata.owner", "x-team"), "spec.backend.region", "eu-west-1"
    )
    assert against(current, reference) == [
        (c.TRUST, "blocked", "backend.region"),
        (c.CHANGE, "warning", "metadata.owner"),
    ]


def test_a_difference_in_the_fixed_part_counts_as_trust() -> None:
    reference = stack()
    current = variant(reference, "spec.components", [{"name": "state"}])
    assert against(current, reference) == [(c.TRUST, "blocked", None)]
    (found,) = classify(current, ConfirmedReference(reference))
    assert "changed outside the fields of project.yaml" in found.message


def test_a_field_without_a_row_counts_as_trust(monkeypatch: pytest.MonkeyPatch) -> None:
    table = tuple(row for row in fields.FIELDS if row.field != "environments.*.aws.region")
    monkeypatch.setattr(c, "FIELDS", table)
    reference = stack()
    current = variant(reference, "spec.environments.dev.aws.region", "eu-central-1")
    assert against(current, reference) == [(c.TRUST, "blocked", None)]
    # A field with a row next to it does not hide the unexplained difference.
    both = variant(current, "metadata.owner", "x-team")
    assert against(both, reference) == [
        (c.TRUST, "blocked", None),
        (c.CHANGE, "warning", "metadata.owner"),
    ]


def test_another_hash_without_a_field_difference_blocks() -> None:
    """Condition 3, without a monkeypatch: the same entries in another order."""
    reference = stack()
    aws = reference.spec.identities.aws
    assert aws is not None
    shuffled = aws.model_copy(update={"plan_assumers": aws.plan_assumers[::-1]})
    identities = reference.spec.identities.model_copy(update={"aws": shuffled})
    current = reference.model_copy(
        update={"spec": reference.spec.model_copy(update={"identities": identities})}
    )
    assert against(current, reference) == [(c.TRUST, "blocked", None)]
    assert against(reference, current) == [(c.TRUST, "blocked", None)]


def test_a_reference_of_another_stage_is_a_value_error() -> None:
    with pytest.raises(ValueError, match="another stage"):
        classify(stack("bootstrap-dev"), ConfirmedReference(stack("bootstrap-prod")))


def _text(found: tuple[Finding, ...]) -> str:
    return "".join(f.model_dump_json() for f in found)


def test_findings_carry_no_value_of_project_yaml() -> None:
    """Condition 5: a role with a name one can recognise, added and removed."""
    reference = stack()
    aws = reference.spec.identities.aws
    assert aws is not None
    old = [role.model_dump(exclude_defaults=True) for role in aws.break_glass]
    sentinel = {"account": "111122223333", "role": "qqsentinel/QqSentinelRole"}
    current = variant(reference, "spec.identities.aws.break_glass", [*old, sentinel])
    current = variant(current, "spec.environments.dev.aws.region", "eu-central-1")
    current = variant(current, "metadata.owner", "qqsentinel-owner")
    for found in (
        classify(current, ConfirmedReference(reference)),
        classify(reference, ConfirmedReference(current)),
    ):
        text = _text(found).lower()
        assert len(found) == 3
        for value in ("qqsentinel", "111122223333", "eu-central-1", "eu-west-1"):
            assert value not in text


# --- notification routes only warn (plan Z1.3.7, D5; ADR-033; review r1, condition 7) -----

PROJECT_LIST = ["monitoring.allowed_recipients.addresses", "monitoring.allowed_recipients.domains"]
PROJECT_ROUTES = "monitoring.routes"
DEV_OWN = "environments.dev.monitoring.routes"
NO_DEV_ROUTES = MONITORING_TEXT.replace(DEV_ROUTES, "")


def _warned(current: str, reference: str, stage: str) -> list[tuple[str, str, str | None]]:
    return against(specs(current)[stage], specs(reference)[stage])


def _warnings(*fields_: str) -> list[tuple[str, str, str | None]]:
    return [(c.CHANGE, "warning", field) for field in sorted(fields_)]


@pytest.mark.parametrize("stage", ["bootstrap", "bootstrap-dev", "bootstrap-prod"])
def test_adding_or_removing_the_whole_section_only_warns(stage: str) -> None:
    own = [] if stage == "bootstrap-prod" else [DEV_OWN]
    want = _warnings(*PROJECT_LIST, PROJECT_ROUTES, *own)
    assert _warned(MONITORING_TEXT, PROJECT_TEXT, stage) == want
    assert _warned(PROJECT_TEXT, MONITORING_TEXT, stage) == want


@pytest.mark.parametrize("stage", ["bootstrap", "bootstrap-dev"])
def test_adding_or_removing_an_environment_s_routes_only_warns(stage: str) -> None:
    assert _warned(MONITORING_TEXT, NO_DEV_ROUTES, stage) == _warnings(DEV_OWN)
    assert _warned(NO_DEV_ROUTES, MONITORING_TEXT, stage) == _warnings(DEV_OWN)


@pytest.mark.parametrize("stage", ["bootstrap", "bootstrap-dev"])
def test_adding_or_removing_the_list_only_warns(stage: str) -> None:
    """A project without a list fails its rules, so the reference is made by hand."""
    reference = specs(MONITORING_TEXT)[stage]
    without = variant(reference, "spec.monitoring.allowed_recipients", None)
    assert against(without, reference) == _warnings(*PROJECT_LIST)
    assert against(reference, without) == _warnings(*PROJECT_LIST)


CHANGES = {
    "project route": (("ops@example.com", "ops2@example.com"), [PROJECT_ROUTES]),
    "own route": (("dev-alerts@example.com", "dev@example.com"), [DEV_OWN]),
    "domain": (('["example.com"]', '["example.com", "example.org"]'), [PROJECT_LIST[1]]),
    "address": (
        ('["oncall@partner.example"]', '["oncall@partner.example", "x@other.example"]'),
        [PROJECT_LIST[0]],
    ),
}


@pytest.mark.parametrize(("change", "want"), CHANGES.values(), ids=CHANGES.keys())
def test_a_change_of_a_route_or_the_list_only_warns(
    change: tuple[str, str], want: list[str]
) -> None:
    changed = edit(change, text=MONITORING_TEXT)
    found = classify(
        specs(changed)["bootstrap"], ConfirmedReference(specs(MONITORING_TEXT)["bootstrap"])
    )
    assert [
        (f.code, f.severity, f.location.field if f.location else None) for f in found
    ] == _warnings(*want)
    assert exit_code_for(found) == ExitCode.OK
    assert "a notification route or the list of allowed recipients" in found[0].message
    assert all(value not in _text(found) for value in ("ops", "dev@", "example", "x@other"))
