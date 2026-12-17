"""The bootstrap stages' specification (plan Z1.3.10b, D3, D6, D7, D9; proofs 1 and 3)."""

import json
import os
from pathlib import Path

import pytest
from pydantic import BaseModel

from bootstrap.bootstrap_data import (
    MONITORING_TEXT,
    PROJECT_TEXT,
    STAGES,
    edit,
    environment,
    hashes,
    project_of,
    specs,
    tenancy,
    with_environments,
)
from infra.domain.bootstrap import spec as b
from infra.domain.bootstrap.spec import (
    BootstrapStack,
    bootstrap_problems,
    bootstrap_spec,
    bootstrap_stages,
)
from infra.domain.spec.canonical import canonical_json
from infra.domain.tenancy.models import Environment

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "bootstrap"


def test_the_fixture_has_three_bootstrap_stages() -> None:
    assert bootstrap_stages(tenancy()) == STAGES


@pytest.mark.parametrize("stage", STAGES)
def test_the_canonical_form_matches_its_golden(stage: str) -> None:
    """Bytes of the canonical form (LF, no timestamps): the future inputs file (Z1.5.8a)."""
    actual = canonical_json(specs()[stage])
    path = GOLDEN / f"{stage}.json"
    if os.environ.get("INFRA_UPDATE_GOLDEN") == "1":
        path.parent.mkdir(exist_ok=True)
        path.write_text(actual, encoding="utf-8", newline="\n")
        pytest.fail("Bootstrap golden rewritten; review the diff, then run without it.")
    with path.open(encoding="utf-8", newline="") as file:
        assert file.read() == actual, (
            f"The canonical form of {stage} changed: every project's bootstrap goes back to "
            "rolled out (ADR-022). If intended, run with INFRA_UPDATE_GOLDEN=1."
        )


# --- proof 1: the lists of humans and spec_hash (D6; review r1, condition 7) ---------------

PLAN = '      - {account: "123456789012", permission_set: "InfraOperator"}\n'
ADMIN = '      - {account: "012345678901", permission_set: "AdministratorAccess"}\n'
READER = '      - {account: "123456789012", role: "ci/infra-reader"}\n'
GLASS = '      - {account: "012345678901", permission_set: "InfraBreakGlass"}\n'
APPLY_HEAD = "    apply:\n"
ADMINS_HEAD = "    bootstrap_admins:\n"
GLASS_HEAD = "    break_glass:\n"
NEW_PLAN = '      - {account: "111122223333", permission_set: "InfraOperator"}\n'
NEW_GLASS = '      - {account: "111122223333", permission_set: "InfraBreakGlass"}\n'

# Each list with one entry more than the fixture, a valid file: an entry of apply and of
# bootstrap_admins must also be in plan_assumers (TENANCY-ROLE-001), so they take one that is.
ADDED = {
    "plan_assumers": edit((READER, READER + NEW_PLAN)),
    "apply": edit((APPLY_HEAD + PLAN, APPLY_HEAD + PLAN + READER)),
    "bootstrap_admins": edit((ADMINS_HEAD + ADMIN, ADMINS_HEAD + ADMIN + PLAN)),
    "break_glass": edit((GLASS_HEAD + GLASS, GLASS_HEAD + GLASS + NEW_GLASS)),
}
# One entry of the list removed, from a file where that leaves the list valid.
REMOVED = {
    "plan_assumers": (PROJECT_TEXT, edit((READER, ""))),
    "apply": (ADDED["apply"], edit((APPLY_HEAD + PLAN, APPLY_HEAD), text=ADDED["apply"])),
    "bootstrap_admins": (
        ADDED["bootstrap_admins"],
        edit((ADMINS_HEAD + ADMIN, ADMINS_HEAD), text=ADDED["bootstrap_admins"]),
    ),
    "break_glass": (
        ADDED["break_glass"],
        edit((GLASS_HEAD + GLASS, GLASS_HEAD), text=ADDED["break_glass"]),
    ),
}


@pytest.mark.parametrize("name", b.IDENTITY_LISTS)
def test_adding_a_human_changes_the_spec_hash_of_every_stage(name: str) -> None:
    before, after = hashes(), hashes(ADDED[name])
    assert set(before) == set(after) == set(STAGES)
    assert all(before[stage] != after[stage] for stage in STAGES)
    # The other three lists are as they were: only this one changed.
    old, new = (specs()["bootstrap"].spec.identities.aws, specs(ADDED[name])["bootstrap"].spec)
    assert old is not None and new.identities.aws is not None
    changed = [n for n in b.IDENTITY_LISTS if getattr(old, n) != getattr(new.identities.aws, n)]
    assert changed == [name]


@pytest.mark.parametrize("name", b.IDENTITY_LISTS)
def test_removing_a_human_changes_the_spec_hash_of_every_stage(name: str) -> None:
    before, after = (hashes(text) for text in REMOVED[name])
    assert all(before[stage] != after[stage] for stage in STAGES)


NEUTRAL = {
    "order of entries": ((PLAN + ADMIN, ADMIN + PLAN),),
    "comment": (("identities:\n", "identities:  # who may do what\n"),),
    "order of keys": (
        (
            '{account: "123456789012", role: "ci/infra-reader"}',
            '{role: "ci/infra-reader", account: "123456789012"}',
        ),
        ("    production: false\n", "    production: false  # dev\n"),
    ),
    "quotes": (
        (
            '{account: "012345678901", permission_set: "InfraBreakGlass"}',
            "{account: '012345678901', permission_set: InfraBreakGlass}",
        ),
        ('  owner: "platform-team"', "  owner: platform-team"),
    ),
    "notation of an amount": (("amount: 300,", "amount: 0x12C,"),),
}


@pytest.mark.parametrize("changes", NEUTRAL.values(), ids=NEUTRAL.keys())
def test_the_writing_of_project_yaml_does_not_change_the_spec_hash(
    changes: tuple[tuple[str, str], ...],
) -> None:
    assert hashes(edit(*changes)) == hashes()


# --- the projection (D7) -----------------------------------------------------------------


def test_an_environment_stage_holds_its_environment_without_the_backend_budget() -> None:
    dev = specs()["bootstrap-dev"]
    assert set(dev.spec.environments) == {"dev"}
    assert dev.spec.backend.budget is None
    assert '"budget"' not in canonical_json(dev.spec.backend)
    whole = specs()["bootstrap"]
    assert set(whole.spec.environments) == {"dev", "prod"}
    assert whole.spec.backend.budget is not None
    assert whole.spec.backend.budget.amount == 50


def test_a_budget_of_one_environment_changes_its_stage_and_bootstrap_only() -> None:
    before = hashes()
    after = hashes(edit(("amount: 1000,", "amount: 1200,")))
    assert [stage for stage in STAGES if before[stage] != after[stage]] == [
        "bootstrap",
        "bootstrap-prod",
    ]


def test_the_client_comes_from_client_yaml_and_the_owner_from_project_yaml() -> None:
    metadata = specs()["bootstrap-prod"].metadata
    assert (metadata.client, metadata.project, metadata.stage, metadata.owner) == (
        "acme",
        "shop",
        "bootstrap-prod",
        "platform-team",
    )


def test_environments_in_the_backend_account_have_no_stage_of_their_own() -> None:
    own = tenancy()
    backend = own.project.backend.account
    one = with_environments(own, dev=environment(backend), prod=environment(backend))
    assert bootstrap_stages(one) == ("bootstrap",)
    assert set(bootstrap_spec(one, "bootstrap").spec.environments) == {"dev", "prod"}
    with pytest.raises(ValueError, match="not a bootstrap stage of this project"):
        bootstrap_spec(one, "bootstrap-dev")


@pytest.mark.parametrize("stage", ["net", "bootstrap-qa", "bootstrap-", "Bootstrap", ""])
def test_a_stage_outside_the_list_is_a_value_error(stage: str) -> None:
    with pytest.raises(ValueError, match="not a bootstrap stage of this project"):
        bootstrap_spec(tenancy(), stage)


def test_an_environment_without_aws_has_no_stage_of_its_own() -> None:
    """Plan Z1.2.8b, D18, W13: the RuntimeError of D9 is gone; the environment of the EU
    provider alone is in bootstrap, with a null section aws, and has no stage of its own."""
    own = tenancy()
    budget = own.project.environments["prod"].budget
    eu = Environment.model_validate(
        {
            "production": True,
            "scaleway": {"project_id": "0b000000-0000-4000-8000-000000000001", "region": "fr-par"},
            "budget": budget.model_dump(),
        }
    )
    other = with_environments(own, prod=eu)
    assert bootstrap_stages(other) == ("bootstrap", "bootstrap-dev")
    stack = b.bootstrap_projection(other, "bootstrap")
    assert stack.spec.environments["prod"].aws is None
    assert b.eu_places(stack) == ["environments.prod.scaleway"]


def test_identities_without_aws_give_a_null_section() -> None:
    """Assumption 6: the project rules require identities.aws; without them the section is
    null in the specification, not a list made up."""
    own = tenancy()
    none = project_of(own, identities=own.project.identities.model_copy(update={"aws": None}))
    stack = bootstrap_spec(none, "bootstrap")
    assert stack.spec.identities.aws is None
    assert '"identities":{"aws":null}' in canonical_json(stack)


# --- proof 3 and the fixed part (review r1, condition 2) -----------------------------------


@pytest.mark.parametrize(
    ("stage", "components"),
    [
        ("bootstrap", ["log", "state", "trail"]),
        ("bootstrap-dev", ["trail"]),
        ("bootstrap-prod", ["trail"]),
    ],
)
def test_the_bootstrap_stages_hold_their_reserved_components(
    stage: str, components: list[str]
) -> None:
    stack = specs()[stage]
    assert [component.name for component in stack.spec.components] == components
    assert bootstrap_problems(stack) == []
    assert BootstrapStack.model_validate(json.loads(canonical_json(stack))) == stack


def test_the_components_of_the_stages_are_the_reserved_ones() -> None:
    from infra.domain.naming import BOOTSTRAP_COMPONENTS

    assert set(b.PROJECT_COMPONENTS) | set(b.ENVIRONMENT_COMPONENTS) == BOOTSTRAP_COMPONENTS
    assert list(b.PROJECT_COMPONENTS) == sorted(b.PROJECT_COMPONENTS)
    assert list(b.ENVIRONMENT_COMPONENTS) == sorted(b.ENVIRONMENT_COMPONENTS)


def _models(model: type[BaseModel]) -> list[type[BaseModel]]:
    found = [model]
    for info in model.model_fields.values():
        for arg in _types(info.annotation):
            if isinstance(arg, type) and issubclass(arg, BaseModel) and arg not in found:
                found.extend(m for m in _models(arg) if m not in found)
    return found


def _types(tp: object) -> list[object]:
    args = getattr(tp, "__args__", ())
    return [tp, *(t for arg in args for t in _types(arg))]


def test_no_field_has_a_default_but_the_backend_budget_and_an_entrys_kind() -> None:
    """canonical_json leaves out fields equal to their default, which would take them out of
    spec_hash (review r1, condition 2). AwsRole's two optional names: exactly one is set."""
    defaults = sorted(
        f"{model.__name__}.{name}"
        for model in _models(BootstrapStack)
        for name, info in model.model_fields.items()
        if not info.is_required()
    )
    # The sections of the EU provider are absent from a project without them, so its
    # spec_hash stays (plan Z1.2.8b, W15).
    # So are the sections monitoring and the list of allowed recipients; an empty list of
    # domains or addresses equals its default, the other list is not empty (plan Z1.3.7, D4).
    assert defaults == [
        "AllowedRecipients.addresses",
        "AllowedRecipients.domains",
        "AwsRole.permission_set",
        "AwsRole.role",
        "BootstrapBackend.budget",
        "BootstrapEnvironment.monitoring",
        "BootstrapEnvironment.scaleway",
        "BootstrapIdentities.scaleway",
        "BootstrapMonitoring.allowed_recipients",
        "BootstrapSpec.monitoring",
    ]


FIXED = {
    "apiVersion": {"api_version": "infra/v1"},
    "kind": {"kind": "Stack"},
    "metadata.client": {"metadata": {"client": "other"}},
    "metadata.stage": {"metadata": {"stage": "bootstrap-x"}},
    "spec.components": {"spec": {"components": ()}},
}


@pytest.mark.parametrize("update", FIXED.values(), ids=FIXED.keys())
def test_every_element_of_the_fixed_part_is_in_the_canonical_form(
    update: dict[str, object],
) -> None:
    stack = specs()["bootstrap"]
    ((key, value),) = update.items()
    if isinstance(value, dict):
        value = getattr(stack, key).model_copy(update=value)
    changed = stack.model_copy(update={key: value})
    assert canonical_json(changed) != canonical_json(stack)


# --- bootstrap_problems -------------------------------------------------------------------


def _with_spec(stack: BootstrapStack, **update: object) -> BootstrapStack:
    return stack.model_copy(update={"spec": stack.spec.model_copy(update=update)})


def test_problems_of_inconsistent_specifications() -> None:
    whole, dev = specs()["bootstrap"], specs()["bootstrap-dev"]
    backend_without = whole.spec.backend.model_copy(update={"budget": None})
    aws = whole.spec.identities.aws
    assert aws is not None
    unsorted = whole.spec.identities.model_copy(
        update={"aws": aws.model_copy(update={"plan_assumers": aws.plan_assumers[::-1]})}
    )
    cases = {
        "the components are not those of the stage bootstrap": _with_spec(
            whole, components=dev.spec.components
        ),
        "the stage bootstrap needs the backend's budget": _with_spec(
            whole, backend=backend_without
        ),
        "the components are not those of an environment's bootstrap stage": _with_spec(
            dev, components=whole.spec.components
        ),
        "an environment's bootstrap stage has no backend budget": _with_spec(
            dev, backend=whole.spec.backend
        ),
        "an environment's bootstrap stage holds its own environment only": _with_spec(
            dev, environments=whole.spec.environments
        ),
        "the lists of humans are not sorted": _with_spec(whole, identities=unsorted),
    }
    for problem, stack in cases.items():
        assert bootstrap_problems(stack) == [problem]
    dev_aws = dev.spec.environments["dev"].aws
    assert dev_aws is not None
    in_backend = dev_aws.model_copy(update={"account": whole.spec.backend.account})
    env = dev.spec.environments["dev"].model_copy(update={"aws": in_backend})
    assert bootstrap_problems(_with_spec(dev, environments={"dev": env})) == [
        "an environment in the backend's account has no bootstrap stage"
    ]
    other = dev.model_copy(update={"metadata": dev.metadata.model_copy(update={"stage": "net"})})
    assert bootstrap_problems(other) == ["the stage is not a bootstrap stage"]


# --- notification routes (plan Z1.3.7, D4; review r1, condition 6) ------------------------


def test_a_project_without_the_section_has_no_key_monitoring() -> None:
    """Condition 6 a: the goldens above prove the bytes; no stage holds the key."""
    for stage, stack in specs().items():
        assert '"monitoring"' not in canonical_json(stack), stage


def test_the_section_changes_the_spec_hash_of_every_stage() -> None:
    """Condition 6 b: bootstrap and every bootstrap-<env>, also prod without own routes."""
    before, after = hashes(), hashes(MONITORING_TEXT)
    assert set(before) == set(after) == set(STAGES)
    assert all(before[stage] != after[stage] for stage in STAGES)


def test_writings_equal_to_the_default_keep_the_spec_hash() -> None:
    """Condition 6 c, d: an explicit empty list next to a non-empty one; monitoring: null."""
    only_domains = edit(('    addresses: ["oncall@partner.example"]\n', ""), text=MONITORING_TEXT)
    only_domains = edit(("oncall@partner.example", "oncall@example.com"), text=only_domains)
    explicit = edit(
        ('    domains: ["example.com"]\n', '    domains: ["example.com"]\n    addresses: []\n'),
        text=only_domains,
    )
    assert hashes(explicit) == hashes(only_domains)
    assert hashes(PROJECT_TEXT + "monitoring: null\n") == hashes()


def test_the_order_of_routes_and_lists_does_not_change_the_spec_hash() -> None:
    first = '    - {type: "email", address: "ops@example.com"}\n'
    second = '    - {type: "email", address: "oncall@partner.example"}\n'
    swapped = edit((first + second, second + first), text=MONITORING_TEXT)
    more = edit(('["example.com"]', '["example.org", "example.com"]'), text=MONITORING_TEXT)
    more_swapped = edit(('["example.com"]', '["example.com", "example.org"]'), text=MONITORING_TEXT)
    assert hashes(swapped) == hashes(MONITORING_TEXT)
    assert hashes(more) == hashes(more_swapped)
    routes = specs(swapped)["bootstrap"].spec.monitoring
    assert routes is not None
    assert [r.address for r in routes.routes] == ["oncall@partner.example", "ops@example.com"]


def test_an_environment_s_routes_are_in_its_own_stage_and_bootstrap_only() -> None:
    stacks = specs(MONITORING_TEXT)
    assert stacks["bootstrap"].spec.environments["dev"].monitoring is not None
    assert stacks["bootstrap-dev"].spec.environments["dev"].monitoring is not None
    assert stacks["bootstrap-prod"].spec.environments["prod"].monitoring is None
    assert all(stack.spec.monitoring is not None for stack in stacks.values())


def test_unsorted_routes_or_lists_are_a_problem() -> None:
    whole = specs(MONITORING_TEXT)["bootstrap"]
    assert bootstrap_problems(whole) == []
    section = whole.spec.monitoring
    assert section is not None and section.allowed_recipients is not None
    problem = ["the routes or the allowed recipients are not sorted"]
    routes = section.model_copy(update={"routes": section.routes[::-1]})
    assert bootstrap_problems(_with_spec(whole, monitoring=routes)) == problem
    two = section.allowed_recipients.model_copy(update={"domains": ("x.example", "a.example")})
    listed = section.model_copy(update={"allowed_recipients": two})
    assert bootstrap_problems(_with_spec(whole, monitoring=listed)) == problem
    dev = whole.spec.environments["dev"]
    assert dev.monitoring is not None
    own = dev.monitoring.model_copy(update={"routes": (section.routes[-1], *dev.monitoring.routes)})
    env = dev.model_copy(update={"monitoring": own})  # ops@ before dev-alerts@: unsorted
    environments = {**whole.spec.environments, "dev": env}
    assert bootstrap_problems(_with_spec(whole, environments=environments)) == problem
