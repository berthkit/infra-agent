"""The part of the EU provider in the bootstrap's specification (plan Z1.2.8b, D18, D19;
conditions W12, W13, W16-W19): the projection, spec_hash, the classification and the block
``BOOTSTRAP-PLATFORM-001``."""

import dataclasses
from pathlib import Path
from typing import Any

import pytest

import infra.app
from bootstrap.bootstrap_data import (
    SCW_CLIENT_TEXT,
    SCW_PROJECT_TEXT,
    SCW_STAGES,
    edit,
    scw_specs,
    tenancy,
)
from infra.cli.exit_codes import ExitCode, exit_code_for
from infra.domain.bootstrap.classify import TRUST, TRUST_REMOVED, ConfirmedReference, classify
from infra.domain.bootstrap.spec import (
    PLATFORM,
    BootstrapStack,
    bootstrap_problems,
    bootstrap_projection,
    bootstrap_spec,
    bootstrap_stages,
)
from infra.domain.results import Blocked
from infra.domain.spec.canonical import canonical_json, spec_hash
from infra.domain.tenancy.models import Project

# The package, not src/: the image's test stage has the installed wheel and no source tree.
APP = Path(infra.app.__file__).resolve().parent
ORG = "0a000000-0000-4000-8000-000000000001"
U1, U2, U3 = (f"0c000000-0000-4000-8000-00000000000{n}" for n in (1, 2, 3))
OTHER = "0c000000-0000-4000-8000-00000000000a"
APP_ID = "0d000000-0000-4000-8000-000000000001"
EU_ENV = (
    '  eu:\n    production: true\n    scaleway: {project_id: "0b000000-0000-4000-8000-'
    '000000000001", region: "fr-par"}\n    budget: {amount: 400, currency: "USD"}\n'
)
EU_IDS = (
    "  scaleway:\n    organization_id"
    + SCW_PROJECT_TEXT.split("  scaleway:\n    organization_id")[1]
)
# The scaleway fixture without the part of the EU provider: a valid project of AWS alone.
WITHOUT_EU = edit((EU_ENV, ""), (EU_IDS, ""), text=SCW_PROJECT_TEXT)


def bootstrap(text: str = SCW_PROJECT_TEXT) -> BootstrapStack:
    return scw_specs(text)["bootstrap"]


def changed(path: str, value: object) -> BootstrapStack:
    """The projection of bootstrap with one value of project.yaml replaced (``a.0.b``); the
    rules of the files are not under test here, the projection is."""
    own = tenancy(SCW_PROJECT_TEXT, SCW_CLIENT_TEXT)
    root: dict[str, Any] = own.project.model_dump(mode="json", by_alias=True, exclude_none=True)
    node: Any = root
    *parents, last = path.split(".")
    for step in parents:
        node = node[int(step)] if step.isdigit() else node[step]
    if value is None:
        del node[last]
    else:
        node[int(last) if last.isdigit() else last] = value
    project = Project.model_validate(root)
    return bootstrap_projection(dataclasses.replace(own, project=project), "bootstrap")


def test_the_part_is_in_bootstrap_only_sorted_and_without_application_id() -> None:
    stacks = scw_specs()
    assert tuple(stacks) == SCW_STAGES  # eu has no stage of its own
    eu = stacks["bootstrap"].spec.identities.scaleway
    assert eu is not None and eu.organization_id == ORG
    assert [user.user_id for user in eu.operators] == [U1, U2]  # the fixture lists U2 first
    assert stacks["bootstrap"].spec.environments["eu"].aws is None
    assert stacks["bootstrap"].spec.environments["dev"].scaleway is None
    for stack in stacks.values():
        assert APP_ID not in canonical_json(stack)
    assert "scaleway" not in canonical_json(stacks["bootstrap-dev"])
    # Absent sections are left out (W15).
    assert '"scaleway"' not in canonical_json(bootstrap(WITHOUT_EU))


TRUST_FIELDS = {
    "operator": ("identities.scaleway.operators.0.user_id", OTHER),
    "apply": ("identities.scaleway.apply.0.user_id", U2),
    "admin": ("identities.scaleway.bootstrap_admins.0.user_id", OTHER),
    "organization": ("identities.scaleway.organization_id", OTHER),
    "project": ("environments.eu.scaleway.project_id", OTHER),
    "region": ("environments.eu.scaleway.region", "nl-ams"),
}


@pytest.mark.parametrize(("path", "value"), TRUST_FIELDS.values(), ids=TRUST_FIELDS.keys())
def test_a_trust_field_of_the_eu_provider_changes_the_spec_hash(path: str, value: str) -> None:
    """W12: every field of the class trust is in spec_hash of bootstrap."""
    assert spec_hash(changed(path, value)) != spec_hash(bootstrap())


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("identities.scaleway.operators.0.application_id", None),
        ("identities.scaleway.operators.0.application_id", OTHER),
        ("identities.scaleway.operators.1.application_id", OTHER),
    ],
    ids=["removed", "changed", "added"],
)
def test_application_id_changes_nothing(path: str, value: str | None) -> None:
    """W12, W19: an output field, outside spec_hash; the classification gives nothing."""
    reference, current = bootstrap(), changed(path, value)
    assert spec_hash(current) == spec_hash(reference)
    assert classify(current, ConfirmedReference(reference)) == ()


def _codes(current: BootstrapStack, reference: BootstrapStack) -> list[tuple[str, str | None]]:
    found = classify(current, ConfirmedReference(reference))
    assert exit_code_for(found) == ExitCode.BLOCKED
    return [(f.code, f.location.field if f.location else None) for f in found]


@pytest.mark.parametrize("name", ["operators", "apply", "bootstrap_admins"])
def test_a_human_of_the_eu_provider_added_or_removed(name: str) -> None:
    """W12, W19: removing a user is BOOTSTRAP-TRUST-002, adding one BOOTSTRAP-TRUST-001."""
    reference = bootstrap()
    lists = reference.spec.identities.scaleway
    assert lists is not None
    more = [*({"user_id": u.user_id} for u in getattr(lists, name)), {"user_id": OTHER}]
    added = changed(f"identities.scaleway.{name}", more)
    field = f"identities.scaleway.{name}"
    assert _codes(added, reference) == [(TRUST, field)]
    assert _codes(reference, added) == [(TRUST_REMOVED, field)]


def test_removing_the_whole_section_removes_every_human() -> None:
    """W19: identities.scaleway gone from a reference that had it gives BOOTSTRAP-TRUST-002
    for each list, and no difference outside the fields."""
    found = _codes(bootstrap(WITHOUT_EU), bootstrap())
    for name in ("operators", "apply", "bootstrap_admins"):
        assert (TRUST_REMOVED, f"identities.scaleway.{name}") in found
    assert (TRUST, None) not in found


def test_the_transition_to_the_eu_provider_blocks_until_it_is_reverted() -> None:
    """W18: a confirmed reference of the AWS project and a specification with the part of
    the EU provider never give () or a warning alone; reverted, the hash is the reference's."""
    reference = bootstrap(WITHOUT_EU)
    found = _codes(bootstrap(), reference)
    assert (TRUST, "environments.eu") in found
    assert (TRUST, None) not in found
    with pytest.raises(Blocked) as caught:
        bootstrap_spec(tenancy(SCW_PROJECT_TEXT, SCW_CLIENT_TEXT), "bootstrap")
    assert [f.code for f in caught.value.findings] == [PLATFORM]
    reverted = bootstrap_spec(tenancy(WITHOUT_EU, SCW_CLIENT_TEXT), "bootstrap")
    assert spec_hash(reverted) == spec_hash(reference)
    assert classify(reverted, ConfirmedReference(reference)) == ()


def test_a_section_added_to_an_environment_is_explained_by_its_rows() -> None:
    """The section scaleway of an environment that had none: its fields, nothing else."""
    reference = changed("environments.eu", {**_eu_without_section(), "aws": _aws()})
    current = changed("environments.eu", {**_eu_without_section(), "aws": _aws(), **_eu_section()})
    assert _codes(current, reference) == [
        (TRUST, "environments.eu.scaleway.project_id"),
        (TRUST, "environments.eu.scaleway.region"),
    ]


def _eu_without_section() -> dict[str, object]:
    return {"production": True, "budget": {"amount": 400, "currency": "USD"}}


def _aws() -> dict[str, str]:
    return {"account": "111122223333", "region": "eu-central-1"}


def _eu_section() -> dict[str, object]:
    return {"scaleway": {"project_id": "0b000000-0000-4000-8000-000000000001", "region": "fr-par"}}


MIXED = edit(
    (EU_ENV, ""),
    (
        '    aws: {account: "123456789012", region: "eu-west-1"}\n',
        '    aws: {account: "123456789012", region: "eu-west-1"}\n'
        '    scaleway: {project_id: "0b000000-0000-4000-8000-000000000001", region: "fr-par"}\n',
    ),
    text=SCW_PROJECT_TEXT,
)


@pytest.mark.parametrize(
    ("text", "places"),
    [
        (SCW_PROJECT_TEXT, "environments.eu.scaleway, identities.scaleway"),
        (MIXED, "environments.dev.scaleway, identities.scaleway"),
    ],
    ids=["eu-alone", "mixed"],
)
def test_bootstrap_with_the_part_of_the_eu_provider_is_blocked(text: str, places: str) -> None:
    """W13, W17: blocked, code 2, with the action and without a value of the file; the stage
    bootstrap-dev of the AWS account is not blocked."""
    own = tenancy(text, SCW_CLIENT_TEXT)
    with pytest.raises(Blocked) as caught:
        bootstrap_spec(own, "bootstrap")
    (found,) = caught.value.findings
    assert (found.code, found.severity, exit_code_for([found])) == (PLATFORM, "blocked", 2)
    assert found.location is not None
    assert (found.location.path, found.location.field) == (
        "projects/shop/project.yaml",
        places.split(", ")[0],
    )
    assert f"({places})" in found.message
    assert f"remove {places} from project.yaml" in found.message
    assert "Z1.4.10" in found.message
    for value in (ORG, U1, U2, U3, APP_ID, "fr-par", "0b000000"):
        assert value not in found.model_dump_json()
    assert "scaleway" not in canonical_json(bootstrap_spec(own, "bootstrap-dev"))


def test_a_project_without_the_part_is_not_blocked() -> None:
    for stage in bootstrap_stages(tenancy()):
        bootstrap_spec(tenancy(), stage)
    bootstrap_spec(tenancy(WITHOUT_EU, SCW_CLIENT_TEXT), "bootstrap")


def test_the_check_of_a_stage_refuses_the_part_too() -> None:
    """W16: the future strict reading of the inputs file (Z1.5.8a) sees it as well."""
    assert bootstrap_problems(bootstrap()) == [
        "the specification holds the part of the EU provider (Z1.4.10)"
    ]
    assert bootstrap_problems(bootstrap(WITHOUT_EU)) == []


def test_the_layer_app_never_takes_the_bare_projection() -> None:
    """W16: app/ and its subpackages get a specification through bootstrap_spec only."""
    paths = sorted(APP.rglob("*.py"))
    assert paths, APP
    sources = {path.relative_to(APP).as_posix(): path.read_text(encoding="utf-8") for path in paths}
    assert [name for name, text in sources.items() if "bootstrap_projection" in text] == []
    assert "bootstrap_spec" in sources["spec_show.py"]
