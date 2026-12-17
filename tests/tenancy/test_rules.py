"""Rules between fields and files: hit and no hit for each (plan Z1.2.1, P8; proofs 3, 4)."""

import os
import re
from pathlib import Path

import pytest

from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import (
    list_projects,
    load_client,
    load_project,
    load_tenancy,
    read_client,
)
from infra.domain.results import Failed, Location
from infra.domain.tenancy.models import Clouds
from infra.domain.tenancy.rules import account_rules, scope_rules
from infra.domain.tenancy.secrets import render_path
from tenancy.tenancy_repo import CLIENT as CLIENT_FILE
from tenancy.tenancy_repo import VALID, Repo, codes, failures

PROJECT = "projects/shop/project.yaml"
APPLY = '    apply:\n      - {account: "123456789012", permission_set: "InfraOperator"}\n'
ADMIN = (
    "    bootstrap_admins:\n"
    '      - {account: "012345678901", permission_set: "AdministratorAccess"}\n'
)


def _fields(root: Path) -> set[tuple[str, str | None]]:
    return {(f.code, f.location.field if f.location else None) for f in failures(root)}


def test_the_valid_repository_breaks_no_rule(repo: Repo) -> None:
    load_tenancy(RepoRoot.resolve(repo()), "shop")


def test_an_apply_role_outside_plan_assumers(repo: Repo) -> None:
    root = repo(project=[(APPLY, APPLY.replace("InfraOperator", "InfraDeployer"))])
    assert _fields(root) == {("TENANCY-ROLE-001", "identities.aws.apply[0]")}


def test_a_bootstrap_admin_outside_plan_assumers(repo: Repo) -> None:
    # ADR-006:119,143: bootstrap's log entry goes through infra-plan (review r1, U4).
    root = repo(project=[(ADMIN, ADMIN.replace("AdministratorAccess", "Bootstrap"))])
    assert _fields(root) == {("TENANCY-ROLE-001", "identities.aws.bootstrap_admins[0]")}


def test_the_same_name_as_another_kind_is_not_the_same_role(repo: Repo) -> None:
    edit = (APPLY, APPLY.replace('permission_set: "InfraOperator"', 'role: "InfraOperator"'))
    assert codes(repo(project=[edit])) == ["TENANCY-ROLE-001"]


def test_aws_identities_are_required_when_the_project_uses_aws(repo: Repo) -> None:
    text = (VALID / "s3" / PROJECT).read_text(encoding="utf-8")
    block = "identities:" + text.split("identities:")[1]
    assert _fields(repo(project=[(block, "")])) == {("TENANCY-IDENTITY-001", "identities")}


@pytest.mark.parametrize("name", ["apply", "bootstrap_admins", "break_glass"])
def test_each_required_list_must_be_non_empty(repo: Repo, name: str) -> None:
    root = repo()
    path = root / PROJECT
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    start = lines.index(f"    {name}:\n")
    kept = [*lines[:start], f"    {name}: []\n", *lines[start + 2 :]]
    path.write_text("".join(kept), encoding="utf-8")
    assert ("TENANCY-IDENTITY-001", f"identities.aws.{name}") in _fields(root)


def test_break_glass_is_required_for_every_project(repo: Repo) -> None:
    # The backend is always S3 since Z1.2.8a (plan D9).
    block = (
        '    break_glass:\n      - {account: "012345678901", permission_set: "InfraBreakGlass"}\n'
    )
    assert _fields(repo(project=[(block, "")])) == {
        ("TENANCY-IDENTITY-001", "identities.aws.break_glass")
    }


def test_a_role_in_an_account_the_project_does_not_use(repo: Repo) -> None:
    edit = (
        'role: "ci/infra-reader"}',
        'role: "ci/infra-reader"}\n      - {account: "210987654321", role: "x"}',
    )
    expected = {("TENANCY-IDENTITY-002", "identities.aws.plan_assumers[3].account")}
    assert _fields(repo(project=[edit])) == expected


def test_two_broken_rules_give_two_codes(repo: Repo) -> None:
    # Review r1, U3: every rule reports, not only the first.
    edits = [
        (APPLY, APPLY.replace("InfraOperator", "InfraDeployer")),
        ('id: "shop"', 'id: "store"'),
    ]
    assert sorted(codes(repo(project=edits))) == ["TENANCY-ID-001", "TENANCY-ROLE-001"]


@pytest.mark.parametrize(
    ("edit", "field"),
    [
        (
            ('account: "012345678901"\n  region', 'account: "210987654321"\n  region'),
            "backend.account",
        ),
        (
            ('  region: "eu-central-1"\n  budget', '  region: "eu-north-1"\n  budget'),
            "backend.region",
        ),
        (
            ('region: "eu-west-1"}', 'region: "eu-north-1"}'),
            "environments.dev.aws.region",
        ),
    ],
)
def test_project_values_outside_client_yaml(repo: Repo, edit: tuple[str, str], field: str) -> None:
    assert ("TENANCY-SCOPE-001", field) in _fields(repo(project=[edit]))


def test_scope_without_aws_in_client_yaml_fails_closed(repo: Repo) -> None:
    # Plan D9: Z1.2.8b brings clients without aws back; scope_rules must report, not crash.
    root = RepoRoot.resolve(repo())
    client = load_client(root)
    project = load_project(root, "shop")
    bare = client.model_copy(update={"clouds": Clouds.model_construct(aws=None)})
    found = scope_rules(bare, project, lambda path: Location(field=render_path(path)))
    fields = {(f.code, f.location.field if f.location else None) for f in found}
    assert ("TENANCY-SCOPE-001", "backend.account") in fields
    assert ("TENANCY-SCOPE-001", "environments.dev.aws.account") in fields


def test_metadata_id_must_match_the_directory(repo: Repo) -> None:
    expected = {("TENANCY-ID-001", "metadata.id")}
    assert _fields(repo(project=[('id: "shop"', 'id: "store"')])) == expected


@pytest.mark.parametrize("project_id", ["Shop", "../x", "con", "x"])
def test_an_invalid_project_argument(repo: Repo, project_id: str) -> None:
    with pytest.raises(Failed) as caught:
        load_tenancy(RepoRoot.resolve(repo()), project_id)
    (only,) = caught.value.findings
    assert only.code == "TENANCY-ID-001"
    assert project_id not in only.message


def test_load_client_and_project_alone(repo: Repo) -> None:
    root = repo(client=[('kind: "Client"', 'kind: "Klient"')])
    with pytest.raises(Failed):
        load_client(RepoRoot.resolve(root))
    # The project's own rules run although client.yaml is broken (review r2, V4).
    assert load_project(RepoRoot.resolve(root), "shop").metadata.id == "shop"
    broken = repo(project=[(APPLY, APPLY.replace("InfraOperator", "InfraDeployer"))])
    with pytest.raises(Failed) as caught:
        load_project(RepoRoot.resolve(broken), "shop")
    assert [f.code for f in caught.value.findings] == ["TENANCY-ROLE-001"]


def test_one_partition_per_aws_account(repo: Repo) -> None:
    # Implementation review r1: eu-central-1 and us-gov-west-1 cannot share an account.
    # prod moves into the backend account (allowed by ADR-036) with a GovCloud region.
    root = repo(
        client=[
            (
                'regions: ["eu-central-1", "eu-west-1"]',
                'regions: ["eu-central-1", "eu-west-1", "us-gov-west-1"]',
            )
        ],
        project=[
            (
                'aws: {account: "111122223333", region: "eu-central-1"}',
                'aws: {account: "012345678901", region: "us-gov-west-1"}',
            )
        ],
    )
    # The backend comes first, so prod's region is the one that differs.
    assert _fields(root) == {("TENANCY-PARTITION-001", "environments.prod.aws.region")}


# --- ADR-036: an account per project, an account per environment (plan Z1.2.4a) --------


def _second_project(root: Path, name: str, accounts: tuple[str, str, str]) -> None:
    """Copy project shop as ``name``; ``accounts`` replace backend, dev and prod.

    One pass (``re.sub`` with a mapping), so a new value equal to a later old one is not
    replaced twice (implementation review Z1.2.4a, 6; plan D19 (6)).
    """
    source = (root / PROJECT).read_text(encoding="utf-8")
    mapping = dict(zip(("012345678901", "123456789012", "111122223333"), accounts, strict=True))
    text = re.sub("|".join(mapping), lambda match: mapping[match.group(0)], source)
    text = text.replace('id: "shop"', f'id: "{name}"')
    target = root / "projects" / name / "project.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(text, encoding="utf-8", newline="\n")


def test_second_project_replaces_in_one_pass(repo: Repo) -> None:
    root = repo()
    # backend becomes dev's old account, which must not then become prod's new one.
    _second_project(root, "blog", ("123456789012", "444455556666", "777788889999"))
    text = (root / "projects" / "blog" / "project.yaml").read_text(encoding="utf-8")
    assert 'account: "123456789012"\n  region' in text
    assert "012345678901" not in text


@pytest.mark.parametrize(
    ("accounts", "field"),
    [
        # backend = backend
        (("012345678901", "444455556666", "777788889999"), "backend.account"),
        # another project's environment = my backend
        (("444455556666", "012345678901", "777788889999"), "backend.account"),
        # another project's backend = my environment
        (("123456789012", "444455556666", "777788889999"), "environments.dev.aws.account"),
        # environment = environment
        (("444455556666", "777788889999", "111122223333"), "environments.prod.aws.account"),
    ],
    ids=["backend-backend", "env-backend", "backend-env", "env-env"],
)
def test_a1_an_account_shared_by_two_projects(
    repo: Repo, accounts: tuple[str, str, str], field: str
) -> None:
    root = repo()
    _second_project(root, "blog", accounts)
    found = failures(root)
    shared = [f for f in found if f.code == "TENANCY-ACCOUNT-001"]
    assert [f.location.field if f.location else None for f in shared] == [field]
    assert "blog" in shared[0].message
    for account in ("012345678901", "123456789012", "111122223333"):
        assert account not in shared[0].message
    # The other project is valid: its own findings do not appear.
    assert {f.code for f in found} == {"TENANCY-ACCOUNT-001"}


def test_a1_other_projects_are_named_sorted_whatever_their_order(repo: Repo) -> None:
    # Plan D19 (2): NTFS lists directories sorted anyway, so the order is proven here.
    project = load_project(RepoRoot.resolve(repo()), "shop")
    prod = frozenset({"111122223333"})
    for others in ({"zeta": prod, "alpha": prod}, {"alpha": prod, "zeta": prod}):
        (found,) = account_rules(project, others, lambda path: Location(field=render_path(path)))
        assert "project(s) alpha, zeta;" in found.message


def test_a2_two_environments_in_one_non_backend_account(repo: Repo) -> None:
    root = repo(project=[('aws: {account: "111122223333"', 'aws: {account: "123456789012"')])
    assert _fields(root) == {
        ("TENANCY-ACCOUNT-002", "environments.dev.aws.account"),
        ("TENANCY-ACCOUNT-002", "environments.prod.aws.account"),
    }


def test_a3_an_environment_in_the_backend_account_is_fine(repo: Repo) -> None:
    root = repo(
        project=[
            (
                'aws: {account: "111122223333", region: "eu-central-1"}',
                'aws: {account: "012345678901", region: "eu-central-1"}',
            )
        ]
    )
    load_tenancy(RepoRoot.resolve(root), "shop")
    other = repo()
    _second_project(other, "blog", ("444455556666", "777788889999", "222233334444"))
    # Disjoint accounts: no collision (scope rules check only the loaded project).
    load_tenancy(RepoRoot.resolve(other), "shop")


def test_a4_a_broken_other_project_reports_its_findings(repo: Repo) -> None:
    root = repo()
    broken = root / "projects" / "blog" / "project.yaml"
    broken.parent.mkdir(parents=True)
    broken.write_text('apiVersion: "infra/v0"\nkind: "Projekt"\n', encoding="utf-8")
    found = failures(root)
    foreign = {
        f.code for f in found if f.location and f.location.path == "projects/blog/project.yaml"
    }
    assert "INPUT-SCHEMA-001" in foreign


def test_a4_entries_that_are_not_projects_are_skipped(repo: Repo) -> None:
    # Plan D19 (3), (5): a directory without project.yaml and a regular file are skipped,
    # also a file whose name the path guard would refuse.
    root = repo()
    (root / "projects" / "drafts").mkdir()
    (root / "projects" / "README.md").write_text("notes\n", encoding="utf-8")
    (root / "projects" / "notes\N{ZERO WIDTH SPACE}").write_text("notes\n", encoding="utf-8")
    load_tenancy(RepoRoot.resolve(root), "shop")


def test_list_projects_collects_findings_with_the_others(repo: Repo) -> None:
    # Plan D19 (5): a refused directory name does not hide the project's own findings.
    root = repo(project=[('id: "shop"', 'id: "store"')])
    (root / "projects" / "bad\N{ZERO WIDTH SPACE}").mkdir()
    assert sorted(codes(root)) == ["INPUT-PATH-001", "TENANCY-ID-001"]


def test_list_projects_sorts_whatever_order_the_system_lists(
    repo: Repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Plan D19 (2): a fake scandir in reverse order still gives sorted ids.
    root = repo()
    for name in ("alpha", "zeta"):
        _second_project(root, name, ("444455556666", "777788889999", "222233334444"))
    real = os.scandir

    class Reversed:
        def __init__(self, path: object) -> None:
            self._inner = real(path)  # type: ignore[call-overload]

        def __enter__(self) -> list[os.DirEntry[str]]:
            return sorted(self._inner.__enter__(), key=lambda entry: entry.name, reverse=True)

        def __exit__(self, *args: object) -> None:
            self._inner.__exit__(*args)

    monkeypatch.setattr("infra.adapters.fs.tenancy.os.scandir", Reversed)
    names, problems = list_projects(RepoRoot.resolve(root))
    assert names == ("alpha", "shop", "zeta")
    assert problems == []


def test_list_projects_maps_an_unreadable_directory(
    repo: Repo, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Plan D19 (5): PermissionError from scandir is INPUT-READ-001, not a crash.
    def refuse(path: object) -> None:
        raise PermissionError(13, "denied")

    root = RepoRoot.resolve(repo())
    monkeypatch.setattr("infra.adapters.fs.tenancy.os.scandir", refuse)
    names, problems = list_projects(root)
    assert names == ()
    assert [(f.code, f.location.path if f.location else None) for f in problems] == [
        ("INPUT-READ-001", "projects")
    ]


def test_the_own_directory_under_another_letter_case(repo: Repo) -> None:
    # Plan D19 (4): projects/Shop read as shop is the same directory, not another project.
    root = repo()
    (root / "projects" / "shop").rename(root / "projects" / "Shop")
    if not (root / "projects" / "shop").exists():
        pytest.skip("the file system tells letter case apart")
    found = failures(root)
    assert [(f.code, f.location.path if f.location else None) for f in found] == [
        ("TENANCY-ID-001", "projects/Shop/project.yaml")
    ]


@pytest.mark.parametrize("order", [("alpha", "zeta"), ("zeta", "alpha")])
def test_a5_the_order_of_directories_does_not_matter(repo: Repo, order: tuple[str, str]) -> None:
    root = repo()
    accounts = {
        "alpha": ("444455556666", "777788889999", "111122223333"),
        "zeta": ("222233334444", "777788889999", "111122223333"),
    }
    for name in order:
        _second_project(root, name, accounts[name])
    shared = [f for f in failures(root) if f.code == "TENANCY-ACCOUNT-001"]
    messages = [f.message for f in shared if f.location and f.location.path == PROJECT]
    assert messages == [
        "This AWS account is also used by project(s) alpha, zeta; an account belongs to one "
        "project (ADR-036)."
    ]


def test_a_link_in_projects_is_refused(repo: Repo, tmp_path: Path) -> None:
    from fs_links import symlink

    root = repo()
    (tmp_path / "elsewhere").mkdir()
    symlink(root / "projects" / "linked", tmp_path / "elsewhere", directory=True)
    assert "INPUT-PATH-001" in codes(root)


# --- the EU provider (plan Z1.2.8b, D2-D5, D12; W8, W9) ------------------------------------

ORG = "0a000000-0000-4000-8000-000000000001"
ORG2 = "0a000000-0000-4000-8000-000000000002"
P1 = "0b000000-0000-4000-8000-000000000001"
P3 = "0b000000-0000-4000-8000-000000000003"
U1 = "0c000000-0000-4000-8000-000000000001"
U2 = "0c000000-0000-4000-8000-000000000002"
U3 = "0c000000-0000-4000-8000-000000000003"
U4 = "0c000000-0000-4000-8000-000000000004"
A1 = "0d000000-0000-4000-8000-000000000001"
ORGS = f'      - organization_id: "{ORG}"\n'
SCW_ENV = f'    scaleway: {{project_id: "{P1}", region: "fr-par"}}\n'
SCW_APPLY = f'    apply:\n      - {{user_id: "{U1}"}}\n'
SCW_ADMIN = f'    bootstrap_admins:\n      - {{user_id: "{U3}"}}\n'
SCW_OPS = f'      - {{user_id: "{U1}"}}\n'
EU_BLOCK = (
    "  eu:\n    production: true\n" + SCW_ENV + '    budget: {amount: 400, currency: "USD"}\n'
)


def _scw(root: Path, project_id: str = "shop") -> set[tuple[str, str | None]]:
    return {(f.code, f.location.field if f.location else None) for f in failures(root, project_id)}


def _hides_identifiers(root: Path, project_id: str = "shop") -> None:
    text = "".join(f.model_dump_json() for f in failures(root, project_id))
    for value in (ORG, ORG2, P1, P3, U1, U2, U3, U4, A1, "fr-par", "pl-waw"):
        assert value not in text


def test_the_scaleway_repository_breaks_no_rule(repo: Repo) -> None:
    tenancy = load_tenancy(RepoRoot.resolve(repo("scaleway")), "shop")
    assert tenancy.project.environments["eu"].scaleway is not None


def test_an_organization_in_two_entries(repo: Repo) -> None:
    root = repo("scaleway", client=[(ORGS, f'{ORGS}        projects: ["{P3}"]\n{ORGS}')])
    assert _scw(root) == {
        ("TENANCY-ORGANIZATION-001", "clouds.scaleway.organizations[1].organization_id")
    }


def test_a_project_in_two_organizations(repo: Repo) -> None:
    second = f'      - organization_id: "{ORG2}"\n        projects: ["{P1}"]\n'
    root = repo("scaleway", client=[(ORGS, second + ORGS)])
    assert _scw(root) == {
        ("TENANCY-ORGANIZATION-001", "clouds.scaleway.organizations[1].projects[0]")
    }
    _hides_identifiers(root)


def test_the_default_project_in_client_yaml(repo: Repo) -> None:
    root = repo("scaleway", client=[(f'projects: ["{P1}", ', f'projects: ["{P1}", "{ORG}", ')])
    found = failures(root)
    assert {(f.code, f.location.field if f.location else None) for f in found} == {
        ("TENANCY-ORGANIZATION-002", "clouds.scaleway.organizations[0].projects[1]")
    }
    # W9 and plan Z1.3.4b, D8: the advice names the format page and the entry of the
    # catalogue, which exists in the packaged catalogue and in the docs (review r1,
    # condition 4); no identifier (test_the_default_project_in_an_environment).
    message = found[0].message
    assert "docs/formats/client.md" in message
    assert "docs/catalog.md" in message
    assert P1 not in message and ORG not in message
    (entry,) = re.findall(r"the entry ([a-z0-9-]+) of the differences of Scaleway", message)
    assert entry in load_catalogs()["scaleway"].differences
    docs = Path(__file__).resolve().parents[2] / "docs"
    assert "## Platform differences" in (docs / "catalog.md").read_text(encoding="utf-8")
    codes = (docs / "codes.md").read_text(encoding="utf-8")
    (row,) = [line for line in codes.splitlines() if "`TENANCY-ORGANIZATION-002`" in line]
    assert f"`{entry}`" in row
    assert "catalog.md#platform-differences" in row


def test_the_default_project_in_an_environment(repo: Repo) -> None:
    root = repo("scaleway", project=[(f'project_id: "{P1}"', f'project_id: "{ORG}"')])
    assert ("TENANCY-ORGANIZATION-002", "environments.eu.scaleway.project_id") in _scw(root)
    _hides_identifiers(root)


def _second_scaleway_project(root: Path, organization: str, scw_project: str = P1) -> None:
    """Project blog: the scaleway fixture's project with accounts of its own (ADR-036)."""
    text = (root / PROJECT).read_text(encoding="utf-8")
    for old, new in (("012345678901", "444455556666"), ("123456789012", "777788889999")):
        text = text.replace(old, new)
    text = text.replace('id: "shop"', 'id: "blog"').replace(
        f'organization_id: "{ORG}"', f'organization_id: "{organization}"'
    )
    text = text.replace(f'project_id: "{P1}"', f'project_id: "{scw_project}"')
    target = root / "projects" / "blog" / "project.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(text, encoding="utf-8", newline="\n")


def _client_accounts(extra: str = "") -> list[tuple[str, str]]:
    accounts = '"012345678901", "123456789012", "111122223333"'
    edits = [(accounts, accounts + ', "444455556666", "777788889999"')]
    if extra:
        edits.append((ORGS, extra + ORGS))
    return edits


def test_an_organization_of_two_projects_is_reported_at_each(repo: Repo) -> None:
    """W8: both ways, with the other project's name and no identifier."""
    root = repo("scaleway", client=_client_accounts())
    _second_scaleway_project(root, ORG)
    for own, other in (("shop", "blog"), ("blog", "shop")):
        found = [f for f in failures(root, own) if f.code == "TENANCY-ORGANIZATION-003"]
        assert [f.location.field if f.location else None for f in found] == [
            "identities.scaleway.organization_id"
        ]
        assert f"project(s) {other};" in found[0].message
    _hides_identifiers(root)


def test_a_project_of_another_organization_is_out_of_scope(repo: Repo) -> None:
    """W8: blog names an organization of its own, with a project of shop's organization."""
    second = f'      - organization_id: "{ORG2}"\n        projects: ["{P3}"]\n'
    root = repo("scaleway", client=_client_accounts(second))
    _second_scaleway_project(root, ORG2)
    assert _scw(root, "blog") == {("TENANCY-SCOPE-001", "environments.eu.scaleway.project_id")}
    load_tenancy(RepoRoot.resolve(root), "shop")


def test_a_broken_other_project_does_not_hide_a_shared_organization(repo: Repo) -> None:
    """W8: fail-closed; the broken file's findings come with the project's own."""
    root = repo("scaleway", client=_client_accounts())
    _second_scaleway_project(root, ORG)
    blog = root / "projects" / "blog" / "project.yaml"
    blog.write_text(blog.read_text(encoding="utf-8") + "extra: 1\n", encoding="utf-8")
    found = failures(root)
    assert {(f.code, f.location.path if f.location else None) for f in found} == {
        ("INPUT-SCHEMA-001", "projects/blog/project.yaml")
    }


def test_one_environment_of_the_eu_provider_per_project(repo: Repo) -> None:
    second = EU_BLOCK.replace("  eu:", "  fr:")
    root = repo("scaleway", project=[(EU_BLOCK, EU_BLOCK + second)])
    # The first environment in sorted order keeps its section.
    assert _scw(root) == {("TENANCY-ENVIRONMENT-001", "environments.fr.scaleway")}


def test_an_environment_of_the_eu_provider_needs_its_identities(repo: Repo) -> None:
    text = (VALID / "scaleway" / PROJECT).read_text(encoding="utf-8")
    block = "  scaleway:\n    organization_id" + text.split("  scaleway:\n    organization_id")[1]
    assert _scw(repo("scaleway", project=[(block, "")])) == {("TENANCY-IDENTITY-001", "identities")}


@pytest.mark.parametrize(
    ("edit", "expected"),
    [
        (
            (SCW_ADMIN, "    bootstrap_admins: []\n"),
            {("TENANCY-IDENTITY-001", "identities.scaleway.bootstrap_admins")},
        ),
        (
            (SCW_APPLY, "    apply: []\n"),
            {("TENANCY-IDENTITY-001", "identities.scaleway.apply")},
        ),
    ],
    ids=["bootstrap_admins", "apply"],
)
def test_each_scaleway_list_must_be_non_empty(
    repo: Repo, edit: tuple[str, str], expected: set[tuple[str, str]]
) -> None:
    assert _scw(repo("scaleway", project=[edit])) == expected


def test_empty_operators(repo: Repo) -> None:
    text = (VALID / "scaleway" / PROJECT).read_text(encoding="utf-8")
    block = "    operators:\n" + text.split("    operators:\n")[1].split("    apply:")[0]
    assert _scw(repo("scaleway", project=[(block, "    operators: []\n")])) == {
        ("TENANCY-IDENTITY-001", "identities.scaleway.operators"),
        ("TENANCY-USER-001", "identities.scaleway.apply[0]"),
    }


def test_identities_of_the_eu_provider_without_its_environment(repo: Repo) -> None:
    root = repo("scaleway", project=[(EU_BLOCK, "")])
    assert _scw(root) == {("TENANCY-IDENTITY-003", "identities.scaleway")}


def test_apply_within_operators(repo: Repo) -> None:
    root = repo("scaleway", project=[(SCW_APPLY, SCW_APPLY.replace(U1, U4))])
    assert _scw(root) == {("TENANCY-USER-001", "identities.scaleway.apply[0]")}
    _hides_identifiers(root)


@pytest.mark.parametrize("user", [U1, U2], ids=["in-apply", "in-operators"])
def test_the_bootstrap_admin_is_a_user_of_their_own(repo: Repo, user: str) -> None:
    root = repo("scaleway", project=[(SCW_ADMIN, SCW_ADMIN.replace(U3, user))])
    assert _scw(root) == {("TENANCY-USER-002", "identities.scaleway.bootstrap_admins[0]")}


@pytest.mark.parametrize(
    ("added", "field"),
    [
        (f'      - {{user_id: "{U1}", application_id: "{A1.replace("1", "2")}"}}\n', "user_id"),
        (f'      - {{user_id: "{U4}", application_id: "{A1}"}}\n', "application_id"),
    ],
)
def test_one_entry_per_operator_and_application(repo: Repo, added: str, field: str) -> None:
    root = repo("scaleway", project=[(SCW_OPS, SCW_OPS + added)])
    assert _scw(root) == {("TENANCY-USER-003", f"identities.scaleway.operators[2].{field}")}


@pytest.mark.parametrize(
    ("project", "client", "expected"),
    [
        (
            [(f'organization_id: "{ORG}"', f'organization_id: "{ORG2}"')],
            [],
            {("TENANCY-SCOPE-001", "identities.scaleway.organization_id")},
        ),
        (
            [(f'project_id: "{P1}"', f'project_id: "{P3}"')],
            [],
            {("TENANCY-SCOPE-001", "environments.eu.scaleway.project_id")},
        ),
        (
            [('region: "fr-par"', 'region: "pl-waw"')],
            [],
            {("TENANCY-SCOPE-001", "environments.eu.scaleway.region")},
        ),
    ],
    ids=["organization", "project", "region"],
)
def test_scaleway_values_outside_client_yaml(
    repo: Repo,
    project: list[tuple[str, str]],
    client: list[tuple[str, str]],
    expected: set[tuple[str, str]],
) -> None:
    root = repo("scaleway", project=project, client=client)
    assert _scw(root) == expected
    _hides_identifiers(root)


def test_a_client_without_scaleway_puts_every_value_out_of_scope(repo: Repo) -> None:
    text = (VALID / "scaleway" / CLIENT_FILE).read_text(encoding="utf-8")
    block = "  scaleway:\n" + text.split("  scaleway:\n")[1]
    assert _scw(repo("scaleway", client=[(block, "")])) == {
        ("TENANCY-SCOPE-001", "identities.scaleway.organization_id"),
        ("TENANCY-SCOPE-001", "environments.eu.scaleway.project_id"),
        ("TENANCY-SCOPE-001", "environments.eu.scaleway.region"),
    }


def test_a_client_without_aws_through_load_tenancy(repo: Repo) -> None:
    """N2: the S3 backend and every AWS environment are outside a client of the EU provider
    alone, accounts and regions both (ADR-029 A6)."""
    text = (VALID / "scaleway" / CLIENT_FILE).read_text(encoding="utf-8")
    block = "  aws:\n" + text.split("  aws:\n")[1].split("  scaleway:\n")[0]
    assert _scw(repo("scaleway", client=[(block, "")])) == {
        ("TENANCY-SCOPE-001", "backend.account"),
        ("TENANCY-SCOPE-001", "backend.region"),
        ("TENANCY-SCOPE-001", "environments.dev.aws.account"),
        ("TENANCY-SCOPE-001", "environments.dev.aws.region"),
    }


def test_load_client_runs_the_rules_of_client_yaml(repo: Repo) -> None:
    """D14: load_client and read_client, the two ways in, both check client.yaml's rules."""
    root = RepoRoot.resolve(
        repo("scaleway", client=[(f'projects: ["{P1}", ', f'projects: ["{ORG}", ')])
    )
    with pytest.raises(Failed) as caught:
        load_client(root)
    assert [f.code for f in caught.value.findings] == ["TENANCY-ORGANIZATION-002"]
    assert [f.code for f in read_client(root)[1]] == ["TENANCY-ORGANIZATION-002"]
