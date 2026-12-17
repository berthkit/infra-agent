"""Shape and types of client.yaml and project.yaml (plan Z1.2.1, P1-P4, P6)."""

from pathlib import Path

import pytest

from field_syntax import check_fields
from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from infra.domain.tenancy.models import (
    SUSPENDED_SECTIONS,
    Clouds,
    Environment,
    ProfileLogin,
    S3Backend,
    SsoLogin,
)
from tenancy.tenancy_repo import VALID, Repo, failures


def _only(root: Path) -> tuple[str, str | None, int | None, str]:
    (one,) = failures(root)
    assert one.location is not None
    check_fields([one])  # plan Z1.3.9, D5
    return one.code, one.location.field, one.location.line, one.message


def test_the_valid_repositories_load(repo: Repo) -> None:
    tenancy = load_tenancy(RepoRoot.resolve(repo("s3")), "shop")
    assert tenancy.project_dir == "projects/shop"
    assert isinstance(tenancy.project.backend, S3Backend)
    assert isinstance(tenancy.client.clouds.aws and tenancy.client.clouds.aws.login, SsoLogin)
    # Lists from YAML fill tuple fields (review r1, U2).
    assert tenancy.client.clouds.aws is not None
    assert tenancy.client.clouds.aws.accounts == ("012345678901", "123456789012", "111122223333")


def test_an_unknown_field(repo: Repo) -> None:
    root = repo(project=[('  id: "shop"\n', '  id: "shop"\n  team: "x"\n')])
    code, field, line, message = _only(root)
    assert (code, field, line) == ("INPUT-SCHEMA-001", "metadata.team", 6)
    assert "Unknown field" in message


@pytest.mark.parametrize("value", ['"yes"', "1", '"true"'])
def test_production_must_be_a_real_boolean(repo: Repo, value: str) -> None:
    root = repo(project=[("production: false", f"production: {value}")])
    code, field, _, message = _only(root)
    assert (code, field) == ("INPUT-SCHEMA-001", "environments.dev.production")
    assert "true or false" in message


def test_an_unquoted_account_gets_a_quote_hint(repo: Repo) -> None:
    root = repo(project=[('account: "012345678901"', "account: 012345678901")])
    code, field, line, message = _only(root)
    assert (code, field, line) == ("INPUT-SCHEMA-001", "backend.account", 9)
    assert "quotes" in message


def test_a_long_unquoted_number_gets_a_quote_hint(repo: Repo) -> None:
    # 32 digits that YAML reads as a number (review r1, R6, U11; on AWS since Z1.2.8a).
    edit = (
        'accounts: ["012345678901", "123456789012", "111122223333"]',
        f'accounts: [{"1" * 32}, "123456789012", "111122223333"]',
    )
    code, field, _, message = _only(repo(client=[edit]))
    assert (code, field) == ("INPUT-SCHEMA-001", "clouds.aws.accounts[0]")
    assert "quotes" in message


@pytest.mark.parametrize("value", ["s4-secretish", "gcs", "azurerm"])
def test_an_unknown_backend_type_does_not_echo_the_input(repo: Repo, value: str) -> None:
    # A suspended backend gets the same message as any other value (plan Z1.2.8a, D2, U7).
    root = repo(project=[('type: "s3"', f'type: "{value}"')])
    code, field, line, message = _only(root)
    assert (code, field, line) == ("INPUT-SCHEMA-001", "backend.type", 8)
    assert value not in message
    assert message == (
        "Unknown value; expected one of: 's3'. Other backends are not supported in this "
        "version (ADR-027); see docs/formats/project.md."
    )


def test_a_missing_backend_type_has_no_suspension_note(repo: Repo) -> None:
    code, field, _, message = _only(repo(project=[('  type: "s3"\n', "")]))
    assert (code, field) == ("INPUT-SCHEMA-001", "backend.type")
    assert "not supported" not in message


SUSPENDED = "Not supported in this version (ADR-027); remove this section. See {}."
CLIENT_DOC, PROJECT_DOC = "docs/formats/client.md", "docs/formats/project.md"
LOGIN_REGION = '      region: "eu-central-1"\n'
PROD_AWS = '    aws: {account: "111122223333", region: "eu-central-1"}\n'


@pytest.mark.parametrize(
    ("file", "anchor", "added", "field"),
    [
        *[
            ("client", LOGIN_REGION, f"  {name}: {{}}\n", f"clouds.{name}")
            for name in ("gcp", "azure", "cloudflare")
        ],
        *[
            ("project", PROD_AWS, f"    {name}: {{}}\n", f"environments.prod.{name}")
            for name in ("gcp", "azure", "cloudflare")
        ],
        ("project", None, "azure:\n  pim: true\n", "azure"),
    ],
    ids=[
        "clouds.gcp",
        "clouds.azure",
        "clouds.cloudflare",
        "environments.prod.gcp",
        "environments.prod.azure",
        "environments.prod.cloudflare",
        "project.azure",
    ],
)
def test_suspended_platforms_are_rejected(
    repo: Repo, file: str, anchor: str | None, added: str, field: str
) -> None:
    # Plan Z1.2.8a, proof 1 (the two backend cases are in the test above).
    path = "client.yaml" if file == "client" else "projects/shop/project.yaml"
    root = repo()
    target = root / path
    text = target.read_text(encoding="utf-8")
    text = text + added if anchor is None else text.replace(anchor, anchor + added, 1)
    target.write_text(text, encoding="utf-8", newline="\n")
    line = text.splitlines().index(added.splitlines()[0]) + 1
    # Plan Z1.2.8b, D17: the document of the place; the top level names both.
    document = {"client": CLIENT_DOC, "project": PROJECT_DOC}[file]
    if field == "azure":
        document = f"{CLIENT_DOC} or {PROJECT_DOC}"
    assert _only(root) == ("INPUT-SCHEMA-001", field, line, SUSPENDED.format(document))


@pytest.mark.parametrize(
    ("file", "anchor", "added", "field"),
    [
        ("client", LOGIN_REGION, "      gcp: {}\n", "clouds.aws.login.gcp"),
        ("client", "    regions:", "    gcp: {}\n", "clouds.aws.gcp"),
        ("project", "identities:\n", "  azure: {}\n", "identities.azure"),
        ("project", PROD_AWS, "    aws2: {}\n", "environments.prod.aws2"),
    ],
)
def test_a_platform_name_elsewhere_is_an_unknown_field(
    repo: Repo, file: str, anchor: str, added: str, field: str
) -> None:
    """Plan Z1.2.8b, N1: the message of a suspended section only where a section of a
    platform stands; the EU provider's section is not suspended."""
    root = repo(
        **{file: [(anchor, added + anchor if anchor == "    regions:" else anchor + added)]}
    )
    code, got, _, message = _only(root)
    assert (code, got) == ("INPUT-SCHEMA-001", field)
    assert message.startswith("Unknown field")
    assert "scaleway" not in SUSPENDED_SECTIONS


def test_another_unknown_section_is_an_unknown_field(repo: Repo) -> None:
    root = repo(client=[(LOGIN_REGION, LOGIN_REGION + "  aws2: {}\n")])
    code, field, _, message = _only(root)
    assert (code, field) == ("INPUT-SCHEMA-001", "clouds.aws2")
    assert message.startswith("Unknown field")


@pytest.mark.parametrize(
    ("edit", "field"),
    [
        (
            (
                'start_url: "https://acme.awsapps.com/start"',
                'start_url: "http://acme.awsapps.com/start"',
            ),
            "clouds.aws.login.start_url",
        ),
        (
            (
                'start_url: "https://acme.awsapps.com/start"',
                'start_url: "https://acme.awsapps.com/start?t=1"',
            ),
            "clouds.aws.login.start_url",
        ),
        (
            ('regions: ["eu-central-1", "eu-west-1"]', 'regions: ["eu-central-1", "eu-central-1"]'),
            "clouds.aws.regions",
        ),
        (('regions: ["eu-central-1", "eu-west-1"]', "regions: []"), "clouds.aws.regions"),
        (('method: "sso"', 'method: "saml"'), "clouds.aws.login.method"),
        (('id: "acme"', 'id: "con"'), "metadata.id"),
    ],
)
def test_client_field_errors(repo: Repo, edit: tuple[str, str], field: str) -> None:
    code, got, _, _ = _only(repo(client=[edit]))
    assert (code, got) == ("INPUT-SCHEMA-001", field)


def test_a_role_with_both_kinds(repo: Repo) -> None:
    edit = (
        '- {account: "123456789012", role: "ci/infra-reader"}',
        '- {account: "123456789012", role: "ci/infra-reader", permission_set: "X"}',
    )
    code, field, _, message = _only(repo(project=[edit]))
    assert (code, field) == ("INPUT-SCHEMA-001", "identities.aws.plan_assumers[2]")
    assert "exactly one" in message


def test_an_environment_without_a_cloud(repo: Repo) -> None:
    edit = (
        '    production: false\n    aws: {account: "123456789012", region: "eu-west-1"}\n',
        "    production: false\n",
    )
    code, field, _, message = _only(repo(project=[edit]))
    assert (code, field) == ("INPUT-SCHEMA-001", "environments.dev")
    assert "at least one cloud" in message


def test_an_environment_key_must_be_an_identifier(repo: Repo) -> None:
    code, field, line, _ = _only(repo(project=[("  dev:\n", "  Dev:\n")]))
    assert (code, field, line) == ("INPUT-SCHEMA-001", "environments.<key>", 13)


def test_the_environment_project_is_reserved(repo: Repo) -> None:
    """Plan Z1.3.6, D7: 'project' names the level of the project in resource names."""
    code, field, line, message = _only(repo(project=[("  dev:\n", "  project:\n")]))
    # "project" is a field name of the formats, so the path may show it (plan Z1.2.1, P7).
    assert (code, field, line) == ("INPUT-SCHEMA-001", "environments.project", 13)
    assert "reserved for the resources of the project level" in message


def test_no_environments(repo: Repo) -> None:
    text = (VALID / "s3" / "projects/shop/project.yaml").read_text(encoding="utf-8")
    block = "environments:" + text.split("environments:")[1].split("identities:")[0]
    root = repo(project=[(block, "environments: {}\n")])
    code, field, _, _ = _only(root)
    assert (code, field) == ("INPUT-SCHEMA-001", "environments")


def test_a_renamed_field_is_missing_and_unknown(repo: Repo) -> None:
    root = repo(
        client=[
            ('kind: "Client"\n', 'kind: "Client"\n'),
            ("clouds:\n  aws:", "clouds_old:\n  aws:"),
        ]
    )
    found = failures(root)
    assert {(f.code, f.location.field if f.location else None) for f in found} == {
        ("INPUT-SCHEMA-001", "clouds"),
        ("INPUT-SCHEMA-001", "<key>"),
    }


def test_errors_of_both_files_come_together(repo: Repo) -> None:
    root = repo(
        client=[('kind: "Client"', 'kind: "Klient"')],
        project=[('kind: "Project"', 'kind: "Projekt"')],
    )
    paths = sorted(f.location.path for f in failures(root) if f.location and f.location.path)
    assert paths == ["client.yaml", "projects/shop/project.yaml"]


@pytest.mark.parametrize("text", ["", "# only a comment\n", "null\n"])
def test_an_empty_file_is_a_schema_error(repo: Repo, text: str) -> None:
    # Implementation review r1, 1: not an internal error, and reported next to the other
    # file's findings.
    root = repo(project=[('kind: "Project"', 'kind: "Projekt"')])
    (root / "client.yaml").write_text(text, encoding="utf-8")
    found = failures(root)
    by_path = {(f.location.path if f.location else None, f.code) for f in found}
    assert ("client.yaml", "INPUT-SCHEMA-001") in by_path
    assert ("projects/shop/project.yaml", "INPUT-SCHEMA-001") in by_path


def test_secret_findings_survive_an_unreadable_value(repo: Repo) -> None:
    # Implementation review r1, 2: the comment's key is reported next to the bad date.
    secret = "AKIA" + "IOSFODNN7EXAMPLE"
    root = repo(client=[("clouds:\n", f"# {secret}\nborn: 2024-13-45\nclouds:\n")])
    found = failures(root)
    assert {"INPUT-YAML-001", "TENANCY-SECRET-002"} <= {f.code for f in found}
    assert all(secret not in f.model_dump_json() for f in found)


# --- the EU provider (plan Z1.2.8b, D4, D10, D11) -------------------------------------------

ORG = "0a000000-0000-4000-8000-000000000001"
SCW_PROJECT = "0b000000-0000-4000-8000-000000000001"


def test_a_client_and_an_environment_of_the_eu_provider_alone() -> None:
    clouds = Clouds.model_validate(
        {
            "scaleway": {
                "organizations": [{"organization_id": ORG, "projects": [SCW_PROJECT]}],
                "regions": ["fr-par"],
                "login": {"method": "profile"},
            }
        }
    )
    assert clouds.aws is None and clouds.scaleway is not None
    assert clouds.scaleway.source_cidrs is None
    environment = Environment.model_validate(
        {
            "production": False,
            "scaleway": {"project_id": SCW_PROJECT, "region": "fr-par"},
            "budget": {"amount": 10, "currency": "USD"},
        }
    )
    assert environment.aws is None and environment.scaleway is not None


def test_the_scaleway_fixture_loads_with_an_operator_without_application_id(repo: Repo) -> None:
    tenancy = load_tenancy(RepoRoot.resolve(repo("scaleway")), "shop")
    scaleway = tenancy.project.identities.scaleway
    assert scaleway is not None
    assert [op.application_id is None for op in scaleway.operators] == [False, True]
    assert isinstance(
        tenancy.client.clouds.scaleway and tenancy.client.clouds.scaleway.login, ProfileLogin
    )


def test_an_environment_of_the_eu_provider_without_its_section(repo: Repo) -> None:
    edit = ('    scaleway: {project_id: "' + SCW_PROJECT + '", region: "fr-par"}\n', "")
    code, field, _, message = _only(repo("scaleway", project=[edit]))
    assert (code, field) == ("INPUT-SCHEMA-001", "environments.eu")
    assert "at least one cloud" in message


@pytest.mark.parametrize(
    ("edit", "field"),
    [
        (('login: {method: "profile"}', 'login: {method: "sso"}'), "clouds.scaleway.login.method"),
        (
            ('source_cidrs: ["203.0.113.0/24", "2001:db8::/48"]', "source_cidrs: []"),
            "clouds.scaleway.source_cidrs",
        ),
        (
            ('source_cidrs: ["203.0.113.0/24", "2001:db8::/48"]', 'source_cidrs: ["0.0.0.0/0"]'),
            "clouds.scaleway.source_cidrs[0]",
        ),
        (
            ('regions: ["fr-par", "nl-ams"]', 'regions: ["fr-par", "fr-par"]'),
            "clouds.scaleway.regions",
        ),
    ],
    ids=["login", "empty-cidrs", "cidr-zero", "region-twice"],
)
def test_scaleway_client_field_errors(repo: Repo, edit: tuple[str, str], field: str) -> None:
    code, got, _, message = _only(repo("scaleway", client=[edit]))
    assert (code, got) == ("INPUT-SCHEMA-001", field)
    assert "0.0.0.0/0" not in message


def test_a_bad_network_through_the_whole_check_keeps_its_value_out(repo: Repo) -> None:
    """A3: a network with host bits, through load_tenancy, at its field, without its value."""
    edit = ('["203.0.113.0/24", "2001:db8::/48"]', '["203.0.113.0/24", "198.51.100.77/24"]')
    found = failures(repo("scaleway", client=[edit]))
    assert [(f.code, f.location.field if f.location else None) for f in found] == [
        ("INPUT-SCHEMA-001", "clouds.scaleway.source_cidrs[1]")
    ]
    assert "198.51.100" not in "".join(f.model_dump_json() for f in found)
