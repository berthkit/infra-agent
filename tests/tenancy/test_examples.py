"""The examples load without findings (plan Z1.2.1, proof 1).

The client repository in tests/fixtures/tenancy/valid/ and the YAML blocks of
docs/formats/, so the documentation cannot drift from the model.
"""

import re
from pathlib import Path

from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from tenancy.tenancy_repo import VALID

DOCS = Path(__file__).resolve().parents[2] / "docs" / "formats"
BLOCK = re.compile(r"^```yaml\n(.*?)^```$", re.MULTILINE | re.DOTALL)


def _block(name: str) -> str:
    blocks = BLOCK.findall((DOCS / name).read_text(encoding="utf-8"))
    assert len(blocks) == 1, f"{name} must have exactly one YAML example"
    return str(blocks[0])


def test_the_fixture_repositories_load() -> None:
    tenancy = load_tenancy(RepoRoot.resolve(VALID / "s3"), "shop")
    assert tenancy.project.metadata.id == "shop"
    # A1 of plan Z1.2.8b: AWS and the EU provider, owner and budgets of Z1.3.10b.
    both = load_tenancy(RepoRoot.resolve(VALID / "scaleway"), "shop")
    assert both.client.clouds.aws is not None and both.client.clouds.scaleway is not None
    assert both.project.environments["eu"].scaleway is not None
    assert both.project.metadata.owner == "platform-team"


def test_the_documented_examples_load(tmp_path: Path) -> None:
    (tmp_path / "client.yaml").write_text(_block("client.md"), encoding="utf-8", newline="\n")
    project = tmp_path / "projects" / "shop" / "project.yaml"
    project.parent.mkdir(parents=True)
    project.write_text(_block("project.md"), encoding="utf-8", newline="\n")
    tenancy = load_tenancy(RepoRoot.resolve(tmp_path), "shop")
    assert tenancy.client.clouds.aws is not None
    assert set(tenancy.project.environments) == {"dev", "prod", "eu"}
    # A1 and W13 of plan Z1.2.8b: the EU provider in both examples, with owner and budgets.
    assert tenancy.client.clouds.scaleway is not None
    assert tenancy.project.environments["eu"].scaleway is not None
    assert tenancy.project.identities.scaleway is not None
    # Plan Z1.3.7, G7: routes of the project and an override of an environment.
    assert [r.address for r in tenancy.project.routes_of("dev")] == ["ops@example.com"]
    assert [r.address for r in tenancy.project.routes_of("prod")] == ["prod-alerts@example.com"]


# Suspended platforms (ADR-027; plan Z1.2.8a, proof 3, U6). The secrets section of
# client.md names the issuers of detected credentials, which is not support (O2).
SUSPENDED_WORDS = re.compile(
    r"\b(gcp|gcs|azure|azurerm|cloudflare|google|entra|pim|adc|r2)\b|az login", re.IGNORECASE
)
SECRETS_SECTION = re.compile(r"^## Secrets\n.*?(?=^#|\Z)", re.MULTILINE | re.DOTALL)


def test_formats_do_not_name_suspended_platforms() -> None:
    found = []
    for name in ("client.md", "project.md"):
        text = (DOCS / name).read_text(encoding="utf-8")
        if name == "client.md":
            assert SECRETS_SECTION.search(text), "client.md lost its secrets section"
            text = SECRETS_SECTION.sub("", text)
        found += [(name, m.group(0)) for m in SUSPENDED_WORDS.finditer(text)]
    assert found == []
