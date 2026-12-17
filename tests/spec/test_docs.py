"""docs/formats/spec.md against the model (plan Z1.3.1, step 6).

The one YAML example loads without findings in a copy of the fixture repository, its
canonical form on the page is the code's, and the page names no suspended platform.
"""

import re
import shutil
from pathlib import Path

from infra.adapters.catalog import load_catalogs
from infra.adapters.fs.paths import RepoRoot
from infra.adapters.fs.tenancy import load_tenancy
from infra.domain.catalog.models import FieldRange, FieldSizes, FieldVersions, ModuleSupport
from infra.domain.catalog.outputs import OUTPUTS
from infra.domain.catalog.sizes import SIZES
from infra.domain.spec import components as c
from infra.domain.spec import names, platform, rules
from infra.domain.spec.canonical import canonical_json
from infra.domain.spec.check import check_stack_text, stack_in
from spec.spec_repo import DATA_SHOWN, ROOT, TODAY, catalogs, write
from spec.test_canonical import EXAMPLE_FORM
from tenancy.test_examples import SUSPENDED_WORDS

DOCS = Path(__file__).resolve().parents[2] / "docs" / "formats"
PAGE = DOCS / "spec.md"
YAML_BLOCK = re.compile(r"^```yaml\n(.*?)^```$", re.MULTILINE | re.DOTALL)
TEXT_BLOCK = re.compile(r"^```text\n(.*?)^```$", re.MULTILINE | re.DOTALL)
SHOWN = DATA_SHOWN


def example() -> tuple[str, str]:
    """The path and text of the page's only YAML example."""
    blocks = YAML_BLOCK.findall(PAGE.read_text(encoding="utf-8"))
    assert len(blocks) == 1, "spec.md must have exactly one YAML example"
    return SHOWN, str(blocks[0])


def test_the_documented_example_loads_in_the_fixture_repository(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    shutil.copytree(ROOT, root)
    shown, text = example()
    write(root, shown, text)
    tenancy = load_tenancy(RepoRoot.resolve(root), "shop")
    check = check_stack_text(text, shown)
    assert check[1] == []
    result = stack_in(check, tenancy, catalogs(), today=TODAY)
    assert result.warnings == ()  # review r1 of plan Z1.3.5, condition 8
    stack = result.value
    assert (stack.spec.data_class, stack.spec.depends_on) == ("personal", ("net",))


def test_the_page_shows_the_canonical_form_of_its_example() -> None:
    shown, text = example()
    stack, findings, _ = check_stack_text(text, shown)
    assert stack is not None, findings
    (block,) = TEXT_BLOCK.findall(PAGE.read_text(encoding="utf-8"))
    assert block == canonical_json(stack) == EXAMPLE_FORM


def test_the_page_names_no_suspended_platform() -> None:
    found = SUSPENDED_WORDS.findall(PAGE.read_text(encoding="utf-8"))
    assert found == []


def test_the_page_lists_every_spec_code() -> None:
    page = PAGE.read_text(encoding="utf-8")
    index = (DOCS.parent / "codes.md").read_text(encoding="utf-8")
    # SPEC-SHOW-* are codes of the command infra spec show, not of spec.yaml (Z1.3.10b).
    codes = set(re.findall(r"\bSPEC-(?!SHOW-)[A-Z]+-[0-9]{3}\b", index))
    assert codes == {
        "SPEC-SECRET-001",
        "SPEC-SECRET-002",
        "SPEC-STAGE-001",
        "SPEC-DEPENDS-001",
        "SPEC-CONTEXT-001",
        "SPEC-CONTEXT-002",
        "SPEC-CONTEXT-003",
        "SPEC-REGION-001",
        "SPEC-REGION-002",
        "SPEC-COMPONENT-001",
        "SPEC-COMPONENT-002",
        "SPEC-BACKUP-001",
        "SPEC-LIFECYCLE-001",
        "SPEC-NETWORK-001",
        "SPEC-CATALOG-001",
        "SPEC-CATALOG-002",
        "SPEC-CATALOG-003",
        "SPEC-VERSION-001",
        "SPEC-VERSION-002",
        "SPEC-DEPENDS-002",
        "SPEC-DEPENDS-003",
        "SPEC-REF-001",
        "SPEC-REF-002",
        "SPEC-REF-003",
        "SPEC-REF-004",
        "SPEC-REF-005",
        "SPEC-REF-006",
        "SPEC-NAME-001",
        "SPEC-NAME-002",
    }
    assert all(code in page for code in codes)
    # Every code the rules use is on both pages (plan Z1.3.3, plan Z1.3.4).
    used = {
        value
        for module in (rules, platform, names)
        for value in vars(module).values()
        if isinstance(value, str)
    }
    assert {code for code in used if re.fullmatch(r"SPEC-[A-Z]+-[0-9]{3}", code)} <= codes


def test_the_page_lists_the_catalogue_of_outputs() -> None:
    """Review r1 of plan Z1.3.3, condition 12: the table of outputs is OUTPUTS."""
    page = PAGE.read_text(encoding="utf-8")
    section = page.split("### Catalogue of outputs", 1)[1].split("###", 1)[0]
    rows = re.findall(r"^\| `([a-z]+)` \| (.+?) \|$", section, re.MULTILINE)
    documented = {
        kind: frozenset(re.findall(r"`([A-Za-z0-9]+)`", outputs)) for kind, outputs in rows
    }
    assert documented == dict(OUTPUTS)
    # The meaning, not one platform's resource (condition 13).
    assert "has no public endpoint" in section
    assert "not a single identifier" in section


def test_the_page_names_the_reserved_form() -> None:
    """Condition 16: project.bootstrap is reserved, bootstrap-<environment> is not written."""
    page = PAGE.read_text(encoding="utf-8")
    assert "no field takes it yet" in page
    assert (
        "Outputs of the stages `bootstrap-<environment>` are never written in a specification"
        in page
    )


def test_the_page_states_the_limits_of_the_code() -> None:
    """The limits on the page are the model's constants (review r1, conditions 9 and 17)."""
    page = PAGE.read_text(encoding="utf-8")
    for text in (
        f"from `/{c.CIDR_PREFIX_MIN}` to `/{c.CIDR_PREFIX_MAX}`",
        f"a multiple of {c.STORAGE_GB_STEP}, from {c.STORAGE_GB_MIN} to {c.STORAGE_GB_MAX}",
        f"from {c.RETENTION_MIN} to {c.RETENTION_MAX}",
        f"from {c.EXPIRE_MIN} to {c.EXPIRE_MAX}",
    ):
        assert text in page, text


def test_the_formats_index_lists_every_format_page() -> None:
    index = (DOCS / "README.md").read_text(encoding="utf-8")
    pages = sorted(p.name for p in DOCS.glob("*.md") if p.name != "README.md")
    assert [p for p in pages if f"({p})" not in index] == []


def test_the_page_lists_the_neutral_sizes() -> None:
    """Plan Z1.3.4, D7: the table of sizes is SIZES."""
    page = PAGE.read_text(encoding="utf-8")
    section = page.split("#### Sizes", 1)[1].split("##", 1)[0]
    rows = re.findall(r"^\| `([a-z]+)` \| ([0-9]+) \| ([0-9]+) GB \|$", section, re.MULTILINE)
    assert rows == [(name, str(size.vcpu), str(size.memory_gb)) for name, size in SIZES.items()]


def test_the_catalogue_page_agrees_with_the_catalogue() -> None:
    """Plan Z1.3.4: the values of AWS on docs/catalog.md are those of aws.yaml."""
    page = (DOCS.parent / "catalog.md").read_text(encoding="utf-8")
    aws = load_catalogs()["aws"].components["postgres"].supported
    assert isinstance(aws, ModuleSupport)
    version, size, storage, retention = (
        aws.fields[key] for key in ("version", "size", "storageGb", "backup.retentionDays")
    )
    assert isinstance(version, FieldVersions)
    assert isinstance(size, FieldSizes)
    assert isinstance(storage, FieldRange)
    assert isinstance(retention, FieldRange)
    versions = ", ".join(
        f'`"{major}"` (until {entry.standard_support_end})'
        for major, entry in sorted(version.versions.items(), key=lambda item: int(item[0]))
    )
    assert f"| `version` | {versions} |" in page
    assert f"| `storageGb` | from {storage.min} to {storage.max} {storage.unit} (gp3) |" in page
    assert f"| `backup.retentionDays` | from {retention.min} to {retention.max} days |" in page
    for name, node in size.sizes.items():
        neutral = SIZES[name]
        row = (
            f"| `{name}` | {neutral.vcpu} | from {neutral.memory_gb} GB, less than "
            f"{neutral.memory_below_gb} GB | `{node.name}` ({node.memory} {node.memory_unit}) |"
        )
        assert row in page, row
    for code in ("SPEC-CATALOG-001", "SPEC-CATALOG-002", "SPEC-CATALOG-003"):
        assert code in page


def test_the_example_of_two_limits_agrees_with_the_catalogue_and_the_format() -> None:
    """Review of the implementation r1, remark 4: the example on docs/catalog.md that sets the
    limits of AWS against those of the format comes from aws.yaml and the model's constants,
    and spec.md names no value of a platform (they live in the catalogue only)."""
    page = (DOCS.parent / "catalog.md").read_text(encoding="utf-8")
    aws = load_catalogs()["aws"].components["postgres"].supported
    assert isinstance(aws, ModuleSupport)
    storage, retention = (aws.fields[key] for key in ("storageGb", "backup.retentionDays"))
    assert isinstance(storage, FieldRange)
    assert isinstance(retention, FieldRange)
    step = c.STORAGE_GB_STEP
    lowest = -(-max(storage.min, c.STORAGE_GB_MIN) // step) * step
    highest = min(storage.max, c.STORAGE_GB_MAX) // step * step
    assert (
        f"`storageGb` on AWS is from {storage.min} to {storage.max} {storage.unit} in the "
        f"catalogue, and the format needs a multiple of {step}, so in practice from {lowest} to "
        f"{highest} is allowed. Backup retention on AWS is from {retention.min} to "
        f"{retention.max} days in the catalogue, and the format takes from {c.RETENTION_MIN} to "
        f"{c.RETENTION_MAX}."
    ) in page
    spec_page = PAGE.read_text(encoding="utf-8")
    assert "on AWS today" not in spec_page
    assert str(storage.max) not in spec_page
