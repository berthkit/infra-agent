"""The files of a stage beside its state (plan Z1.5.3a, T1-T6, T9): golden files, structure
without values, the provider, the calls, the file of inputs, the sources of modules and the
alphabet of the tags."""

import dataclasses
import json
import re
import string
from pathlib import Path
from types import SimpleNamespace

import pytest

import infra
from infra.adapters.catalog import load_catalogs
from infra.adapters.templates import load_templates
from infra.cli.exit_codes import exit_code_for
from infra.domain.naming.tags import TAG_VALUE_PUNCTUATION, stack_tags
from infra.domain.render import InputField, ModuleCall, StageMapping
from infra.domain.render.hcl import VARIABLE_PREFIX, HclText
from infra.domain.render.providers import PROVIDER_LOCK_FILE
from infra.domain.render.stack import (
    AWS_PROVIDER_VERSION,
    INPUTS_FILE,
    MODULE_REGISTRIES,
    MODULE_TAG,
    TOOL_VARIABLES,
    AwsProvider,
    ModulePackage,
    aws_provider,
    module_packages,
    module_sources,
    stack_files,
)
from infra.domain.results import Blocked
from infra.domain.tenancy.ids import ID_PATTERN
from render.hcl_shape import shape_problems
from render.render_data import ACCOUNT, OTHER, REGION, Checked, bucket, checked, other_stage, stage
from render.stack_data import COMMIT, DIGEST, LOCK, TWO, call_lines, files, module_lines
from spec.eu_data import eu_stage, eu_tenancy, shown

GOLDEN = Path(__file__).parents[1] / "golden" / "render" / "stack"
SRC = Path(infra.__file__).resolve().parent
TF = ("main.tf", "outputs.tf", "providers.tf", "variables.tf", "versions.tf")


def sources(case: Checked) -> dict[str, object]:
    return dict(module_sources(module_packages(case.stack, load_catalogs(), LOCK, case.locate)))


# --- T1: golden files -----------------------------------------------------------------------


def test_the_files_of_a_stage() -> None:
    assert sorted(files()) == sorted((INPUTS_FILE, PROVIDER_LOCK_FILE, *TF))
    golden = sorted(path.name for path in GOLDEN.iterdir())
    # The other two: test_stage_modules.py and test_render_bytes.py.
    assert golden == sorted([*files(), "modules.yaml", "names.lock.yaml"])


@pytest.mark.parametrize("name", sorted((INPUTS_FILE, PROVIDER_LOCK_FILE, *TF)))
def test_golden(name: str) -> None:
    text = files()[name]
    assert text.encode("utf-8") == (GOLDEN / name).read_bytes()
    assert "\r" not in text and text.endswith("\n") and not text.endswith("\n\n")
    assert "/*" not in text
    assert files()[name] == text  # a second render gives the same bytes


# --- T2: the structure has no values --------------------------------------------------------


def test_two_stages_differ_in_the_file_of_inputs_only() -> None:
    ours = files()
    theirs = files(
        other_stage(
            bucket("assets", versioning=False, expire=1, noncurrent=None),
            bucket("logs-archive", expire=36_500, noncurrent=1),
        )
    )
    assert {name: theirs[name] for name in TF} == {name: ours[name] for name in TF}
    assert theirs[INPUTS_FILE] != ours[INPUTS_FILE]
    values = {*OTHER, *OTHER.values(), REGION, ACCOUNT, "36500", "eu-central-1"}
    assert [value for value in sorted(values) if any(value in ours[n] for n in TF)] == []


def test_the_order_of_the_components_changes_nothing() -> None:
    assert files(stage(*reversed(TWO))) == files()


# --- T3: the provider -----------------------------------------------------------------------


def test_the_provider_has_exactly_its_lines() -> None:
    # No profile, shared_config_files, shared_credentials_files, assume_role or endpoints
    # (ADR-016, deferral 394); the grammar holds every line, this the exact attributes.
    text = files()["providers.tf"]
    assert shape_problems("providers.tf", text) == []
    lines = [line.strip() for line in text.split("\n") if line.strip()[:1] not in {"", "#", "}"}]
    assert lines == [
        'provider "aws" {',
        "region              = var.region",
        "allowed_account_ids = var.allowed_account_ids",
        "default_tags {",
        "tags = var.default_tags",
    ]


def test_the_version_of_the_provider_is_exact() -> None:
    text = files()["versions.tf"]
    assert shape_problems("versions.tf", text) == []
    assert '      source  = "hashicorp/aws"\n      version = "6.74.0"\n' in text
    assert AWS_PROVIDER_VERSION == "6.74.0"
    # The lists of types of the catalogue come from the same version (research F23).
    refs = {s.ref.split(":")[0] for s in load_catalogs()["aws"].sources.values()}
    providers = {ref for ref in refs if ref.startswith("hashicorp/terraform-provider-aws@")}
    assert providers == {f"hashicorp/terraform-provider-aws@v{AWS_PROVIDER_VERSION}"}


# --- T4: variables.tf, main.tf and the file of inputs from the calls ------------------------


def test_no_variable_of_infra_starts_like_one_of_a_component() -> None:
    text = files()["variables.tf"]
    names = re.findall(r'^variable "([^"]+)" \{$', text, re.MULTILINE)
    assert names == [*TOOL_VARIABLES, "component_assets", "component_logs-archive"]
    assert not any(name.startswith(VARIABLE_PREFIX) for name in TOOL_VARIABLES)
    assert sorted(json.loads(files()[INPUTS_FILE])) == sorted(names)
    # The grammar cannot see a missing line (DevOps 1, Security D1 of impl-rv r1).
    types = dict(zip(TOOL_VARIABLES, ("tuple([string])", "map(string)", "string"), strict=True))
    blocks = re.findall(r'^variable "([^"]+)" \{\n(.*?)\n\}$', text, re.MULTILINE | re.DOTALL)
    assert [name for name, _ in blocks] == names
    for name, body in blocks:
        lines = [" ".join(line.split()) for line in body.split("\n")]
        assert lines[0] == "type = " + types.get(name, "object({")
        assert lines[-1] == "nullable = false" and lines.count("nullable = false") == 1
        assert not any(line.startswith("default") for line in lines)


TWO_FIELDS = (("a_b", InputField("bool", False)), ("zz", InputField("list(string)", True)))


def made_up(inputs: dict[str, dict[str, object]] | None = None) -> StageMapping:
    """A stage of one call with two fields outside the contract of a bucket."""
    call = ModuleCall("assets", "component_assets", "aws/s3-bucket", TWO_FIELDS)
    found = {"component_assets": {"a_b": True, "zz": None}} if inputs is None else inputs
    return StageMapping((call,), found, ())  # type: ignore[arg-type]


def render(mapping: StageMapping, case: Checked | None = None) -> dict[str, str]:
    case = case or stage(bucket("assets"))
    provider = aws_provider(case.stack, case.tenancy)
    return stack_files(
        mapping,
        provider,
        module_sources(module_packages(case.stack, load_catalogs(), LOCK, case.locate)),
        load_templates(),
    )


def test_the_three_files_come_from_the_fields_of_the_calls() -> None:
    found = render(made_up())
    assert (
        "  type = object({\n    a_b = bool\n    zz  = list(string)\n  })\n" in found["variables.tf"]
    )
    assert (
        "  a_b = var.component_assets.a_b\n  zz  = var.component_assets.zz\n}\n" in found["main.tf"]
    )
    assert json.loads(found[INPUTS_FILE])["component_assets"] == {"a_b": True, "zz": None}


@pytest.mark.parametrize(
    "inputs",
    [
        {"component_assets": {"a_b": True}},
        {"component_assets": {"zz": None, "a_b": True}},
        {"component_assets": {"a_b": True, "zz": None, "c": 1}},
        {"component_assets": {"a_b": True, "zz": None}, "component_logs": {}},
        {"component_logs": {"a_b": True, "zz": None}},
    ],
)
def test_inputs_other_than_the_fields_of_the_calls_are_a_bug(
    inputs: dict[str, dict[str, object]],
) -> None:
    with pytest.raises(ValueError, match="are not the") as caught:
        render(made_up(inputs))
    assert "assets" not in str(caught.value)


def test_a_module_without_a_source_is_a_bug() -> None:
    case = stage(bucket("assets"))
    provider = aws_provider(case.stack, case.tenancy)
    with pytest.raises(ValueError, match="has no source"):
        stack_files(case.mapping(), provider, {}, load_templates())


# --- T5: a value is a value -----------------------------------------------------------------

HOSTILE = '${file("~/.aws/credentials")}%{if true}'


def test_an_expression_in_a_value_reaches_the_file_of_inputs_as_it_is() -> None:
    # Past the validation of spec.yaml, which refuses '${' (ADR-045, point 1).
    case = stage(bucket("assets"))
    mapping = case.mapping()
    inputs = {"component_assets": {**mapping.inputs["component_assets"], "base_name": HOSTILE}}
    found = render(dataclasses.replace(mapping, inputs=inputs), case)
    assert json.loads(found[INPUTS_FILE])["component_assets"]["base_name"] == HOSTILE
    assert '"base_name": "${file(\\"~/.aws/credentials\\")}%{if true}",' in found[INPUTS_FILE]
    assert all("${" not in found[name] and "%{" not in found[name] for name in TF)
    assert {name: found[name] for name in TF} == {name: render(mapping, case)[name] for name in TF}


# --- T6: the sources of modules, the provider and its values --------------------------------


def test_the_source_of_a_module_comes_from_its_package() -> None:
    assert sources(stage(*TWO)) == {
        "aws/s3-bucket": HclText(
            f'"oci://ghcr.io/example/infra-modules//aws/s3-bucket?digest={DIGEST}"'
        )
    }


def test_main_has_one_block_for_each_call_with_the_source_of_its_package() -> None:
    # Another block from any registry is in the grammar line by line (WEAKENINGS m6).
    assert module_lines(files()["main.tf"]) == call_lines()
    assert len(call_lines()) == 2 * len(TWO)


def test_main_takes_the_sources_of_any_lock() -> None:
    # T3 of plan Z1.5.1a: a second lock, another repository and digest, gives its own lines.
    other = {
        "aws/s3-bucket": ModulePackage(
            "ghcr.io/other/modules", "sha256:" + "cd" * 32, "aws/s3-bucket/v0.2.0", "2e" * 20
        )
    }
    for lock in (LOCK, other):
        assert module_lines(files(lock=lock)["main.tf"]) == call_lines(lock=lock)
    assert call_lines(lock=other) != call_lines()
    assert "ghcr.io/other/modules//aws/s3-bucket?digest=sha256:cdcd" in call_lines(lock=other)[1]


@pytest.mark.parametrize(
    "lock",
    [
        {},
        {"aws/s3-bucket-v2": LOCK["aws/s3-bucket"]},
        {"AWS/s3-bucket": LOCK["aws/s3-bucket"]},
        {"aws/s3-bucket ": LOCK["aws/s3-bucket"]},
        {"s3-bucket": LOCK["aws/s3-bucket"]},
    ],
    ids=["empty", "another-module", "case", "space", "no-platform"],
)
def test_a_module_without_its_exact_package_blocks_every_component(
    lock: dict[str, ModulePackage],
) -> None:
    case = stage(*TWO)
    with pytest.raises(Blocked) as caught:
        module_packages(case.stack, load_catalogs(), lock, case.locate)
    findings = caught.value.findings
    assert [(f.source, f.severity, f.code) for f in findings] == 2 * [
        ("render", "blocked", "RENDER-SUPPORT-001")
    ]
    assert [f.location.field for f in findings if f.location] == [
        "spec.components[0].type",
        "spec.components[1].type",
    ]
    assert exit_code_for(findings) == 2
    for finding in findings:
        assert finding.message.startswith("This version of infra has no package of the module")
        assert "render the stage with a later version of infra" in finding.message
        assert "docs/codes.md" in finding.message
        assert not any(word in finding.message for word in ("s3-bucket", "ghcr", "assets"))


@pytest.mark.parametrize("types", [("bucket", "postgres"), ("postgres", "bucket")])
def test_a_lock_with_one_of_two_modules_blocks_only_the_other(types: tuple[str, str]) -> None:
    # The block is at the component without a package, wherever the one with a package stands.
    case = stage(bucket("assets")).with_components(*(SimpleNamespace(type=t) for t in types))
    with pytest.raises(Blocked) as caught:
        module_packages(case.stack, load_catalogs(), LOCK, case.locate)
    (found,) = caught.value.findings
    assert found.code == "RENDER-SUPPORT-001" and found.location is not None
    assert found.location.field == f"spec.components[{types.index('postgres')}].type"
    postgres = ModulePackage("ghcr.io/x/y", DIGEST, "aws/rds-postgres/v0.1.0", COMMIT)
    both = LOCK | {"aws/rds-postgres": postgres}
    assert module_packages(case.stack, load_catalogs(), both, case.locate) == both


def test_an_entry_of_the_lock_must_be_a_package() -> None:
    case = stage(bucket("assets"))
    lock = {"aws/s3-bucket": ("ghcr.io/example/infra-modules", DIGEST)}
    with pytest.raises(ValueError, match="must be a package"):
        module_packages(case.stack, load_catalogs(), lock, case.locate)  # type: ignore[arg-type]


TAG = "aws/s3-bucket/v0.1.0"


@pytest.mark.parametrize(
    ("repository", "digest"),
    [
        ("ghcr.io/X/infra-modules", DIGEST),
        ("docker.io/x/infra-modules", DIGEST),
        ("xghcr.io/x", DIGEST),
        ("ghcr.io.example.com/x", DIGEST),
        ("ghcr.io:443/x", DIGEST),
        ("GHCR.io/x", DIGEST),
        ("ghcr.io", DIGEST),
        ("ghcr.io/../infra-modules", DIGEST),
        ("ghcr.io/x/../y", DIGEST),
        ("ghcr.io//x", DIGEST),
        ("ghcr.io/x/", DIGEST),
        ("https://ghcr.io/x", DIGEST),
        ('ghcr.io/x"', DIGEST),
        ("ghcr.io/x\n", DIGEST),
        ("ghcr.io/x", "sha512:" + "a" * 64),
        ("ghcr.io/x", "sha256:" + "A" * 64),
        ("ghcr.io/x", DIGEST + "\n"),
        ("ghcr.io/x", "a" * 64),
        (b"ghcr.io/x", DIGEST),
    ],
)
def test_a_package_checks_itself(repository: str, digest: str) -> None:
    with pytest.raises(ValueError, match="a package of a module needs") as caught:
        ModulePackage(repository, digest, TAG, COMMIT)
    assert "ghcr" not in str(caught.value)


@pytest.mark.parametrize(
    ("tag", "commit"),
    [
        ("aws/s3-bucket/v0.1", COMMIT),
        ("aws/s3-bucket/0.1.0", COMMIT),
        ("aws/s3-bucket/v01.1.0", COMMIT),
        ("aws/s3-bucket/v0.1.0-rc1", COMMIT),
        ("gcp/s3-bucket/v0.1.0", COMMIT),
        ("aws/S3-bucket/v0.1.0", COMMIT),
        ("aws/s/v0.1.0", COMMIT),
        ("s3-bucket/v0.1.0", COMMIT),
        (TAG + "\n", COMMIT),
        (TAG, COMMIT[:-1]),
        (TAG, COMMIT.upper()),
        (TAG, COMMIT + "\n"),
        (TAG, COMMIT + "0"),
        (TAG.encode(), COMMIT),
        (TAG, None),
    ],
)
def test_a_package_names_a_release_of_its_module(tag: str, commit: str) -> None:
    with pytest.raises(ValueError, match="a package of a module needs") as caught:
        ModulePackage("ghcr.io/x", DIGEST, tag, commit)
    assert "s3-bucket" not in str(caught.value)


def test_the_tags_and_registries_of_modules() -> None:
    assert frozenset({"ghcr.io"}) == MODULE_REGISTRIES
    for tag in (TAG, "scaleway/bucket/v10.0.12", "aws/rds-postgres/v1.2.3"):
        assert re.fullmatch(MODULE_TAG, tag)
        assert ModulePackage("ghcr.io/x", DIGEST, tag, COMMIT).tag == tag


def test_the_values_of_the_provider_are_in_the_file_of_inputs() -> None:
    found = json.loads(files()[INPUTS_FILE])
    assert found["allowed_account_ids"] == [ACCOUNT]  # dev of shop: the account of the run
    assert found["region"] == REGION
    assert found["default_tags"] == dict(
        stack_tags(
            client="acme", project="shop", environment="dev", stage="files", owner="platform-team"
        )
    )


def test_the_provider_belongs_to_a_stage_of_aws() -> None:
    eu = checked(eu_stage("files", bucket("assets")), shown("files", "eu"), eu_tenancy())
    with pytest.raises(ValueError, match="no stage of an AWS environment"):
        aws_provider(eu.stack, eu.tenancy)
    case = stage(bucket("assets"))
    environments = dict(case.tenancy.project.environments)
    environments["dev"] = environments["dev"].model_copy(update={"aws": None})
    project = case.tenancy.project.model_copy(update={"environments": environments})
    without = dataclasses.replace(case.tenancy, project=project)
    with pytest.raises(ValueError, match="no stage of an AWS environment"):
        aws_provider(case.stack, without)


@pytest.mark.parametrize(
    "change",
    [{"account": "12345678901"}, {"account": "x"}, {"region": "fr-par"}, {"tags": {"a": 1}}],
)
def test_the_provider_checks_itself(change: dict[str, object]) -> None:
    valid = {"region": REGION, "account": ACCOUNT, "tags": {}}
    with pytest.raises(ValueError, match="the provider of AWS needs"):
        AwsProvider(**(valid | change))  # type: ignore[arg-type]


def test_no_path_of_modules_in_the_code_of_infra() -> None:
    # A local module is only ever a copy in a test (plan Z1.5.3a, C17; Security D3).
    found = [
        path.relative_to(SRC).as_posix()
        for path in SRC.rglob("*")
        if path.is_file()
        and path.suffix in {".py", ".j2", ".yaml", ".json"}
        and "INFRA_MODULES_PATH" in path.read_text(encoding="utf-8")
    ]
    assert found == []


# --- T9: the alphabet of identifiers and of the values of tags (deferral 530) ---------------


def test_the_characters_of_identifiers_are_those_of_the_values_of_tags() -> None:
    taken = {c for c in string.printable if ID_PATTERN.fullmatch(f"a{c}a")}
    assert taken
    assert taken <= set(string.ascii_letters + string.digits + TAG_VALUE_PUNCTUATION)
