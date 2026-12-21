"""backend.tf and encryption.tf (plan Z1.5.3c, D1-D3, T1-T3; plan Z1.5.3b, D1, D2, T1-T3, T5):
golden files, fixed values and the checks of the place of the state, for the key of an
environment and for the key of the project of the stage bootstrap."""

import dataclasses
import re
from pathlib import Path

import pytest

from infra.adapters.templates import load_templates
from infra.domain.render import GENERATED_FILES
from infra.domain.render.shape import VARIANTS, shape_problems
from infra.domain.render.state import StateBackend, state_files
from infra.domain.render.template import TEMPLATE_OUTPUTS, TEMPLATES
from render.stack_data import template_files
from render.state_data import BOOTSTRAP, DEV

GOLDEN = Path(__file__).parents[1] / "golden" / "render"
# The aliases of the metadata of an encrypted file: one per key, never the same twice (P8).
METADATA_ALIASES = {"infra-state-environment", "infra-state-project"}
# Any key provider but aws_kms runs or derives a key of its own; HCL labels may be bare (W1).
OTHER_PROVIDER = re.compile(r'key_provider(?! "aws_kms" "|\.aws_kms\.)')
# Every attribute of a file at any indent: HCL does not count indents, _block does (W2).
ATTRIBUTE = re.compile(r"^\s*([A-Za-z_][\w-]*)\s*=", re.MULTILINE)


def files(backend: StateBackend = DEV) -> dict[str, str]:
    return state_files(backend, load_templates())


PLACES = {"environment": (DEV, GOLDEN), "project": (BOOTSTRAP, GOLDEN / "bootstrap")}


@pytest.mark.parametrize("key_of", sorted(PLACES))
@pytest.mark.parametrize("name", ["backend.tf", "encryption.tf"])
def test_golden(name: str, key_of: str) -> None:
    backend, directory = PLACES[key_of]
    text = files(backend)[name]
    assert text.encode("utf-8") == (directory / name).read_bytes()
    assert "\r" not in text and text.endswith("}\n") and not text.endswith("\n\n")
    assert text.startswith("# Written by infra.")
    assert "/*" not in text  # a block comment hides an attribute from ATTRIBUTE (W2)
    assert files(backend)[name] == text  # a second render gives the same bytes


def _block(text: str, header: str) -> dict[str, str]:
    """The attributes of the block that opens with the line ``header``, without its nested
    blocks; ``KeyError`` when a line has no attribute or the block is not there once."""
    lines = text.split("\n")
    (start,) = [i for i, line in enumerate(lines) if line.strip() == header]
    indent = len(lines[start]) - len(lines[start].lstrip()) + 2
    found: dict[str, str] = {}
    for line in lines[start + 1 :]:
        if line.strip() == "}" and len(line) - len(line.lstrip()) == indent - 2:
            return found
        if line.strip() and len(line) - len(line.lstrip()) == indent:
            name, _, value = line.strip().partition(" = ")
            assert name not in found and value, line
            found[name.strip()] = value.strip()
    raise KeyError(header)


def test_the_backend_has_exactly_its_attributes() -> None:
    # No encrypt or kms_key_id (they would replace the bucket's key, ADR-040), no profile,
    # shared_config_files, shared_credentials_files, assume_role or endpoints (ADR-016).
    opened = [line.strip() for line in files()["backend.tf"].split("\n") if "{" in line]
    assert opened == ["terraform {", 'backend "s3" {']
    backend = {
        "bucket": '"acme-shop-project-state-012345678901-eu-central-1-an"',
        "key": '"shop/dev/files.tfstate"',
        "region": '"eu-central-1"',
        "use_lockfile": "true",
        "allowed_account_ids": '["123456789012"]',
    }
    assert _block(files()["backend.tf"], 'backend "s3" {') == backend
    assert ATTRIBUTE.findall(files()["backend.tf"]) == list(backend)


# The label, the alias of the metadata, the alias of the KMS key and the account of the
# credentials of each key, written out (W4: the exact alias of the project).
KEYS = {
    "environment": ("state_environment", "infra-state-environment", "dev", "123456789012"),
    "project": ("state_project", "infra-state-project", "project", "012345678901"),
}


@pytest.mark.parametrize("key_of", sorted(KEYS))
def test_the_encryption_has_its_fixed_names_and_its_key(key_of: str) -> None:
    label, alias, kms, account = KEYS[key_of]
    text = files(PLACES[key_of][0])["encryption.tf"]
    # allowed_account_ids here is no check of the account (ADR-007): only pinned.
    attributes = {
        "kms_key_id": f'"arn:aws:kms:eu-central-1:012345678901:alias/acme-shop-{kms}-state"',
        "key_spec": '"AES_256"',
        "region": '"eu-central-1"',
        "allowed_account_ids": f'["{account}"]',
        "encrypted_metadata_alias": f'"{alias}"',
    }
    assert _block(text, f'key_provider "aws_kms" "{label}" {{') == attributes
    assert ATTRIBUTE.findall(text) == [*attributes, "keys", *2 * ["method", "enforced"]]
    assert _block(text, f'method "aes_gcm" "{label}" {{') == {
        "keys": f"key_provider.aws_kms.{label}"
    }
    for target in ("state {", "plan {"):
        assert _block(text, target) == {"method": f"method.aes_gcm.{label}", "enforced": "true"}
    # Every line that opens a block, not only quoted labels: a block may be one line (W1).
    assert [line.strip() for line in text.split("\n") if "{" in line] == [
        *("terraform {", "encryption {", f'key_provider "aws_kms" "{label}" {{'),
        *(f'method "aes_gcm" "{label}" {{', "state {", "plan {"),
    ]
    assert not OTHER_PROVIDER.search(text) and "fallback" not in text
    assert f'encrypted_metadata_alias = "{alias}"\n' in text


def test_the_two_keys_have_other_aliases_of_the_metadata() -> None:
    found = {
        key_of: re.findall(r"encrypted_metadata_alias = (.*)\n", files(backend)["encryption.tf"])
        for key_of, (backend, _) in PLACES.items()
    }
    assert found == {
        "environment": ['"infra-state-environment"'],
        "project": ['"infra-state-project"'],
    }


@pytest.mark.parametrize(
    ("region", "partition"), [("eu-central-1", "aws"), ("us-gov-west-1", "aws-us-gov")]
)
def test_the_arn_of_the_key_is_in_the_partition_of_the_region(region: str, partition: str) -> None:
    backend = dataclasses.replace(DEV, region=region)
    assert backend.key_arn == f"arn:{partition}:kms:{region}:012345678901:alias/acme-shop-dev-state"


@pytest.mark.parametrize("name", TEMPLATES)
def test_every_template_has_fixed_aliases_of_the_metadata_each_once(name: str) -> None:
    # What it prints with the values of the tests: a comment of Jinja2 cannot split a word
    # (W1). The loops of plan Z1.5.3a take pairs, so no longer the value "x" everywhere.
    text = template_files()[name]
    aliases = re.findall(r"^\s*encrypted_metadata_alias\s*=\s*(.*)$", text, re.MULTILINE)
    assert all(re.fullmatch(r'"[a-z-]+"', alias) for alias in aliases), aliases
    found = [alias.strip('"') for alias in aliases]
    assert len(found) == len(set(found)) and set(found) <= METADATA_ALIASES
    assert not OTHER_PROVIDER.search(text)


def test_two_places_differ_in_values_only() -> None:
    other = StateBackend(
        "b-111122223333-eu-west-1-an",
        "crm/prod/bootstrap-prod.tfstate",
        "kk",
        "111122223333",
        "eu-west-1",
        "444455556666",
    )
    strip = re.compile(r'"[^"]*"')
    assert {n: strip.sub("", t) for n, t in files(other).items()} == {
        n: strip.sub("", t) for n, t in files().items()
    }


# T5 of plan Z1.5.3b (W6, S5): each template gives one file of a stage in one variant.
def test_each_template_gives_a_file_of_a_stage_in_its_variant() -> None:
    assert sorted(TEMPLATE_OUTPUTS) == list(TEMPLATES)
    assert {output for output, _ in TEMPLATE_OUTPUTS.values()} == {
        name for name in GENERATED_FILES if name.endswith(".tf")
    }
    for output, variant in TEMPLATE_OUTPUTS.values():
        assert variant in VARIANTS.get(output, {None: ()})


def test_the_texts_of_the_two_templates_of_the_key_swapped_fail() -> None:
    templates = dict(load_templates())
    templates["encryption.tf"], templates["encryption.project.tf"] = (
        templates["encryption.project.tf"],
        templates["encryption.tf"],
    )
    for name, text in template_files(templates).items():
        output, variant = TEMPLATE_OUTPUTS[name]
        expected = name.startswith("encryption.")
        assert bool(shape_problems(output, text, variant=variant)) is expected, name


FIELDS = ("bucket", "key", "key_alias", "account", "region", "credentials_account", "key_of")


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("value", ['x"y', "x y", "${file(x)}", "x\n", "%{if}", "ą", 1, None])
def test_a_value_outside_the_pattern_ends_the_render(field: str, value: object) -> None:
    # The place checks itself; what its checks let through, the literal stops (the key).
    with pytest.raises(ValueError, match=r"the place of the state is wrong|outside its") as raised:
        files(StateBackend(**(dataclasses.asdict(DEV) | {field: value})))
    assert str(value) not in str(raised.value)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("account", "12345678901"),
        ("account", "0123456789012"),
        ("credentials_account", "999"),
        ("credentials_account", "12345678901a"),
        ("region", "eu-centrl"),
        ("bucket", "a.b.c-012345678901-eu-central-1-an"),
        ("bucket", "Evil-bucket"),
        ("bucket", "x"),
        ("key_alias", "aws/s3"),
        ("key_alias", "Acme-key"),
        ("key_alias", "-acme"),
        ("key", "../shop/dev/x.tfstate"),
        ("key", "shop/../prod/x.tfstate"),
        ("key", "/shop/dev/x.tfstate"),
    ],
)
def test_the_place_of_the_state_checks_itself(field: str, value: str) -> None:
    with pytest.raises(ValueError, match="the place of the state is wrong") as raised:
        StateBackend(**(dataclasses.asdict(DEV) | {field: value}))
    assert value not in str(raised.value)


# T2 of plan Z1.5.3b (W3, S4): the key of the project with the key of the object of the stage
# bootstrap and the account of the backend, and with nothing else.
@pytest.mark.parametrize(
    ("place", "changes"),
    [
        (BOOTSTRAP, {"key_of": "environment"}),
        (BOOTSTRAP, {"credentials_account": "123456789012"}),
        (BOOTSTRAP, {"key": "shop/dev/files.tfstate"}),
        (BOOTSTRAP, {"key": "shop/dev/_bootstrap.tfstate"}),
        (BOOTSTRAP, {"key": "_bootstrap.tfstate"}),
        (BOOTSTRAP, {"key": "shop//_bootstrap.tfstate"}),
        (BOOTSTRAP, {"key": "Shop/_bootstrap.tfstate"}),
        (BOOTSTRAP, {"key": "shop/_Bootstrap.tfstate"}),
        (BOOTSTRAP, {"key": "shop/_bootstrap.tfstate.tfstate"}),
        (BOOTSTRAP, {"key": "shop/bootstrap.tfstate"}),
        (BOOTSTRAP, {"key_of": "Project"}),
        (BOOTSTRAP, {"key_of": None}),
        (DEV, {"key": "shop/_bootstrap.tfstate"}),
        (DEV, {"key": "a/b/_bootstrap.tfstate"}),
        (DEV, {"key": "_bootstrap.tfstate"}),
        (DEV, {"key": "a//_bootstrap.tfstate"}),
        (DEV, {"key": "SHOP/_bootstrap.tfstate"}),
        (DEV, {"key_of": "project"}),
        (DEV, {"key_of": ["environment"]}),
    ],
)
def test_the_key_of_the_project_belongs_to_the_bootstrap_alone(
    place: StateBackend, changes: dict[str, object]
) -> None:
    with pytest.raises(ValueError, match="the place of the state is wrong") as raised:
        StateBackend(**(dataclasses.asdict(place) | changes))
    assert all(str(value) not in str(raised.value) for value in changes.values())


@pytest.mark.parametrize(
    "key", ["shop/_bootstrap.tfstate", "ab/_bootstrap.tfstate", "a-1/_bootstrap.tfstate"]
)
def test_the_key_of_the_project_with_a_key_of_a_bootstrap(key: str) -> None:
    assert StateBackend(**(dataclasses.asdict(BOOTSTRAP) | {"key": key})).key_of == "project"
    assert DEV.key_of == "environment"
