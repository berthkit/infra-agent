"""The check of the product before a render gives its files away (plan Z1.5.9a, D3, T7, T8;
conditions Security 2, 4 and 5).

The hostile constructions go into the templates, as a changed installation would put them,
and the grammar and the list of forbidden tokens are each turned off once: either one alone
still ends the render with ``RENDER-CODE-001`` (Security 2)."""

import json
import re
from collections.abc import Mapping

import pytest

from infra.adapters.templates import load_templates
from infra.domain.naming import names_lock_bytes
from infra.domain.render import (
    GENERATED_FILES,
    ModulePackage,
    generated,
    generated_files,
    shape,
    stage_modules,
    stage_modules_bytes,
    state_files,
)
from infra.domain.results import Failed
from render.stack_data import DIGEST, MANIFEST, example_files
from render.state_data import BOOTSTRAP, lock
from render.test_shape_corpus import P

LOCK = names_lock_bytes(lock())
CODE = "RENDER-CODE-001"
POSITION = re.compile(r"(?P<name>[a-z._]+):(?P<line>[0-9]+): ")


def problems(texts: Mapping[str, str], data: bytes = LOCK, manifest: bytes = MANIFEST) -> list[str]:
    """The messages of the check, each one of RENDER-CODE-001 and with its advice."""
    with pytest.raises(Failed) as caught:
        generated_files(texts, data, manifest)
    found = caught.value.findings
    assert all(f.code == CODE and f.severity == "error" and f.source == "render" for f in found)
    assert all("Reinstall infra from a release" in f.message for f in found)
    return [f.message.split(" Nothing of the stage")[0] for f in found]


def test_the_files_of_a_stage_pass_as_bytes_in_the_order_of_names() -> None:
    texts = example_files()
    files = generated_files(texts, LOCK, MANIFEST)
    assert list(files) == sorted(GENERATED_FILES)
    assert files == {name: text.encode() for name, text in texts.items()} | {
        "modules.yaml": MANIFEST,
        "names.lock.yaml": LOCK,
    }


def test_a_missing_file_and_one_that_is_not_of_infra() -> None:
    texts = example_files()
    del texts["outputs.tf"]
    texts["override.tf"] = 'data "external" "x" {\n}\n'
    assert problems(texts) == [
        "outputs.tf: missing",
        "a file that is not one of the files of infra",
    ]


@pytest.mark.parametrize(
    ("removed", "added"),
    [("region", None), (None, "component_x")],
    ids=["a-variable-without-a-value", "a-value-without-a-variable"],
)
def test_the_keys_of_the_inputs_are_the_variables(removed: str | None, added: str | None) -> None:
    texts = example_files()
    data = json.loads(texts["inputs.auto.tfvars.json"])
    data.pop(removed, None)
    data |= {} if added is None else {added: {}}
    texts["inputs.auto.tfvars.json"] = json.dumps(data) + "\n"
    assert problems(texts) == [
        "inputs.auto.tfvars.json: its keys are not the variables of variables.tf"
    ]


@pytest.mark.parametrize(
    "text",
    ["[]\n", "{\n", '{"region": "a", "region": "b"}\n', "{}", "{}\r\n", "{}\n\udc80"],
    ids=["a-list", "no-json", "a-key-twice", "no-lf", "cr", "a-lone-surrogate"],
)
def test_the_file_of_inputs_is_a_json_object(text: str) -> None:
    texts = example_files() | {"inputs.auto.tfvars.json": text}
    assert problems(texts) == [
        "inputs.auto.tfvars.json: not a JSON object with unique keys, a CR or no LF at the end"
    ]


def test_a_variable_in_another_form_needs_its_value_too() -> None:
    # With the grammar off, a variable in a form it refuses is still counted.
    texts = example_files()
    texts["variables.tf"] += "variable extra {\n}\n"
    assert "inputs.auto.tfvars.json: its keys are not the variables of variables.tf" in (
        problems(texts)
    )


@pytest.mark.parametrize("data", [b"", b"x: 1\n", LOCK.replace(b"acme", b"ACME")])
def test_the_lock_of_names_reads_back(data: bytes) -> None:
    assert problems(example_files(), data) == [
        "names.lock.yaml: it does not read back as a lock of infra"
    ]


OTHER = "sha256:" + "cd" * 32
BUCKET, POSTGRES = "aws/s3-bucket", "aws/rds-postgres"


def recorded(digests: Mapping[str, str]) -> bytes:
    """A manifest of the digests by module, with tags and commits of its own."""
    packages = {
        module: ModulePackage("ghcr.io/x/y", digest, f"{module}/v7.0.0", "9f" * 20)
        for module, digest in digests.items()
    }
    return stage_modules_bytes(stage_modules(packages))


def test_the_manifest_of_modules_is_that_of_main() -> None:
    texts, expected = example_files(), ["modules.yaml: its modules are not the packages of main.tf"]
    for wrong in ({BUCKET: OTHER}, {POSTGRES: DIGEST}, {BUCKET: DIGEST, POSTGRES: OTHER}):
        assert problems(texts, manifest=recorded(wrong)) == expected
    main = texts["main.tf"].replace(DIGEST, OTHER, 1)  # one of its two blocks
    assert problems(texts | {"main.tf": main}) == expected
    # The bound its docstring names: a tag and a commit have no second source.
    assert generated_files(texts, LOCK, recorded({BUCKET: DIGEST}))


@pytest.mark.parametrize("data", [b"", MANIFEST + b"# x\n", MANIFEST.replace(b"\n", b"\r\n")])
def test_the_manifest_of_modules_reads_back(data: bytes) -> None:
    assert problems(example_files(), manifest=data) == [
        "modules.yaml: it does not read back as a manifest of infra"
    ]


# T7: what a changed template could write, at the end of main.tf. Every one of LISTED is on
# the list of forbidden tokens; BY_GRAMMAR only the grammar refuses: a stage may read another
# with terraform_remote_state (ADR-045 point 2), and a source is a string.
LISTED = P | {
    "provisioner": 'provisioner "local-exec" {\n  command = "calc"\n}\n',
    "connection": 'connection {\n  host = "x"\n}\n',
    "file": 'output "x_y" {\n  value = file("x")\n}\n',
    "core-filesha256": 'output "x_y" {\n  value = core::filesha256("x")\n}\n',
    "templatestring": 'output "x_y" {\n  value = templatestring(var.region, {})\n}\n',
    "aws-instance": 'resource "aws_instance" "x" {\n}\n',
    "data-external": 'data "external" "x" {\n  program = ["calc"]\n}\n',
}
BY_GRAMMAR = {
    "remote-state": 'data "terraform_remote_state" "x" {\n  backend = "local"\n}\n',
    "local-source": 'module "x" {\n  source = "./local"\n}\n',
}
WORDS = ("calc", "nope", "local-exec", "aws_instance", "external", "./local", "file(")


def injected(snippet: str) -> dict[str, str]:
    templates = dict(load_templates())
    templates["main.tf"] += "\n" + snippet
    return example_files(templates)


@pytest.mark.parametrize("case", sorted(LISTED | BY_GRAMMAR))
def test_a_template_with_a_forbidden_construction_ends_the_render(case: str) -> None:
    found = problems(injected((LISTED | BY_GRAMMAR)[case]))
    golden_lines = example_files()["main.tf"].count("\n")
    assert found
    for problem in found:  # the file and the line, never the text of the line (Security 5)
        position = POSITION.match(problem)
        assert position is not None and position["name"] == "main.tf", problem
        assert int(position["line"]) > golden_lines
        assert not any(word in problem for word in WORDS), problem


@pytest.mark.parametrize("case", sorted(LISTED))
def test_the_list_alone_ends_the_render(monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    everything = (re.compile(r".*"),)
    monkeypatch.setattr(shape, "GRAMMAR", dict.fromkeys(shape.GRAMMAR, everything))
    found = problems(injected(LISTED[case]))
    assert found and all("a forbidden token" in problem for problem in found)


@pytest.mark.parametrize("case", sorted(LISTED | BY_GRAMMAR))
def test_the_grammar_alone_ends_the_render(monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    monkeypatch.setattr(generated, "forbidden_problems", lambda name, text: [])
    found = problems(injected((LISTED | BY_GRAMMAR)[case]))
    assert found and all("outside the grammar" in problem for problem in found)


def test_without_both_checks_the_constructions_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    # The two tests above prove something: with neither check, the same files pass.
    monkeypatch.setattr(shape, "GRAMMAR", dict.fromkeys(shape.GRAMMAR, (re.compile(r".*"),)))
    monkeypatch.setattr(generated, "forbidden_problems", lambda name, text: [])
    for snippet in (LISTED | BY_GRAMMAR).values():
        assert generated_files(injected(snippet), LOCK, MANIFEST)


def test_the_render_of_an_environment_refuses_the_key_of_the_project() -> None:
    # W1 of plan Z1.5.3b: the check of the product names no variant, so a whole encryption.tf
    # of the key of the project is refused at each line that differs.
    texts = example_files() | {
        "encryption.tf": state_files(BOOTSTRAP, load_templates())["encryption.tf"]
    }
    assert problems(texts) == [
        f"encryption.tf:{n}: outside the variant environment of the file"
        for n in (5, 10, 13, 14, 18, 23)
    ]


def test_a_file_of_infra_without_a_grammar_ends_the_render(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Security 4: a file tofu loads, in GENERATED_FILES but not in GRAMMAR, never passes.
    grammar = {name: rules for name, rules in shape.GRAMMAR.items() if name != "outputs.tf"}
    monkeypatch.setattr(shape, "GRAMMAR", grammar)
    assert problems(example_files()) == ["outputs.tf: not a .tf file of infra"]


@pytest.mark.parametrize(
    "name", sorted(GENERATED_FILES - {"inputs.auto.tfvars.json", "modules.yaml", "names.lock.yaml"})
)
def test_every_file_meets_each_of_its_checks(name: str) -> None:
    # Security 1, S-3: a line only the grammar refuses, in every file and in the lock of
    # providers too; a comment only the list finds, in every .tf file.
    texts = example_files()
    end = texts[name].count("\n")
    grammar = "the variant environment" if name in shape.VARIANTS else "the grammar"
    expected = [f"{name}:{end + 1}: outside {grammar} of the file"]
    texts[name] += "locals {\n"
    if name.endswith(".tf"):
        texts[name] += '# file("x")\n'
        expected.append(f"{name}:{end + 2}: a forbidden token, block, function or type")
    assert problems(texts) == expected
