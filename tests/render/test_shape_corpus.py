"""The check of the product line by line (plan Z1.5.9a, D3, T8, T11; conditions Security 1, 3
and 4, Architekt W2): the grammar of every file and the list of forbidden tokens, each one on
its own.

The corpus runs over every key of ``GRAMMAR``, so a file that Z1.5.7 or Z1.5.3b adds gets it
without a change here. The writings p1-p9 are the ones of plan-rv-security Z1.5.9a, which
``tofu`` 1.13.12 takes as calls of ``file``, blocks or types; n1 is the one of impl-rv-security
Z1.5.9a, a comment between the name of a function and its parenthesis."""

from pathlib import Path

import pytest

from infra.domain.render import GENERATED_FILES
from infra.domain.render.shape import GRAMMAR, VARIANTS, forbidden_problems, shape_problems

GOLDEN = Path(__file__).parents[1] / "golden" / "render"

# plan-rv-security Z1.5.9a, "Próby": each one passes some check of a shape, never the list.
P = {
    "p1": 'output "a" {\n  value = file ("nope.txt")\n}\n',
    "p2": 'output "a" {\n  value = [file\n  ("nope.txt")]\n}\n',
    "p3": 'output "a" {\n  value = <<EOT\n#${file("nope.txt")}\nEOT\n}\n',
    "p4": 'output "a" {\n  value = core :: file("nope.txt")\n}\n',
    "p4b": 'output "a" {\n  value = core::file ("nope.txt")\n}\n',
    "p5": (
        'resource terraform_data x {\n  provisioner local-exec {\n    command = "echo hi"\n  }\n}\n'
    ),
    "p6": 'output "a" {\n  value = (\n    file\n    (\n      "nope.txt"\n    )\n  )\n}\n',
    "p7": 'output "a" {\n  value = "%{ if fileexists ("nope.txt") }x%{ endif }"\n}\n',
    "p8": (
        'output "a" {\n  value = provider::terraform::decode_tfvars(<<EOT\n#x = 1\nEOT\n  )\n}\n'
    ),
    "p9": (
        'resource "terraform_data" "x" {\n  /* c */ provisioner "local-exec" {\n'
        '    command = "echo hi"\n  }\n}\n'
    ),
    "n1": 'output "a" {\n  value = [file # c\n  ("nope.txt")]\n}\n',
}
# The lines of each writing the list must find; the other lines are harmless on their own.
P_LINES = {
    "p1": [2], "p2": [2], "p3": [2, 3], "p4": [2], "p4b": [2],
    "p5": [1, 2], "p6": [3], "p7": [2], "p8": [2], "p9": [1, 2], "n1": [2],
}  # fmt: skip
# research F8: the functions of files and templates of tofu 1.13.12.
FUNCTIONS = (
    "file", "filebase64", "filebase64sha256", "filebase64sha512", "fileexists", "filemd5",
    "fileset", "filesha1", "filesha256", "filesha512", "templatefile", "templatestring",
)  # fmt: skip


@pytest.mark.parametrize("case", sorted(P))
def test_the_list_alone_finds_every_writing_of_the_review(case: str) -> None:
    assert forbidden_problems("main.tf", P[case]) == P_LINES[case]


@pytest.mark.parametrize("function", FUNCTIONS)
@pytest.mark.parametrize(
    "line",
    [
        '  value = {}("x")',
        '  value = {} ("x")',
        '  value = core::{}("x")',
        "  value = [{}",
        "  value = [{} # c",
        "  value = ({}#c",
        "  value = core::{} #",
        '  value = "{}("',
        "# {}(",
        "# a comment that ends in {}",
    ],
)
def test_the_list_finds_a_function_of_files_in_any_form(function: str, line: str) -> None:
    assert forbidden_problems("outputs.tf", line.format(function) + "\n") == [1]


@pytest.mark.parametrize(
    "line",
    [
        "  use_lockfile = true",
        "  filename = var.x",
        '  value = "a file of x"',
        "# the profile of the files here",
        '  source = "oci://ghcr.io/example/infra-modules//aws/s3-bucket?digest=sha256:ab"',
        '  role = "arn:aws:iam::123456789012:role/x"',
        'data "terraform_remote_state" "net" {',
        "data terraform_remote_state net {",
    ],
)
def test_words_strings_and_the_type_of_a_stage_pass_the_list(line: str) -> None:
    assert forbidden_problems("main.tf", line + "\n") == []


@pytest.mark.parametrize(
    "line",
    [
        "  x = a // b",
        "  x = core::y",
        "# a // comment",
        '  x = "a" :: "b"',
        '  x = "open',
        '  x = "a" "b',
        "  x = <<-EOT",
        "  x = 1 /* c */",
        "  */",
        '  x = "$${a}"',
        '  x = "%{a}"',
        '  x = "a\\"',
        'provisioner "local-exec" {',
        "connection {",
        '  dynamic "x" {',
        'resource "aws_instance" "x" {',
        "resource aws_instance x {",
        'resource"aws_instance""x"{',
        "resource {",
        'data "external" "x" {',
        'data "local_file" "x" {',
        'ephemeral "aws_x" "y" {',
        "data = 1",
    ],
)
def test_the_list_finds_a_token_a_block_and_a_type(line: str) -> None:
    assert forbidden_problems("main.tf", line + "\n") == [1]


@pytest.mark.parametrize(
    "path", sorted(GOLDEN.rglob("*.tf")), ids=lambda path: path.relative_to(GOLDEN).as_posix()
)
def test_every_golden_file_passes_the_list_alone(path: Path) -> None:
    assert forbidden_problems(path.name, path.read_text(encoding="utf-8")) == []


def test_the_list_is_for_tf_files_only() -> None:
    with pytest.raises(ValueError, match=r"\.tf files only"):
        forbidden_problems("inputs.auto.tfvars.json", "{}\n")


def test_every_file_tofu_loads_has_a_grammar() -> None:
    # W2, Security 4: a name in GENERATED_FILES that tofu loads as code or a lock.
    loaded = {n for n in GENERATED_FILES if n.endswith(".tf") or n == ".terraform.lock.hcl"}
    assert set(GRAMMAR) == loaded


# Security 3: plan-rv-security, p1-p9 and probe.py. The comments are no code for HCL, so only
# the list finds them, and only in the .tf files.
CODE_LINES = (
    'value = file ("x")',
    "value = [file",
    "value = [file # c",
    'value = core :: file("x")',
    "value = core::file(",
    "resource terraform_data x {",
    "provisioner local-exec {",
    "data terraform_remote_state y {",
    '/* c */ provisioner "local-exec" {',
    'value = "%{ if fileexists ("x") }x%{ endif }"',
    "value = provider::terraform::decode_tfvars(x)",
    "value = <<EOT",
    "/*",
    "*/",
    "// x",
    'region = "${file("x")}"',
    'region = "a" # c',
    'region = "a" /* c */',
    'default = "x"',
    'source = "./local"',
    'source = "git::https://example.com/x.git"',
    'backend "http" {',
    'backend "local" {',
    'provider "external" {',
    "enforced = false",
    "import {",
    'check "x" {',
    "locals {",
    "moved {",
    "removed {",
    'dynamic "x" {',
    'ephemeral "x" "y" {',
    'module "a" { source = "./x" }',
    "x = 1; y = 2",
    'key_provider "external" "x" {',
    'method "unencrypted" "x" {',
    "use_lockfile = false",
    "terraform {}",
)
COMMENT_LINES = ('#${file("x")}', '# file("x")', "# templatefile", "# x /* y")


@pytest.mark.parametrize("name", sorted(GRAMMAR))
@pytest.mark.parametrize("line", CODE_LINES)
def test_the_grammar_of_every_file_refuses_every_hostile_line(name: str, line: str) -> None:
    assert shape_problems(name, line + "\n")


def whole(name: str) -> str:
    """Nothing, or the golden file of a file with variants: a file of comments alone is no
    whole variant (plan Z1.5.3b, D4)."""
    return (GOLDEN / name).read_text(encoding="utf-8") if name in VARIANTS else ""


@pytest.mark.parametrize("name", sorted(GRAMMAR))
@pytest.mark.parametrize("line", CODE_LINES)
def test_no_pattern_of_any_file_takes_a_hostile_line(name: str, line: str) -> None:
    # Each pattern of GRAMMAR, so of every variant too (W5 of plan Z1.5.3b).
    assert not any(pattern.fullmatch(line) for pattern in GRAMMAR[name])


@pytest.mark.parametrize("name", sorted(n for n in GRAMMAR if n.endswith(".tf")))
@pytest.mark.parametrize("line", COMMENT_LINES)
def test_the_list_refuses_a_hostile_comment_in_every_tf_file(name: str, line: str) -> None:
    text = whole(name) + line + "\n"
    assert shape_problems(name, text) == []
    assert forbidden_problems(name, text) == [text.count("\n")]


@pytest.mark.parametrize("name", sorted(GRAMMAR))
@pytest.mark.parametrize(
    "text", ["\ufeff# x\n", "# \u202e\n", "# \x00\n", "# \x7f\n", "# x"], ids=repr
)
def test_every_file_refuses_a_character_outside_printable_ascii(name: str, text: str) -> None:
    # Security 5: a BOM, a mark of direction, NUL and DEL, also in a comment, and no LF.
    assert shape_problems(name, whole(name) + "# x\n") == []
    assert shape_problems(name, text) == [
        f"{name}: a character outside printable ASCII and LF, or no LF at the end"
    ]
