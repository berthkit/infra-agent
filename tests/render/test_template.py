"""The literal and the environment of Jinja2 (plan Z1.5.3c, D3, D4, T4; ADR-011, ADR-045); the
loops of the templates and the grammar of every file they give (plan Z1.5.3a, D7, D8, T8)."""

import ast
from pathlib import Path

import pytest
from jinja2 import nodes

import infra
from infra.adapters.templates import load_templates
from infra.domain.render.hcl import HclText, literal
from infra.domain.render.providers import PROVIDER_LOCK_FILE
from infra.domain.render.template import TEMPLATES, render_template, template_environment
from render.hcl_shape import shape_problems
from render.stack_data import example_files

SRC = Path(infra.__file__).resolve().parent  # also where the package is installed (image)


class Sly(str):
    """Text that passes a check by its characters and is something else in an f-string."""

    __slots__ = ()

    def __str__(self) -> str:
        return "${marker}"


@pytest.mark.parametrize(
    "value",
    ["eu-central-1", "shop/dev/x.tfstate", "arn:aws:kms:a:1:alias/b", "6.74.0", "A_b"],
)
def test_literal_takes_the_identifiers(value: str) -> None:
    assert literal(value) == HclText(f'"{value}"')


@pytest.mark.parametrize(
    "value",
    [
        *("", "a\n", "a\r", 'a"', "a\\b", "${a}", "%{a}", "a b", "a\tb", "~> 6", "a=b"),
        *("\u00e9", "\u0661", "\uff41", "\u212a", Sly("sly")),  # Arabic 1, fullwidth a, Kelvin
    ],
)
def test_literal_refuses_without_the_value(value: str) -> None:
    with pytest.raises(ValueError, match="outside its pattern") as raised:
        literal(value)
    assert not value or value not in str(raised.value)


@pytest.mark.parametrize("value", [1, None, b"a"])
def test_literal_refuses_what_is_no_text(value: object) -> None:
    with pytest.raises(ValueError, match="outside its pattern"):
        literal(value)  # type: ignore[arg-type]


def _named(node: ast.AST) -> str | None:
    # Variables, attributes, imports under any name, strings; replace swaps the text (D1).
    found = [getattr(node, field, None) for field in ("id", "attr", "name", "value")]
    return next((name for name in found if isinstance(name, str)), None)


def _makes_text(node: ast.AST) -> bool:
    if isinstance(node, ast.alias):  # a renamed name would escape the check of its calls
        names = {"replace", "__replace__", "HclText"}  # HclText: Security D3, impl-rv r1
        return node.name in names and node.asname not in {None, node.name}
    if isinstance(node, ast.Call) and _named(node.func) in {"replace", "__replace__"}:
        return any(word.arg in {"text", None} for word in node.keywords)
    return isinstance(node, ast.Call) and _named(node.func) == "HclText"


def test_only_the_module_of_literals_makes_hcl_text() -> None:
    trees = {
        path.relative_to(SRC).as_posix(): ast.parse(path.read_text(encoding="utf-8"))
        for path in SRC.rglob("*.py")
    }
    calls = {name for name, tree in trees.items() for node in ast.walk(tree) if _makes_text(node)}
    assert calls == {"domain/render/hcl.py"}
    # The environment names the class to check what a template prints; nothing else does.
    mentions = {
        name
        for name, tree in trees.items()
        if any(_named(node) == "HclText" for node in ast.walk(tree))
    }
    assert mentions == {
        "domain/render/hcl.py",
        "domain/render/stack.py",  # a source of a module, by module
        "domain/render/template.py",
    }


# --- the environment (D4, condition A5; Security D1, R3) ------------------------------------

LOOP = "{% for v in vs %}\nx = {{ v }}\n{% endfor %}\n"


def test_checked_text_goes_through_also_in_a_loop() -> None:
    values = {"vs": (literal("a"), literal("b"))}
    assert render_template({"t": LOOP}, "t", values) == 'x = "a"\nx = "b"\n'


@pytest.mark.parametrize(
    ("text", "values"),
    [
        ("a = {{ v }}\n", {"v": "text"}),
        ("a = {{ v }}\n", {"v": 1}),
        ("a = {{ v }}\n", {"v": None}),
        ("a = {{ v }}\n", {"v": Sly("x")}),
        ("a = {{ v }}\n", {"v": HclText}),
        (LOOP, {"vs": (literal("a"), "b")}),
        ("{% for k, v in m.items() %}{{ v }}{% endfor %}", {"m": {"k": "b"}}),
        ("a = {{ w }}\n", {"v": literal("a")}),
        ("a = {{ v.x }}\n", {"v": literal("a")}),
        ("a = {{ v.text }}\n", {"v": literal("a")}),
    ],
    ids=[
        *("str", "int", "none", "subclass", "class", "loop", "mapping", "missing"),
        *("attribute", "inner-text"),
    ],
)
def test_a_template_prints_checked_text_only(text: str, values: dict[str, object]) -> None:
    with pytest.raises(ValueError, match=r"only text checked|does not fit") as raised:
        render_template({"t": text}, "t", values)  # type: ignore[arg-type]
    assert "text" not in str(raised.value).replace("only text checked", "")


def test_quotes_stay_quotes_and_lines_end_with_lf() -> None:
    template = 'a = {{ v }} "&<>"\r\nb\r\n'
    assert render_template({"t": template}, "t", {"v": literal("x")}) == 'a = "x" "&<>"\nb\n'


def test_the_package_has_exactly_the_templates() -> None:
    assert tuple(sorted(TEMPLATES)) == TEMPLATES
    assert tuple(load_templates()) == TEMPLATES


def test_the_environment_keeps_the_syntax_of_jinja2() -> None:
    environment = template_environment({})
    assert environment.extensions == {}
    syntax = (
        *(environment.block_start_string, environment.block_end_string),
        *(environment.variable_start_string, environment.variable_end_string),
        *(environment.comment_start_string, environment.comment_end_string),
        *(environment.line_statement_prefix, environment.line_comment_prefix),
    )
    assert syntax == ("{%", "%}", "{{", "}}", "{#", "#}", None, None)


# Text, comments, bare names and loops: nothing in a template builds text of its own.
ALLOWED_NODES = {"Template", "Output", "TemplateData", "Name", "For", "Tuple"}


def _nodes(text: str) -> set[str]:
    tree = template_environment({}).parse(text)
    found = (tree, *tree.find_all(nodes.Node))
    # A loop walks a ready tuple of pairs: no filter, else, recursion or variable loop, and a
    # tuple only unpacks a pair (plan Z1.5.3a, D8, condition C3).
    for node in found:
        if isinstance(node, nodes.For) and (node.test or node.else_ or node.recursive):
            return {"For with logic"}
        if isinstance(node, nodes.Name) and node.name == "loop":
            return {"the variable loop"}
        if isinstance(node, nodes.Tuple) and node.ctx != "store":
            return {"Tuple as a value"}
    return {type(node).__name__ for node in found}


@pytest.mark.parametrize("name", TEMPLATES)
def test_a_template_of_infra_only_lays_out_values(name: str) -> None:
    assert _nodes(load_templates()[name]) <= ALLOWED_NODES


@pytest.mark.parametrize(
    "text",
    [
        "{% filter replace('\"', '') %}a = {{ v }}{% endfilter %}",
        "{% include 'other' %}",
        "{{ v.text }}",
        '{{ v.__class__("${x}") }}',
        "{% for v in vs if v %}{{ v }}{% endfor %}",
        "{% for v in vs %}{{ v }}{% else %}x{% endfor %}",
        "{% for v in vs recursive %}{{ v }}{% endfor %}",
        "{% for v in vs %}{{ loop }}{% endfor %}",
        "{% for v in vs %}{{ loop.index }}{% endfor %}",
        "{% for v in loop %}{{ v }}{% endfor %}",
        "{% for k, v in m.items() %}{{ v }}{% endfor %}",
        "{{ (v, v) }}",
        "{% for v in (a, b) %}{{ v }}{% endfor %}",
        "{{ 'x' }}",
        "{% set w = v %}{{ w }}",
    ],
    ids=[
        *("filter", "include", "attribute", "call", "loop-if", "loop-else", "loop-recursive"),
        *("loop-variable", "loop-index", "loop-over-loop", "loop-items", "tuple"),
        *("loop-over-tuple", "constant", "set"),
    ],
)
def test_text_built_by_a_template_breaks_the_rule(text: str) -> None:
    assert not _nodes(text) <= ALLOWED_NODES


def test_a_plain_loop_over_pairs_keeps_the_rule() -> None:
    assert _nodes(LOOP) <= ALLOWED_NODES
    assert _nodes("{% for a, b in vs %}{{ a }} = {{ b }}\n{% endfor %}") <= ALLOWED_NODES


@pytest.mark.parametrize("name", TEMPLATES)
def test_every_template_gives_a_file_in_its_grammar(name: str) -> None:
    """With the values of a stage and of its state (T8): Z1.5.3b adds its files here."""
    assert set(example_files()) - {"inputs.auto.tfvars.json", PROVIDER_LOCK_FILE} == set(TEMPLATES)
    assert shape_problems(name, example_files()[name]) == []
