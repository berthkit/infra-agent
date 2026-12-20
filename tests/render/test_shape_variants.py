"""The full variants of encryption.tf (plan Z1.5.3b, D4, T4; conditions W1, W11, W12, S1 and
R1-R4): a file passes only as the whole of the one variant its caller names, line by line.

Every case runs for both variants, built from their golden files, so a third variant gets
them by its golden file and a line in ``VARIANTS`` and ``GOLDEN``."""

import re
from pathlib import Path

import pytest

from infra.domain.render.shape import GRAMMAR, VARIANTS, forbidden_problems, shape_problems

ROOT = Path(__file__).parents[1] / "golden" / "render"
NAME = "encryption.tf"
GOLDEN = {
    "environment": (ROOT / NAME).read_text(encoding="utf-8"),
    "project": (ROOT / "bootstrap" / NAME).read_text(encoding="utf-8"),
}
OTHER = {"environment": "project", "project": "environment"}
_SKIPPED = re.compile(r"(?:#.*)?")


def lines(variant: str) -> list[str]:
    return GOLDEN[variant].split("\n")[:-1]


def significant(variant: str) -> list[int]:
    """The indexes of the lines of the golden file that are no empty line or comment."""
    return [i for i, line in enumerate(lines(variant)) if not _SKIPPED.fullmatch(line.strip())]


def joined(found: list[str]) -> str:
    return "".join(line + "\n" for line in found)


def block(found: list[str], header: str) -> slice:
    """The lines of the block that opens with the line ``header``, up to its closing."""
    start = found.index(header)
    indent = header[: len(header) - len(header.lstrip())]
    return slice(start, found.index(indent + "}", start) + 1)


def without(variant: str, *headers: str) -> str:
    found = lines(variant)
    for header in headers:
        del found[block(found, header)]
    return joined(found)


def twice(variant: str, header: str) -> str:
    found = lines(variant)
    lines_of = block(found, header)
    return joined(found[: lines_of.stop] + found[lines_of] + found[lines_of.stop :])


def replaced(variant: str, old: str, new: str) -> str:
    text = GOLDEN[variant]
    assert old in text, old
    return text.replace(old, new, 1)


def label(variant: str) -> str:
    return f"state_{variant}"


def cases(variant: str) -> dict[str, str]:
    """Every file plan T4 and R1-R3 refuse, written for ``variant``."""
    text, provider = GOLDEN[variant], f'    key_provider "aws_kms" "{label(variant)}" {{'
    alias = f'"infra-state-{variant}"'
    state, plan = "    state {", "    plan {"
    swapped = text.replace(state, "    STATE {").replace(plan, state).replace("    STATE {", plan)
    return {
        "no-state": without(variant, state),
        "no-plan": without(variant, plan),
        "no-state-no-plan": without(variant, state, plan),
        "no-enforced": replaced(variant, "      enforced = true\n", ""),
        "enforced-a-comment": replaced(variant, "      enforced = true", "      # enforced = true"),
        "no-alias": replaced(variant, f"      encrypted_metadata_alias = {alias}\n", ""),
        "two-key-providers": twice(variant, provider),
        "two-states": twice(variant, state),
        "a-comment-alone": "# x\n",
        "empty": "",
        "blocks-swapped": swapped,
        "the-other-variant": GOLDEN[OTHER[variant]],
        "a-closing-after-the-end": text + "}\n",
        "a-line-of-the-variant-after-the-end": text + "enforced = true\n",
        "a-second-copy": text + text,
        "a-block-terraform-after-the-end": text + "terraform {\n}\n",
        "a-closing-before-the-start": "}\n" + text,
        "a-block-terraform-before-the-start": "terraform {\n}\n" + text,
        # R2: a whole line, never its start
        "enforced-and-false": replaced(variant, "enforced = true", "enforced = true && false"),
        "a-closing-with-a-comment": replaced(
            variant, "    }\n\n    method", "    } # x\n\n    method"
        ),
        "plan-with-fallback": replaced(variant, plan, "    plan { fallback {} }"),
        "enforced-false": replaced(variant, "enforced = true", "enforced = false"),
        # R3: the characters come first
        "a-cr-in-a-comment": replaced(variant, "# Written", "# Wri\rtten"),
        "a-tab": replaced(variant, "  encryption", "\tencryption"),
        "a-line-separator-in-a-comment": replaced(variant, "# Written", "# Wri\u2028tten"),
        "crlf": text.replace("\n", "\r\n"),
        "no-lf-at-the-end": text.rstrip("\n"),
    }


VARIANT_NAMES = sorted(VARIANTS[NAME])
CASES = sorted(cases("environment"))


def test_the_golden_files_are_their_variants_and_none_is_the_environment() -> None:
    assert sorted(GOLDEN) == VARIANT_NAMES
    for variant in VARIANT_NAMES:
        assert shape_problems(NAME, GOLDEN[variant], variant=variant) == []
        assert len(significant(variant)) == len(VARIANTS[NAME][variant]) == 22
    assert shape_problems(NAME, GOLDEN["environment"]) == []
    assert shape_problems(NAME, GOLDEN["project"])


@pytest.mark.parametrize("variant", VARIANT_NAMES)
def test_empty_lines_and_comments_between_the_lines_pass(variant: str) -> None:
    text = "\n# a comment\n\n".join(GOLDEN[variant].split("\n")[:-1]) + "\n# end\n\n"
    assert shape_problems(NAME, text, variant=variant) == []


@pytest.mark.parametrize("variant", VARIANT_NAMES)
@pytest.mark.parametrize("case", CASES)
def test_a_file_that_is_not_the_whole_variant_is_refused(variant: str, case: str) -> None:
    text = cases(variant)[case]
    assert text != GOLDEN[variant]
    problems = shape_problems(NAME, text, variant=variant)
    assert problems and all(problem.startswith(NAME + ":") for problem in problems)
    assert not any(word in problem for problem in problems for word in ("{", "true", "state_"))


@pytest.mark.parametrize("variant", VARIANT_NAMES)
@pytest.mark.parametrize("count", range(22))
def test_every_prefix_of_the_lines_is_incomplete(variant: str, count: int) -> None:
    # R1: the sequence must be used up; the lines kept are all in place.
    kept = lines(variant)[: significant(variant)[count]]
    problems = shape_problems(NAME, joined(kept), variant=variant)
    assert problems == [f"{NAME}: incomplete, the variant {variant} expects more lines"]


@pytest.mark.parametrize("variant", VARIANT_NAMES)
@pytest.mark.parametrize("extra", ["}\n", "  }\n", "enforced = true\n", "x {\n}\n"])
def test_every_line_after_the_end_is_a_problem(variant: str, extra: str) -> None:
    # R1: a line past the sequence is a problem of its own, at its number.
    end = len(lines(variant))
    assert shape_problems(NAME, GOLDEN[variant] + extra, variant=variant) == [
        f"{NAME}:{end + n}: outside the variant {variant} of the file"
        for n in range(1, extra.count("\n") + 1)
    ]


@pytest.mark.parametrize("variant", VARIANT_NAMES)
def test_each_line_of_the_other_variant_in_its_place_is_refused(variant: str) -> None:
    # W1, W12: each line that differs between the variants, swapped alone for the line of the
    # other one, is refused, though the sum of both variants takes every line of the file.
    mine, other = VARIANTS[NAME][variant], VARIANTS[NAME][OTHER[variant]]
    differ = [i for i, (a, b) in enumerate(zip(mine, other, strict=True)) if a != b]
    assert len(differ) == 6
    for index in differ:
        found = lines(variant)
        number = significant(variant)[index]
        found[number] = lines(OTHER[variant])[significant(OTHER[variant])[index]]
        assert all(any(p.fullmatch(line.strip(" ")) for p in GRAMMAR[NAME]) for line in found)
        expected = [f"{NAME}:{number + 1}: outside the variant {variant} of the file"]
        assert shape_problems(NAME, joined(found), variant=variant) == expected
        by_default = shape_problems(NAME, joined(found))
        assert by_default == expected if variant == "environment" else by_default


@pytest.mark.parametrize("variant", ["", "Project", "environment ", "ENVIRONMENT", 1])
def test_an_unknown_variant_is_a_problem_without_its_value(variant: object) -> None:
    # R4: only None names the variant of the file by default; never an exception.
    for text in GOLDEN.values():
        problems = shape_problems(NAME, text, variant=variant)  # type: ignore[arg-type]
        assert problems == [f"{NAME}: an unknown variant of the file"]


@pytest.mark.parametrize("variant", [["environment"], b"environment", ("project",)])
def test_a_variant_of_another_type_is_a_problem(variant: object) -> None:
    problems = shape_problems(NAME, GOLDEN["environment"], variant=variant)  # type: ignore[arg-type]
    assert problems == [f"{NAME}: an unknown variant of the file"]


def test_a_variant_for_a_file_without_variants_is_a_problem() -> None:
    text = (ROOT / "backend.tf").read_text(encoding="utf-8")
    assert shape_problems("backend.tf", text) == []
    for variant in ("environment", "project", ""):
        assert shape_problems("backend.tf", text, variant=variant) == [
            "backend.tf: a variant for a file without variants"
        ]


def test_the_grammar_of_the_file_is_the_sum_of_its_variants() -> None:
    # W12: GRAMMAR is built from VARIANTS, for the corpus and the list only.
    every = {p.pattern for patterns in VARIANTS[NAME].values() for p in patterns}
    assert {p.pattern for p in GRAMMAR[NAME]} == every | {"", "#.*", r"\}"}


# W5, S9 (S1 with its correction of Z1.5.9a): each new pattern against a value that hides
# code. The list finds LISTED in any line; the grammar alone refuses a plain parenthesis, a
# function outside the list and // or :: inside a string (Security D1, round 2).
LISTED = (
    "<<EOT",
    '"a" /* c */',
    '"a*/"',
    '"${file("x")}"',
    '"%{if true}x%{endif}"',
    '"a\\\\"',
    'file("x")',
    'filebase64("x")',
    'templatefile("x", {})',
    "x // c",
    "core::x",
)
BY_GRAMMAR = ('("x")', 'upper("x")', '"a//b"', '"a::b"', "x.y", "null", '"x" "y"')


@pytest.mark.parametrize("variant", VARIANT_NAMES)
@pytest.mark.parametrize("attribute", ["encrypted_metadata_alias", "keys", "method"])
@pytest.mark.parametrize("value", LISTED + BY_GRAMMAR)
def test_a_value_that_hides_code_leaves_the_variant(
    variant: str, attribute: str, value: str
) -> None:
    pattern = re.compile(rf"^( *{attribute} += ).*$", re.MULTILINE)
    text, count = pattern.subn(lambda found: found[1] + value, GOLDEN[variant], count=1)
    assert count == 1
    number = next(i for i, line in enumerate(text.split("\n"), 1) if line.endswith(value))
    assert shape_problems(NAME, text, variant=variant) == [
        f"{NAME}:{number}: outside the variant {variant} of the file"
    ]
    assert forbidden_problems(NAME, text) == ([number] if value in LISTED else [])
