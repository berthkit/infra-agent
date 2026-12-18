"""Loader of YAML files that a human edits (plan Z1.2.1, P6)."""

import datetime
from pathlib import Path, PurePosixPath

import pytest

from infra.adapters.fs.files import load_human_yaml, read_text
from infra.adapters.fs.paths import RepoRoot
from infra.domain.results import Failed, Location
from infra.domain.yaml_input import MAX_BYTES, parse

REL = PurePosixPath("client.yaml")


def _codes(text: str) -> list[str]:
    return [f.code for f in parse(text, "client.yaml").findings]


def test_plain_values_and_positions() -> None:
    text = "a: 1\nb:\n  c: 'x'\n  d: [true, 1.5, 2026-11-13]\n"
    parsed = parse(text, "client.yaml")
    assert parsed.findings == ()
    assert parsed.data == {
        "a": 1,
        "b": {"c": "x", "d": [True, 1.5, datetime.date(2026, 11, 13)]},
    }
    assert isinstance(parsed.data, dict)
    assert type(parsed.data["a"]) is int
    assert parsed.position(("b", "c")) == (3, 3)  # the key, from 1
    assert parsed.position(("b", "d", 2)) == (4, 18)
    assert parsed.position(("b", "missing")) == (2, 1)  # nearest parent
    assert parsed.position(("zzz",)) is None


@pytest.mark.parametrize(
    "text",
    [
        "a: !!python/object/apply:os.system ['echo x']\n",
        "a: !Ref x\n",
        "a: !!str 5\n",
        "a: &x 1\nb: 2\n",
        "a: &x 1\nb: *x\n",
        "<<: {x: 1}\n",  # a merge without an alias (review r1, U7)
        "base: {x: 1}\n<<: [1]\n",
        "%YAML 1.1\n---\npim: no\n",
        "%TAG !e! tag:example.com,2000:\n---\na: 1\n",
        "? [a]\n: 1\n",
    ],
)
def test_constructs_are_rejected(text: str) -> None:
    assert "INPUT-YAML-002" in _codes(text)
    assert parse(text, "client.yaml").data is None


def test_a_quoted_merge_key_is_an_ordinary_key() -> None:
    parsed = parse("'<<': 1\n", "client.yaml")
    assert parsed.findings == ()
    assert parsed.data == {"<<": 1}


@pytest.mark.parametrize(
    ("text", "position"),
    [
        ("a: 1\n---\nb: 2\n", (2, 1)),
        ("a: [\n", (2, 1)),
        ("a:\n\tb: 1\n", (2, 1)),
    ],
)
def test_syntax_errors_have_a_position(text: str, position: tuple[int, int]) -> None:
    parsed = parse(text, "client.yaml")
    assert [f.code for f in parsed.findings] == ["INPUT-YAML-001"]
    location = parsed.findings[0].location
    assert location is not None
    assert (location.line, location.column) == position


def test_a_duplicate_key_never_shows_its_values() -> None:
    secret = "AKIA" + "IOSFODNN7EXAMPLE"
    parsed = parse(f"token: {secret}\ntoken: {secret}\n", "client.yaml")
    assert [f.code for f in parsed.findings] == ["INPUT-YAML-001"]
    assert secret not in parsed.findings[0].model_dump_json()


def test_a_control_character_is_a_syntax_error() -> None:
    # ReaderError is not a MarkedYAMLError (review r1, U8).
    parsed = parse("a: \x01\n", "client.yaml")
    assert [f.code for f in parsed.findings] == ["INPUT-YAML-001"]


def test_scalars_are_resolved_and_kept_before_an_error() -> None:
    # The secret scan reads these (plan P7, review r3, W3).
    parsed = parse('a: "\\x41BC"\nb: "AB\\\n  CD"\nc: [\n', "client.yaml")
    assert [s.value for s in parsed.scalars] == ["a", "ABC", "b", "ABCD", "c"]
    assert parsed.scalars[1].start == (1, 4)
    assert parsed.scalars[3].end == (3, 6)


def test_crlf_and_bom(tmp_path: Path) -> None:
    (tmp_path / "client.yaml").write_bytes(b"\xef\xbb\xbfa: 1\r\nb: x\r\n")
    parsed = load_human_yaml(RepoRoot.resolve(tmp_path), REL)
    assert parsed.data == {"a": 1, "b": "x"}
    assert parsed.position(("b",)) == (2, 1)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (None, "does not exist"),
        (b"a: \xff\n", "not UTF-8"),
        (b"a: x\n" + b"#" * MAX_BYTES, "larger than 1 MiB"),
    ],
)
def test_read_errors(tmp_path: Path, content: bytes | None, message: str) -> None:
    if content is not None:
        (tmp_path / "client.yaml").write_bytes(content)
    with pytest.raises(Failed) as caught:
        read_text(RepoRoot.resolve(tmp_path), REL)
    (only,) = caught.value.findings
    assert only.code == "INPUT-READ-001"
    assert message in only.message
    assert only.location is not None
    assert only.location.path == "client.yaml"


def test_load_raises_with_every_finding(tmp_path: Path) -> None:
    (tmp_path / "client.yaml").write_text("a: !x 1\nb: &y 2\n", encoding="utf-8")
    with pytest.raises(Failed) as caught:
        load_human_yaml(RepoRoot.resolve(tmp_path), REL)
    assert [f.code for f in caught.value.findings] == ["INPUT-YAML-002"] * 2


@pytest.mark.parametrize(
    "text",
    [
        "a: 2024-13-45\n",  # a date that does not exist
        "a: " + "1" * 5000 + "\n",  # more digits than int() accepts
    ],
)
def test_a_value_that_cannot_be_read_is_a_finding(text: str) -> None:
    # Implementation review r1, 2: never an internal error, never the exception text.
    parsed = parse(text, "client.yaml")
    assert [f.code for f in parsed.findings] == ["INPUT-YAML-001"]
    assert parsed.data is None
    assert "13-45" not in parsed.findings[0].model_dump_json()


def test_deep_nesting_is_rejected_before_composing() -> None:
    text = "a: " + "[" * 400 + "]" * 400 + "\n"
    parsed = parse(text, "client.yaml")
    assert [f.code for f in parsed.findings] == ["INPUT-YAML-001"]
    assert "nest" in parsed.findings[0].message


def test_reading_stops_at_the_first_level_too_deep() -> None:
    # The scanner is quadratic in the depth: no second finding from the end of the file means
    # that the rest was not read (plan Z1.3.9b, D8).
    (only,) = parse("[" * 40, "client.yaml").findings
    assert (only.code, only.location) == (
        "INPUT-YAML-001",
        Location(path="client.yaml", line=1, column=33),
    )


def test_nesting_up_to_the_limit_loads() -> None:
    parsed = parse("a: " + "[" * 31 + "]" * 31 + "\n", "client.yaml")
    assert parsed.findings == ()


@pytest.mark.parametrize("text", ["", "# only a comment\n", "null\n", "~\n"])
def test_an_empty_document_has_no_data_and_no_finding(text: str) -> None:
    # The model reports the missing mapping (implementation review r1, 1).
    parsed = parse(text, "client.yaml")
    assert parsed.findings == ()
    assert parsed.data is None
