"""The emitter of YAML files that infra writes (plan Z1.3.10, D1, D3, D4; ADR-020).

The criterion of Z1.3.10: ``no``, ``on`` and ``12:30`` come back from a written file as
text, with the same spec_hash, in a YAML 1.2 and a YAML 1.1 reader; the golden file of the
emitter has the same bytes on every system (CI on Linux, Windows and macOS arm64).
"""

import os
from pathlib import Path
from typing import Annotated, Any, Literal

import pytest
from pydantic import BaseModel, ConfigDict, Field
from ruamel.yaml import YAML

from infra.domain import yaml_output
from infra.domain.spec.canonical import spec_hash
from infra.domain.spec.check import check_stack_text
from infra.domain.spec.models import Stack
from infra.domain.yaml_output import KEY_MAX, VALUE_MAX, WIDTH, dump_yaml
from spec.spec_repo import DATA_TEXT, edit

GOLDEN = Path(__file__).resolve().parent / "golden" / "yaml_output" / "on.spec.yaml"
HEADER = ("# A spec.yaml written by the YAML emitter of infra (a golden of the tests).",)
ON_SHOWN = "projects/shop/envs/dev/stages/on/spec.yaml"
# The data stage as stage "on", after stage "no" (plan Z1.3.10, FP3).
ON_TEXT = edit(
    ('stage: "data"', 'stage: "on"'),
    ('dependsOn: ["net"]', 'dependsOn: ["no"]'),
    ("stage.net.main", "stage.no.main"),
    text=DATA_TEXT,
)
# Text that a YAML 1.1 reader takes for something else without quotes (research F3).
TRAPS = (
    *("no", "No", "NO", "on", "off", "yes", "y", "n", "Y", "N", "12:30", "true", "null", "~"),
    *("0755", "0o755", "08", "1.10", "1e3", "0x1F", "2024-01-01", "1_000", ".inf", "-"),
    *("#x", "@x", ""),
)
MARKER = "marker-value-from-the-model"


def read(data: bytes, version: tuple[int, int] | None = None) -> Any:
    yaml = YAML(typ="safe", pure=True)
    if version is not None:
        yaml.version = version
    return yaml.load(data.decode("utf-8"))


def json_form(model: BaseModel) -> Any:
    return model.model_dump(mode="json", by_alias=True, exclude_defaults=True)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class _Text(_Model):
    value: str
    by_key: dict[str, str] = {}


class _A(_Model):
    kind: Literal["a"]
    size: int


class _B(_Model):
    kind: Literal["b"]
    flag: bool


class _Rich(_Model):
    first_name: str = Field(alias="firstName")
    nothing: str | None
    note: str = "left out"
    items: tuple[Annotated[_A | _B, Field(discriminator="kind")], ...]
    labels: dict[str, str]


RICH = _Rich.model_validate(
    {
        "firstName": "ada",
        "nothing": None,
        "note": "left out",
        "items": [{"kind": "a", "size": 3}, {"kind": "b", "flag": False}],
        # Keys equal to a field name and to an alias of _Rich: data, so quoted (condition 6).
        "labels": {"z": "1", "note": "x", "firstName": "2"},
    }
)


# --- the criterion -------------------------------------------------------------------------


def on_stack(text: str = ON_TEXT) -> Stack:
    stack, findings, _ = check_stack_text(text, ON_SHOWN)
    assert findings == []
    assert stack is not None
    return stack


# The golden model has the origin of a stage from a blueprint (plan Z1.3.10, D5); its version
# is a literal, not infra.__version__, so a release does not change the golden file.
ORIGIN = '  blueprint:\n    name: "data"\n    version: "0.1.0"\n'
GOLDEN_TEXT = edit(("spec:\n", ORIGIN + "spec:\n"), text=ON_TEXT)


def test_no_and_on_come_back_as_text_with_the_same_hash() -> None:
    stack = on_stack()
    written = dump_yaml(stack)
    again, findings, _ = check_stack_text(written.decode("utf-8"), ON_SHOWN)
    assert findings == []
    assert again == stack
    assert again is not None
    assert (again.metadata.stage, again.spec.depends_on) == ("on", ("no",))
    assert spec_hash(again) == spec_hash(stack)
    assert read(written, (1, 1)) == json_form(stack)


@pytest.mark.parametrize("version", [None, (1, 1)])
def test_traps_come_back_as_text_as_values_and_keys(version: tuple[int, int] | None) -> None:
    for trap in TRAPS:
        model = _Text(value=trap, by_key={trap: trap})
        data = read(dump_yaml(model), version)
        assert data == {"value": trap, "by_key": {trap: trap}}, trap
        assert spec_hash(_Text.model_validate(data)) == spec_hash(model)
    many = _Text(value="x", by_key={trap: trap for trap in TRAPS})
    assert read(dump_yaml(many), version)["by_key"] == dict(many.by_key)


def test_the_golden_file() -> None:
    stack = on_stack(GOLDEN_TEXT)
    assert stack.metadata.blueprint is not None
    written = dump_yaml(stack, header=HEADER)
    if os.environ.get("INFRA_UPDATE_GOLDEN") == "1":
        GOLDEN.parent.mkdir(exist_ok=True)
        GOLDEN.write_bytes(written)
        pytest.fail("Emitter golden rewritten; review the diff, then run without it.")
    assert GOLDEN.read_bytes() == written == dump_yaml(stack, header=HEADER)
    # Condition 2: the file, not only the model, in a YAML 1.1 reader.
    assert read(GOLDEN.read_bytes(), (1, 1)) == json_form(stack)
    assert on_stack(GOLDEN.read_text(encoding="utf-8")) == stack  # no findings, no secrets


# --- the style (D1) --------------------------------------------------------------------------


def test_the_style() -> None:
    text = dump_yaml(RICH).decode("utf-8")
    assert text == (
        'firstName: "ada"\n'
        "nothing: null\n"
        "items:\n"
        '  - kind: "a"\n'
        "    size: 3\n"
        '  - kind: "b"\n'
        "    flag: false\n"
        "labels:\n"
        '  "firstName": "2"\n'
        '  "note": "x"\n'
        '  "z": "1"\n'
    )


def test_the_content_is_the_json_form_of_the_model() -> None:
    """Condition 13: aliases, defaults left out, a union by tag and a tuple of models."""
    for version in (None, (1, 1)):
        assert read(dump_yaml(RICH), version) == json_form(RICH)


def test_bytes_are_utf8_with_lf_and_one_final_newline() -> None:
    written = dump_yaml(_Text(value="zażółć 🙂 a\u200bb"), header=("#", "# x"))
    assert written == '#\n# x\nvalue: "zażółć 🙂 a\u200bb"\n'.encode()
    assert not written.startswith(b"\xef\xbb\xbf")
    assert b"\r" not in written
    assert dump_yaml(_Model()) == b"{}\n"


def test_control_characters_and_separators_come_back_unchanged() -> None:
    for value in ("a\nb", "a\u0085b", "a\u2028b", "\ufeffa", "a\tb\x07", 'q"\\'):
        # A key with a line break would be an explicit key: test_a_value_off_its_line...
        key = value.replace("\n", "").replace("\u0085", "").replace("\u2028", "")
        written = dump_yaml(_Text(value=value, by_key={key: value}))
        assert written.count(b"\n") == 3
        for version in (None, (1, 1)):
            assert read(written, version) == {"value": value, "by_key": {key: value}}


class _Fields(_Model):
    no: str
    on: str
    y: int
    name: str


def test_a_field_named_like_a_boolean_is_quoted() -> None:
    """Condition 12: a YAML 1.1 reader takes the plain keys no, on and y for booleans."""
    text = dump_yaml(_Fields(no="a", on="b", y=1, name="c")).decode("utf-8")
    assert text == '"no": "a"\n"on": "b"\n"y": 1\nname: "c"\n'
    assert read(text.encode(), (1, 1)) == {"no": "a", "on": "b", "y": 1, "name": "c"}


class _Shared(_Model):
    first: _Text
    second: _Text
    many: list[str]


def test_no_anchors_for_a_value_used_twice() -> None:
    text = _Text(value="v")
    written = dump_yaml(_Shared(first=text, second=text, many=["v", "v"]))
    assert b"&" not in written
    assert b"*" not in written


# --- errors of infra, with fixed messages -----------------------------------------------------


class _Float(_Model):
    value: float


class _Set(_Model):
    value: frozenset[str]


@pytest.mark.parametrize("model", [_Float(value=1.5), _Set(value=frozenset({MARKER, "b"}))])
def test_a_type_outside_the_set_is_an_error(model: BaseModel) -> None:
    with pytest.raises(TypeError) as caught:
        dump_yaml(model)
    assert str(caught.value) == yaml_output._TYPE


def test_text_over_the_limit_is_an_error() -> None:
    long = MARKER + " " + "x" * VALUE_MAX
    for model in (_Text(value=long), _Text(value="v", by_key={long[: KEY_MAX + 1]: "v"})):
        with pytest.raises(ValueError, match="limit") as caught:
            dump_yaml(model)
        assert MARKER not in str(caught.value)


class _Deep(_Model):
    inner: list[dict[str, _Text]]


@pytest.mark.parametrize("spaced", [True, False])
@pytest.mark.parametrize("char", ["\ufeff", '"', "\\", "\x01", "\u0085", "\U0010ffff"])
def test_text_at_the_limit_stays_on_one_line(char: str, spaced: bool) -> None:
    """Condition 10: escapes count in ruamel's width; the longest is 6 characters. With
    spaces ruamel may fold; without them every character has its longest form."""
    value = (char + " ") * (VALUE_MAX // 2) if spaced else char * VALUE_MAX
    model = _Deep(inner=[{"k": _Text(value=value, by_key={"k": value})}])
    written = dump_yaml(model)
    assert written.count(b"\n") == 5
    assert max(len(line) for line in written.decode("utf-8").split("\n")) <= WIDTH
    assert read(written, (1, 1)) == json_form(model)


@pytest.mark.parametrize("char", ["k", '"', "\\", "\t", "\x07", "\ufeff"])
def test_a_key_at_the_limit_is_a_simple_key(char: str) -> None:
    """Condition 11: from 123 characters ruamel writes an explicit key ("? ...")."""
    written = dump_yaml(_Text(value="v", by_key={char * KEY_MAX: "v"})).decode("utf-8")
    assert not any(line.lstrip().startswith("? ") for line in written.split("\n"))


def test_a_value_off_its_line_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """The check of lines catches what the limits would let through: a key with a line
    break (an explicit key) and a long text (folded)."""
    for key in ("a\nb", "a\u0085b", "a\u2028b", "a\u2029b"):
        with pytest.raises(ValueError, match="one line"):
            dump_yaml(_Text(value="v", by_key={key: "v"}))
    monkeypatch.setattr(yaml_output, "VALUE_MAX", 2 * WIDTH)
    with pytest.raises(ValueError, match="one line"):
        dump_yaml(_Text(value="a " * WIDTH))


@pytest.mark.parametrize(
    "header",
    [("x",), ("#x",), ("# a\n",), ("# a\r",), ("# a\u2028b",), ("# zażółć",), "# a", (1,)],
)
def test_a_wrong_header_is_an_error(header: Any) -> None:
    with pytest.raises(ValueError, match="header"):
        dump_yaml(_Text(value="v"), header=header)


def test_a_header_from_an_iterator_is_written() -> None:
    """The header is read once: an iterator is not empty by the time it is written."""
    header: Any = iter(("# a", "#"))  # outside Sequence[str]; mypy guards infra's own calls
    written = dump_yaml(_Text(value="v"), header=header)
    assert written == b'# a\n#\nvalue: "v"\n'


def test_the_self_check_sees_a_lost_type(monkeypatch: pytest.MonkeyPatch) -> None:
    """Condition 7: True written as 1 reads back equal in Python, but not as JSON types."""
    table = yaml_output._Representer.yaml_representers
    monkeypatch.setitem(table, bool, lambda r, d: r.represent_int(int(d)))
    with pytest.raises(AssertionError) as caught:
        dump_yaml(_B(kind="b", flag=True))
    assert str(caught.value) == yaml_output._DIFFERENT


def test_the_self_check_reads_yaml_1_1(monkeypatch: pytest.MonkeyPatch) -> None:
    """Condition 12: plain keys no, on and y would be booleans (and a duplicate) in 1.1."""
    monkeypatch.setattr(yaml_output, "_plain_key", lambda key: True)
    with pytest.raises(AssertionError) as caught:
        dump_yaml(_Fields(no="a", on="b", y=1, name="c"))
    assert str(caught.value) == yaml_output._DIFFERENT
    assert caught.value.__cause__ is None


class _EmptyAlias(_Model):
    value: str = Field(alias="")


def test_a_field_with_an_empty_alias_is_written_under_that_alias() -> None:
    """Deferral of Z1.3.10 (Z1.3.6b, research F7): an empty alias is an alias, not none."""
    written = dump_yaml(_EmptyAlias.model_validate({"": "x"}))
    assert written == b'"": "x"\n'
