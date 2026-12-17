"""The trace with INFRA_DEBUG=1 carries frames and types, never a value (plan Z1.3.9, D6)."""

import re
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, Literal, NoReturn

import pytest
import typer
from pydantic import BaseModel, Field, ValidationError

from infra.cli import trace
from infra.cli.main import build_app, main
from infra.cli.output import Envelope
from infra.cli.trace import MAX_CHAIN, MAX_NESTING, MAX_WIDTH, format_trace

MARKER = "Marker Value 7f3a"
TRACE_SOURCE = Path(trace.__file__)

# Every line of a trace is one of these, after the indentation of group members.
_LINE_PATTERNS = [
    re.compile(p)
    for p in (
        r"",
        r"Traceback \(most recent call last\):",
        r"Exception Group Traceback \(most recent call last\):",
        r'  File "[^"]*", line (\d+|\?), in [^\s"]+',
        r"[A-Za-z_][\w.<>]*",
        re.escape(trace.CAUSE),
        re.escape(trace.CONTEXT),
        r"\+-+ \d+ -+",
        r"\.\.\. and \d+ more exceptions",
        r"\.\.\. \d+ earlier exceptions of the chain not shown",
        r"\.\.\. \d+ nested exceptions not shown",
    )
]


def _shape_ok(text: str) -> None:
    assert text.endswith("\n")
    for line in text.removesuffix("\n").split("\n"):
        bare = re.sub(r"^(    )*", "", line)
        assert any(p.fullmatch(bare) for p in _LINE_PATTERNS), line


def _caught(raiser: Callable[[], object]) -> BaseException:
    try:
        raiser()
    except BaseException as exc:
        return exc
    pytest.fail("did not raise")


def _raise(exc: BaseException) -> NoReturn:
    raise exc


class _Bucket(BaseModel):
    type: Literal["bucket"]


class _Network(BaseModel):
    type: Literal["network"]


class _Holder(BaseModel):
    item: Annotated[_Bucket | _Network, Field(discriminator="type")]


def _chained() -> None:
    try:
        _raise(KeyError(MARKER))
    except KeyError as exc:
        raise ValueError(MARKER) from exc


def _in_handler() -> None:
    try:
        _Holder.model_validate({"item": {"type": MARKER}})
    except ValidationError:
        raise RuntimeError(MARKER)  # noqa: B904 - the context is the case


def _noted() -> None:
    exc = RuntimeError(MARKER)
    exc.add_note(MARKER)
    raise exc


def _syntax() -> None:
    raise SyntaxError(MARKER, (MARKER, 1, 1, MARKER, 1, 2))


def _os_error() -> None:
    raise FileNotFoundError(2, MARKER, MARKER)


def _group() -> None:
    inner = ExceptionGroup(MARKER, [ValueError(MARKER), KeyError(MARKER)])
    chained = _caught(_chained)
    assert isinstance(chained, Exception)
    raise ExceptionGroup(MARKER, [inner, chained])


def _validation() -> None:
    try:
        _Holder.model_validate({"item": {"type": MARKER}})
    except ValidationError as exc:
        raise RuntimeError("wrapped") from exc


@pytest.mark.parametrize(
    "raiser",
    [_chained, _in_handler, _noted, _syntax, _os_error, _group, _validation],
    ids=["cause", "context", "note", "syntax", "os-error", "group", "union-tag"],
)
def test_no_value_reaches_the_trace(raiser: Callable[[], None]) -> None:
    text = format_trace(_caught(raiser))
    assert MARKER not in text
    assert MARKER.split()[0] not in text
    assert text.startswith(("Traceback", "Exception Group Traceback"))
    _shape_ok(text)


def test_the_chain_reads_like_python() -> None:
    lines = format_trace(_caught(_chained)).splitlines()
    assert lines[0] == trace.HEADER
    assert "KeyError" in lines
    assert lines[-1] == "ValueError"
    assert lines.index("KeyError") < lines.index(trace.CAUSE) < lines.index("ValueError")
    assert any(line.endswith("in _chained") for line in lines)


def test_a_suppressed_context_is_not_shown() -> None:
    def raiser() -> None:
        try:
            _raise(KeyError(MARKER))
        except KeyError:
            raise ValueError(MARKER) from None

    text = format_trace(_caught(raiser))
    assert "KeyError" not in text
    assert trace.CONTEXT not in text


def test_a_cycle_ends_the_chain() -> None:
    first, second = ValueError(MARKER), KeyError(MARKER)
    first.__context__, second.__context__ = second, first
    text = format_trace(first)
    assert text.count("ValueError") == 1
    assert text.count("KeyError") == 1
    _shape_ok(text)


class _Loud(Exception):
    calls = 0

    def __str__(self) -> str:
        type(self).calls += 1
        raise RuntimeError(MARKER)

    def __repr__(self) -> str:
        type(self).calls += 1
        raise RuntimeError(MARKER)


def test_the_text_of_an_exception_is_never_asked_for() -> None:
    exc = _caught(lambda: _raise(_Loud(MARKER)))
    exc.__context__ = _Loud(MARKER)
    text = format_trace(exc)
    assert _Loud.calls == 0
    assert text.splitlines()[-1].endswith("_Loud")
    _shape_ok(text)


def test_a_wide_group_shows_a_count_of_the_rest() -> None:
    group = ExceptionGroup(MARKER, [ValueError(MARKER) for _ in range(MAX_WIDTH + 1)])
    text = format_trace(group)
    assert "... and 1 more exceptions" in text.splitlines()
    assert f"+---------------- {MAX_WIDTH} ----------------" in text
    _shape_ok(text)


def test_deep_nesting_shows_a_count_of_the_rest() -> None:
    """Implementation review r1, note 5: the branch of MAX_NESTING."""
    group: ExceptionGroup[Exception] = ExceptionGroup(MARKER, [ValueError(MARKER)])
    for _ in range(MAX_NESTING):
        group = ExceptionGroup(MARKER, [group])
    text = format_trace(group)
    assert "... 1 nested exceptions not shown" in [line.strip() for line in text.splitlines()]
    assert "ValueError" not in text
    _shape_ok(text)


def test_a_deep_chain_is_cut_without_a_recursion_error() -> None:
    exc: BaseException = ValueError(MARKER)
    for _ in range(2000):
        newer = KeyError(MARKER)
        newer.__context__ = exc
        exc = newer
    text = format_trace(exc)
    assert f"... {2001 - MAX_CHAIN} earlier exceptions of the chain not shown" in text
    assert "RecursionError" not in text
    _shape_ok(text)


def test_an_error_in_the_filter_gives_the_type_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_args: Any, **_kwargs: Any) -> NoReturn:
        raise RuntimeError(MARKER)

    monkeypatch.setattr(traceback.StackSummary, "extract", broken)
    assert format_trace(_caught(_chained)) == "ValueError\n"


# The source has no way to the text of an exception (condition 1, condition 16).
_FORBIDDEN = [
    r"\bstr\(",
    r"\brepr\(",
    r"\.args\b",
    r"__notes__",
    r"\.line\b",
    r"_str\b",
    r"\bformat\(",
    r"TracebackException",
    r"format_exception",
    r"print_exception",
    r"print_exc\b",
    r"format_exc\b",
    r"\.text\b",
    r"(?<!frame)\.filename\b",
]


@pytest.mark.parametrize("pattern", _FORBIDDEN)
def test_the_filter_reads_no_text_of_an_exception(pattern: str) -> None:
    code = TRACE_SOURCE.read_text(encoding="utf-8")
    assert [line for line in code.splitlines() if re.search(pattern, line)] == []


def _app_raising(exc: BaseException) -> typer.Typer:
    app = build_app()

    @app.command("probe")
    def probe() -> None:
        raise exc

    return app


@pytest.mark.parametrize("json_mode", [True, False], ids=["json", "text"])
def test_main_writes_the_trace_to_stderr_only(
    json_mode: bool, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("INFRA_DEBUG", "1")
    argv = ["--json", "probe"] if json_mode else ["probe"]
    assert main(argv, app=_app_raising(_caught(_chained))) == 1
    captured = capsys.readouterr()
    assert MARKER not in captured.out + captured.err
    *lines, last = captured.err.splitlines()
    if json_mode:
        _shape_ok(captured.err)
        envelope = Envelope.model_validate_json(captured.out)  # one envelope, nothing else
        assert [f.code for f in envelope.findings] == ["CLI-INTERNAL-001"]
    else:
        _shape_ok("".join(line + "\n" for line in lines))
        assert last.endswith("[CLI-INTERNAL-001]")
        assert captured.out == ""
    assert captured.err.splitlines()[0] == trace.HEADER
