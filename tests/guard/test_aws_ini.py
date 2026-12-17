"""Pass 1 over a user's AWS file: the whole file (plan Z1.2.4, H15, D29; B24, B41)."""

import pytest

from infra.domain.guard.aws_ini import IniDoc, parse_aws_ini

NBSP = "\N{NO-BREAK SPACE}"
IDEOGRAPHIC = "\N{IDEOGRAPHIC SPACE}"
BOM = "\N{ZERO WIDTH NO-BREAK SPACE}"


def _doc(text: str | bytes) -> IniDoc:
    data = text.encode("utf-8") if isinstance(text, str) else text
    doc = parse_aws_ini(data, "config")
    assert isinstance(doc, IniDoc), doc
    return doc


def _lines(text: str | bytes) -> list[int | None]:
    data = text.encode("utf-8") if isinstance(text, str) else text
    found = parse_aws_ini(data, "config")
    assert isinstance(found, list), found
    assert {f.code for f in found} == {"GUARD-PROFILE-005"}
    assert all(f.severity == "blocked" for f in found)
    lines: list[int | None] = []
    for f in found:
        field = f.location.field if f.location else None
        assert field is not None
        assert field.startswith("config")
        head = field.split(" ")[0]
        lines.append(int(head.split(":")[1]) if ":" in head else None)
    return lines


# --- hits: the whole file (pass 1) -------------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "line"),
    [
        pytest.param(b"[profile a]\nx = \xff\n", 2, id="not-utf8"),
        pytest.param(BOM.encode() + b"[profile a]\n", 1, id="bom"),
        pytest.param(b"[profile a]\nrole_session_name = x\rendpoint_url = y\n", 2, id="lone-cr"),
        pytest.param(b"[profile a]\nx = a\x0cb\n", 2, id="form-feed"),
        pytest.param(b"[profile a]\nx = a\x7fb\n", 2, id="del"),
        pytest.param(b"[profile a]\nx = 1\n[profile a]\ny = 2\n", 3, id="duplicate-section"),
        pytest.param(b"x = 1\n[profile a]\n", 1, id="text-before-header"),
        pytest.param(b"[profile a]\nnot an option\n", 2, id="unrecognised-line"),
        pytest.param(b"[profile a]\n= value\n", 2, id="empty-option-name"),
        pytest.param(f"[profile a]\nfoo = bar\n{NBSP}[profile b]\n".encode(), 3, id="nbsp-indent"),
        pytest.param(
            f"[profile a]\n{IDEOGRAPHIC}[profile b]\n".encode(), 2, id="ideographic-indent"
        ),
    ],
)
def test_whole_file_problems(data: bytes, line: int) -> None:
    assert line in _lines(data)


def test_a_file_over_1_mib() -> None:
    data = b"[profile a]\n" + b"# " + b"x" * (1 << 20) + b"\n"
    assert _lines(data) == [None]


def test_the_findings_name_no_value() -> None:
    found = parse_aws_ini(b"[profile a]\nsecret = s\x01ecret-value\n", "credentials")
    assert isinstance(found, list)
    (only,) = found
    assert "secret-value" not in only.message
    assert only.location is not None
    assert only.location.field == "credentials:2"


# --- boundaries as configparser finds them (R15) ------------------------------------------------


def test_sections_and_lines() -> None:
    doc = _doc("# top\n[profile a]\nx = 1\n\n[default]\ny = 2\n")
    assert [(s.header, s.line) for s in doc.sections] == [("profile a", 2), ("default", 5)]
    assert [line.number for line in doc.sections[0].lines] == [3, 4]


def test_crlf_and_lf_give_the_same_sections() -> None:
    text = "[profile a]\nx = 1\n[profile b]\ny = 2\n"
    assert _doc(text) == _doc(text.replace("\n", "\r\n"))


def test_an_indented_header_after_an_option_is_a_continuation() -> None:
    doc = _doc("[profile a]\nfoo = bar\n  [profile b]\nx = 1\n")
    assert [s.header for s in doc.sections] == ["profile a"]


def test_an_indented_header_after_a_header_is_a_header() -> None:
    doc = _doc("[profile a]\n  [profile b]\nx = 1\n")
    assert [s.header for s in doc.sections] == ["profile a", "profile b"]


def test_comments_and_blank_lines_do_not_end_a_subsection() -> None:
    doc = _doc("[profile a]\ns3 =\n  x = 1\n# note\n\n  y = 2\n[profile b]\n")
    assert [s.header for s in doc.sections] == ["profile a", "profile b"]
    assert [line.number for line in doc.sections[0].lines] == [2, 3, 4, 5, 6]


def test_text_after_a_header_still_makes_a_header() -> None:
    doc = _doc("[profile a] text\nx = 1\n")
    assert [(s.header, s.header_text) for s in doc.sections] == [("profile a", "[profile a] text")]


def test_tab_colon_and_inline_comment_in_another_profile_are_no_finding() -> None:
    # H15: pass 1 does not interpret the sections the tool does not use.
    doc = _doc("[profile a]\nx\t=\t1 # c\ny: 2\nZ = \N{LATIN SMALL LETTER O WITH ACUTE}\n\t\n")
    assert [s.header for s in doc.sections] == ["profile a"]


def test_default_may_repeat_as_configparser_allows() -> None:
    doc = _doc("[DEFAULT]\nx = 1\n[DEFAULT]\ny = 2\n")
    assert [s.header for s in doc.sections] == ["DEFAULT", "DEFAULT"]


def test_trailing_unicode_white_space_is_stripped_like_configparser() -> None:
    doc = _doc(f"[profile a]{NBSP}\nx = 1\n")
    assert [s.header for s in doc.sections] == ["profile a"]


def test_an_empty_file_has_no_sections() -> None:
    assert _doc(b"").sections == ()
