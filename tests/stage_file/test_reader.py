"""The strict reader of ``stage.yaml`` (plan Z1.11.1b, T4-T8, T11, D3, D9, D10, WI-1-WI-10).

Every value of ``GOOD`` is a marker of its own, and ``read`` checks that none of them, nor a
word of the edits below, reaches a message or a field of a finding.
"""

from typing import Any

import pytest
from pydantic import ValidationError

from infra.cli.exit_codes import exit_code_for
from infra.domain.log.entry import AwsRoleActor
from infra.domain.log.keys import ChainRef
from infra.domain.results import Finding
from infra.domain.stage_file import (
    DEPENDS_MAX,
    HEADER,
    HISTORY_MAX,
    LINES_MAX,
    HistoryItem,
    StageFile,
    history_item,
    read_stage_file,
    stage_file,
    stage_file_bytes,
)
from infra.domain.stage_file import reader as reader_module
from infra.domain.yaml_input import MAX_BYTES
from stage_file.stage_data import (
    BOOT,
    DATA,
    GOLDEN,
    SHOWN,
    bootstrap_stage,
    data_stage,
    entry,
    item,
    largest_stage,
)

CHAIN = ChainRef("qqclient", "qqproject", "qqenv", "qqstage")
OTHER_CHAIN = ChainRef("acme", "shop", "dev", "data")
FORM, PLACE = "STAGE-FILE-001", "STAGE-FILE-002"


def _marked(seq: int, digit: str) -> HistoryItem:
    role = AwsRoleActor(
        kind="aws-role",
        account="123456789012",
        role_arn=f"arn:aws:iam::123456789012:role/qqrole{digit}",
    )
    source = entry(
        seq,
        "package-ready",
        actor=role,
        op_id=f"{digit}0fedcba98765432",
        time=f"2031-0{digit}-17T11:22:33Z",
        tool_version=f"7.7.7{digit}",
        run_id=f"{digit}abcdef012345678",
        spec_hash=f"{digit}a" * 32,
        render_hash=f"{digit}b" * 32,
        plan_hash=f"{digit}c" * 32,
    )
    return history_item(source, f"{digit}d" * 32, f"qqauthor{digit}@example.com")


GOOD_MODEL = stage_file(CHAIN, ("qqnet", "qqdns"), [_marked(40001, "1"), _marked(40002, "2")])
GOOD = stage_file_bytes(GOOD_MODEL)
MARKERS = [
    text
    for one in GOOD_MODEL.history
    for name, value in one.model_dump(mode="json").items()
    for text in [str(value)]
    if name != "status"  # a word of the format, which a message may name
] + ["qq", "7.7.7", "2031-", "\\", "{", "&"]


def read(data: bytes, expected: ChainRef = CHAIN) -> tuple[StageFile | None, tuple[Finding, ...]]:
    model, found = read_stage_file(data, SHOWN, expected)
    assert (model is None) == bool(found)
    if model is not None:
        assert stage_file_bytes(model) == data
        # WI-1: whatever the reader accepts takes one more item.
        more = item(model.history[-1].seq + 1)
        assert stage_file(expected, model.depends_on, (*model.history, more)).history[-1] == more
    for one in found:
        assert one.location is not None and one.location.path == SHOWN
        shown = f"{one.message} {one.location.field or ''}"
        assert [marker for marker in MARKERS if marker in shown] == []
        assert "infra stage sync" in one.message
    return model, found


def only(data: bytes, code: str, expected: ChainRef = CHAIN) -> Finding:
    model, found = read(data, expected)
    assert model is None and [one.code for one in found] == [code]
    return found[0]


def edited(before: str, after: str) -> bytes:
    assert GOOD.count(before.encode()) >= 1, before
    return GOOD.replace(before.encode(), after.encode(), 1)


@pytest.fixture
def no_parser(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(text: str, path: str) -> Any:
        raise AssertionError("the parser was called")

    monkeypatch.setattr(reader_module, "parse", fail)


# --- accepted files (T1, T4, T8) ----------------


@pytest.mark.parametrize(
    ("data", "expected", "built"),
    [
        ((GOLDEN / "data.stage.yaml").read_bytes(), DATA, data_stage()),
        ((GOLDEN / "bootstrap.stage.yaml").read_bytes(), BOOT, bootstrap_stage()),
        (GOOD, CHAIN, GOOD_MODEL),
    ],
)
def test_a_file_of_infra_reads_back_to_its_model(
    data: bytes, expected: ChainRef, built: StageFile
) -> None:
    assert read(data, expected) == (built, ())


def test_the_largest_file_stays_within_the_limits() -> None:
    largest = largest_stage()
    data = stage_file_bytes(largest)
    assert data.count(b"\n") < LINES_MAX and len(data) < MAX_BYTES
    place = largest.metadata
    expected = ChainRef(place.client, place.project, place.environment, place.stage)
    model, found = read_stage_file(data, SHOWN, expected)
    assert (model, found) == (largest, ())


def test_the_most_dependencies_leave_room_for_one_more_item() -> None:
    most = stage_file(CHAIN, [f"s{n:04d}" for n in range(DEPENDS_MAX)], GOOD_MODEL.history)
    assert read(stage_file_bytes(most)) == (most, ())


def test_every_line_infra_writes_has_the_form() -> None:
    files = [stage_file_bytes(m) for m in (data_stage(), bootstrap_stage(), largest_stage())]
    text = [line for data in files for line in data.decode().split("\n")[len(HEADER) : -1]]
    assert "dependsOn: []" in text and "  environment: null" in text
    assert [line for line in text if not reader_module.LINE.fullmatch(line)] == []


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ('status: "package-ready"', 'status: "verified"'),
        ('tool_version: "7.7.72"', 'tool_version: "7.7.73"'),
    ],
)
def test_a_status_other_than_the_last_item_is_left_to_the_log(before: str, after: str) -> None:
    """D10: the comparison with the log decides, not the form of the file."""
    model, _ = read(edited(before, after))
    assert model is not None and model != GOOD_MODEL


def test_a_history_longer_than_the_window_is_read() -> None:
    items = [item(seq) for seq in range(1, HISTORY_MAX + 1)]
    longer = GOOD_MODEL.model_copy(update={"history": (*items, *GOOD_MODEL.history)})
    model, _ = read(stage_file_bytes(longer))
    assert model is not None and len(model.history) == HISTORY_MAX + 2


# --- STAGE-FILE-001: not as infra writes it (T5) ----------------

_FIRST = len(HEADER) + 1  # the line of apiVersion
_CLIENT = _FIRST + 3


@pytest.mark.usefixtures("no_parser")
@pytest.mark.parametrize(
    ("data", "line"),
    [
        (b"", 1),
        (b"\n", 1),
        (b"  \n\t\n", 1),
        (GOOD.split(b"apiVersion")[0], _FIRST),
        (GOOD.replace(HEADER[1].encode(), b"# qqheader"), 2),
        (GOOD.replace(HEADER[0].encode() + b"\n", b""), 1),
        (b"\n" + GOOD, 1),
        (edited('kind: "Stage"', '# qqcomment\nkind: "Stage"'), _FIRST + 1),
        (edited('  client: "qqclient"', '  # qq\n  client: "qqclient"'), _CLIENT),
        (edited('"qqclient"', '"qqclient" # qqcomment'), _CLIENT),
        (edited('"qqclient"', "qqclient"), _CLIENT),
        (edited('"qqclient"', "'qqclient'"), _CLIENT),
        (edited('"qqclient"', '&qq "qqclient"'), _CLIENT),
        (edited('"qqclient"', "*qq"), _CLIENT),
        (edited('"qqclient"', '!!str "qqclient"'), _CLIENT),
        (edited('"qqclient"', '"qq\\x63lient"'), _CLIENT),
        (edited('"qqclient"', '"qq"client"'), _CLIENT),
        (edited('"qqclient"', '"qqclient" '), _CLIENT),
        (edited('"qqclient"', '"' + "q" * 257 + '"'), _CLIENT),
        (edited("  client: ", f"  {'q' * 33}: "), _CLIENT),
        (edited("40001", "1" * 17), _FIRST + 13),
        (edited("  client: ", "   client: "), _CLIENT),
        (edited("  client: ", "        client: "), _CLIENT),
        (edited("  client: ", "\tclient: "), _CLIENT),
        (edited("  client: ", "  client:  "), _CLIENT),
        (edited('  client: "qqclient"', '  <<: "qqclient"'), _CLIENT),
        (edited('  client: "qqclient"', '  "client": "qqclient"'), _CLIENT),
        (edited("metadata:\n", "metadata: {}\n"), _FIRST + 2),
        (edited("dependsOn:\n", 'dependsOn: ["qqnet"]\n'), _FIRST + 7),
        (edited("qqclient", "qq\rclient"), _CLIENT),
        (edited("qqclient", "qq\tclient"), _CLIENT),
        (edited("qqclient", "qq\x0cclient"), _CLIENT),
        (edited("qqclient", "qq\x85client"), _CLIENT),
        (edited("qqclient", "qq\u2028client"), _CLIENT),
        (edited("qqclient", "qq\u00e9client"), _CLIENT),
        (edited("40001", "\u0664\u0660"), _FIRST + 13),
        (GOOD.replace(HEADER[3].encode() + b"\n", HEADER[3].encode() + b"\n---\n"), _FIRST),
        (b"%YAML 1.2\n---\n" + GOOD, 1),
        (GOOD.removesuffix(b"\n"), GOOD.count(b"\n")),
        (GOOD + b"\n", GOOD.count(b"\n") + 1),
        (GOOD + b"...\n", GOOD.count(b"\n") + 1),
        ((b'- "qq"\r' * (MAX_BYTES // 7)), 1),
        (GOOD.split(b"apiVersion")[0] + b'- "qq"\r' * (MAX_BYTES // 8), _FIRST),
    ],
)
def test_another_form_is_blocked_at_its_line_before_the_parser(data: bytes, line: int) -> None:
    found = only(data, FORM)
    assert (found.source, found.severity, exit_code_for([found])) == ("stage", "blocked", 2)
    assert found.location is not None and found.location.line == line
    assert "not as infra writes it" in found.message
    # A CR alone is no CRLF, and none of these starts with a BOM.
    assert "CRLF" not in found.message and "byte order mark" not in found.message


@pytest.mark.parametrize(
    ("data", "line"),
    [
        # The parser and the model take these; only the comparison of the bytes sees them.
        (
            edited(
                'apiVersion: "infra/v0"\nkind: "Stage"', 'kind: "Stage"\napiVersion: "infra/v0"'
            ),
            5,
        ),
        (edited("seq: 40001", "seq: 040001"), _FIRST + 13),
    ],
)
def test_another_order_or_number_is_blocked(data: bytes, line: int) -> None:
    found = only(data, FORM)
    assert found.location is not None and found.location.line == line


@pytest.mark.usefixtures("no_parser")
def test_a_byte_order_mark_and_crlf_have_their_own_messages() -> None:
    crlf = only(GOOD.replace(b"\n", b"\r\n"), FORM)
    assert "CRLF" in crlf.message and "* text=auto eol=lf" in crlf.message
    assert "byte order mark" in only(b"\xef\xbb\xbf" + GOOD, FORM).message
    assert "byte order mark" in only(b"\xef\xbb\xbf", FORM).message


@pytest.mark.usefixtures("no_parser")
def test_the_advice_is_for_the_line_of_the_location() -> None:
    first = edited('kind: "Stage"', '# qq\nkind: "Stage"')
    later_bom = edited('kind: "Stage"', '\ufeffkind: "Stage"')
    for data in (first.replace(b"history:\n", b"history:\r\n"), later_bom):
        assert "a comment, the header" in only(data, FORM).message
    assert "CRLF" in only(edited("history:\n", "history:\r\n"), FORM).message


@pytest.mark.parametrize("error", [ValueError, TypeError, AssertionError])
def test_an_error_of_the_emitter_is_another_form(
    error: type[Exception], monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(model: StageFile) -> bytes:
        raise error("qq")

    monkeypatch.setattr(reader_module, "stage_file_bytes", fail)
    assert only(GOOD, FORM).severity == "blocked"


# --- INPUT-READ-001: over a limit (T6) ----------------


@pytest.mark.usefixtures("no_parser")
@pytest.mark.parametrize(
    ("data", "words"),
    [
        (b"#" * (MAX_BYTES + 1), "1 MiB"),
        (GOOD + b'  - "qq"\n' * (LINES_MAX + 1 - GOOD.count(b"\n")), "2000 lines"),
        (b"\n" * (LINES_MAX + 1), "2000 lines"),
        (b"\n" * LINES_MAX + b"a", "2000 lines"),
        (b"\xff\xfe" + GOOD, "UTF-8"),
        (GOOD.replace(b"qqclient", b"qq\xff"), "UTF-8"),
    ],
)
def test_a_file_over_a_limit_is_an_error_before_the_parser(data: bytes, words: str) -> None:
    found = only(data, "INPUT-READ-001")
    assert (found.source, found.severity, exit_code_for([found])) == ("input", "error", 1)
    assert words in found.message


@pytest.mark.usefixtures("no_parser")
def test_a_file_at_the_limits_is_not_too_large() -> None:
    assert only(b"\n" * LINES_MAX, FORM) and only(b"#" * MAX_BYTES, FORM)


# --- INPUT-YAML-001 and INPUT-SCHEMA-001 (T7) ----------------


@pytest.mark.parametrize(
    ("data", "line"),
    [
        (edited('kind: "Stage"\n', 'kind: "Stage"\nkind: "Stage"\n'), _FIRST + 2),
        (edited('  client: "qqclient"\n', '    client: "qqclient"\n'), None),
    ],
)
def test_a_wrong_yaml_is_an_error(data: bytes, line: int | None) -> None:
    found = only(data, "INPUT-YAML-001")
    assert (found.source, exit_code_for([found])) == ("input", 1)
    assert found.location is not None and (line is None or found.location.line == line)


_HASH = "1d" * 32
_MORE = "".join(f'  - "s{n}"\n' for n in range(10, DEPENDS_MAX + 9))  # with two: one too many


@pytest.mark.parametrize(
    ("data", "field"),
    [
        (edited('kind: "Stage"\n', ""), "kind"),
        (edited('kind: "Stage"', 'kind: "Stack"'), "kind"),
        (edited('kind: "Stage"\n', 'kind: "Stage"\nqqkey: "qq"\n'), "<key>"),
        (edited('"qqclient"', '"QQclient"'), "metadata.client"),
        (edited('  client: "qqclient"\n', '  client: "qqclient"\n  qqkey: 1\n'), "metadata.<key>"),
        # YAML reads these keys as booleans, which are not indexes of a list.
        (edited('kind: "Stage"\n', 'kind: "Stage"\ntrue: 1\n'), "<key>"),
        (edited("    author: ", "    False: 1\n    author: "), "history[0].<key>"),
        (edited('  - "qqdns"\n', '  - "qqdns"\n' + _MORE), "dependsOn"),
        (edited('environment: "qqenv"', "environment: null"), "metadata"),
        (edited('  - "qqdns"', '  - "qqnet"'), "dependsOn"),
        (edited('  - "qqdns"', "  - 5"), "dependsOn[1]"),
        (edited('dependsOn:\n  - "qqnet"\n  - "qqdns"', "dependsOn: null"), "dependsOn"),
        (edited('status: "package-ready"', 'status: "qqstatus"'), "status"),
        (edited("    author: ", "    qqkey: 1\n    author: "), "history[0].<key>"),
        (edited('    author: "qqauthor1@example.com"\n', ""), "history[0].author"),
        (edited("qqauthor2@", "qqAuthor2@"), "history[1].author"),
        (edited(_HASH, _HASH[:-1]), "history[0].entry_hash"),
        (edited(_HASH, _HASH.upper()), "history[0].entry_hash"),
        (edited("2031-01-17", "2031-02-31"), "history[0].time"),
        (edited('"qqrole2"', '"qq/role2"'), "history[1].role"),
        (edited("seq: 40001", 'seq: "40001"'), "history[0].seq"),
        (edited("seq: 40001", "seq: 0"), "history[0].seq"),
        (edited("seq: 40001", "seq: 100000000"), "history[0].seq"),
        (edited("seq: 40001", "seq: 40002"), None),
        (edited("seq: 40001", "seq: 40003"), None),
        (GOOD.split(b"history:")[0] + b"history: []\n", "history"),
        (GOOD.split(b"history:")[0] + b"history:\n", "history"),
        (GOOD.split(b"apiVersion")[0] + b'  - "qq"\n', None),
    ],
)
def test_a_wrong_field_is_an_error_at_the_field(data: bytes, field: str | None) -> None:
    found = only(data, "INPUT-SCHEMA-001")
    assert (found.source, found.severity, exit_code_for([found])) == ("stage", "error", 1)
    assert found.location is not None and found.location.field == field
    # A missing key at the top has no parent with a position.
    assert field is None or b"kind:" not in data or found.location.line is not None


def test_a_bootstrap_stage_with_dependencies_is_an_error() -> None:
    data = stage_file_bytes(bootstrap_stage()).replace(b"dependsOn: []", b'dependsOn:\n  - "net"')
    assert "depends on no stage" in only(data, "INPUT-SCHEMA-001", BOOT).message


# --- STAGE-FILE-002: the file of another stage (T8) ----------------


@pytest.mark.parametrize(
    ("expected", "field"),
    [
        (ChainRef("acme", "qqproject", "qqenv", "qqstage"), "metadata.client"),
        (ChainRef("qqclient", "shop", "qqenv", "qqstage"), "metadata.project"),
        (ChainRef("qqclient", "qqproject", "dev", "qqstage"), "metadata.environment"),
        (ChainRef("qqclient", "qqproject", "qqenv", "data"), "metadata.stage"),
        (OTHER_CHAIN, "metadata.client"),
        (ChainRef("qqclient", "qqproject", None, "bootstrap"), "metadata.environment"),
    ],
)
def test_the_file_of_another_stage_is_blocked(expected: ChainRef, field: str) -> None:
    found = only(GOOD, PLACE, expected)
    assert (found.source, found.severity, exit_code_for([found])) == ("stage", "blocked", 2)
    assert found.location is not None and found.location.field == field
    assert found.location.line is not None


# --- any bytes (T11) ----------------


@pytest.mark.parametrize(
    "data",
    [
        b"\xff",
        b"\x00",
        GOOD.replace(b"qqclient", b"qq\x00"),
        b"\xef\xbb\xbf",
        b"a" * MAX_BYTES,
        b'"' * MAX_BYTES,
        b" " * MAX_BYTES,
        b"\n" * (LINES_MAX + 1),
        b"[" * 40 + b"]" * 40 + b"\n",
        GOOD.split(b"apiVersion")[0] + b"- " * 40 + b"1\n",
        "".join(f"{' ' * n}a:\n" for n in range(40)).encode(),
        b'a: "' + b"\\" * 1000 + b'"\n',
        GOOD[: len(GOOD) // 2],
        GOOD + GOOD,
        "\ud7ff\ue000\U0010ffff\n".encode(),
    ],
)
def test_no_bytes_raise(data: bytes) -> None:
    model, found = read(data)
    assert model is None and found


@pytest.mark.parametrize("data", [GOOD, b""])
@pytest.mark.parametrize("path", ["a\\stage.yaml", "/qq/stage.yaml", "C:/qq", "../stage.yaml", ""])
def test_a_wrong_path_of_the_caller_fails_for_every_file(data: bytes, path: str) -> None:
    with pytest.raises(ValueError, match="relative to the root") as raised:
        read_stage_file(data, path, CHAIN)
    assert not isinstance(raised.value, ValidationError) and raised.value.__suppress_context__
    assert "qq" not in str(raised.value)
