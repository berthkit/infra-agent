"""``infra log verify`` on the queue of a copy of the fixture repository (plan Z1.11.7d, D9-D11,
D13; acceptance "a changed entry in the queue is detected within the limits of Z1.11.7a";
conditions 4, 5, 8-12).

Every byte of entries 1..n-1 is already proved in the domain (``tests/log/test_log_chain.py``);
here each class of mutation goes the whole way: the files, the adapter's listing and reading,
the chain, the findings at the files, the exit code.
"""

import os
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from fs_links import hardlink, tree
from infra.adapters.fs import repo_files
from infra.adapters.fs.discovery import discover
from infra.app.log_verify import LOG_VERIFY, LogVerifyRequest, LogVerifyResult, run_log_verify
from infra.cli.exit_codes import exit_code_for
from infra.domain.context import ContextRequest
from infra.domain.log.chain import MAX_FOREIGN, Anchor, Listing
from infra.domain.log.codec import GUARD_LOG, entry_hash
from infra.domain.log.keys import ChainRef
from infra.domain.results import Blocked, Failed, Finding
from infra.ports.decision_log import DecisionLog
from log_fakes import BOOT, approval, chain_bytes, entry_bytes

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "tenancy" / "valid" / "s3"
PROJECT = "projects/shop"
QUEUE = ".infra/pending-log/shop/_bootstrap"
OLD = repo_files.STALE_AFTER_SECONDS + 60


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(name, raising=False)
    copy = tmp_path / "repo"
    shutil.copytree(FIXTURE, copy)
    (copy / PROJECT / "bootstrap").mkdir()
    return copy


def seed(root: Path, count: int) -> list[bytes]:
    data = chain_bytes([approval(BOOT, op=n, spec=f"{n:064x}") for n in range(count)], queued=True)
    (root / QUEUE).mkdir(parents=True, exist_ok=True)
    for seq, entry in enumerate(data, start=1):
        entry_file(root, seq).write_bytes(entry)
    return data


def entry_file(root: Path, seq: int) -> Path:
    return root / QUEUE / f"{seq:08d}.json"


def rel(seq: int) -> str:
    return f"{QUEUE}/{seq:08d}.json"


def verify(
    root: Path,
    stage: str | None = None,
    anchor: Anchor | None = None,
    where: str = PROJECT,
    **flags: str,
) -> tuple[int, list[Finding], LogVerifyResult | None]:
    """The exit code, the findings and the result (None after an error)."""
    found = discover(root / where, None)
    request = LogVerifyRequest(ContextRequest(**flags), stage, anchor)
    try:
        result, warnings = run_log_verify(request, found, found.decision_queue)
    except Blocked as exc:
        return exit_code_for(exc.findings), list(exc.findings), None
    except Failed as exc:
        return exit_code_for(exc.findings), list(exc.findings), None
    return exit_code_for(warnings), warnings, result


def guards(findings: list[Finding]) -> list[Finding]:
    return [finding for finding in findings if finding.code == GUARD_LOG]


# --- acceptance: a changed entry in the queue is detected --------------------------------


def _set(data: bytes, index: int, value: bytes) -> bytes:
    return data[:index] + value + data[index + 1 :]


# Mutations that break the format of the entry they change (class (a) of Z1.11.7a).
BREAKING: dict[str, Callable[[bytes], bytes]] = {
    "first-byte": lambda d: _set(d, 0, b"["),
    "middle-byte": lambda d: _set(d, len(d) // 2, b"\x00"),
    "line-feed": lambda d: _set(d, len(d) - 1, b" "),
    "line-feed-removed": lambda d: d[:-1],
    "byte-appended": lambda d: d + b"x",
    "crlf": lambda d: d[:-1] + b"\r\n",
    "bom": lambda d: b"\xef\xbb\xbf" + d,
}


def _other(root: Path, data: list[bytes], seq: int) -> bytes:
    """Another valid entry with the same number and ``prev_hash``."""
    prev = data[seq - 2] if seq > 1 else None
    return entry_bytes(approval(BOOT, op=99, spec="9" * 64), seq, prev, queued=True)


def mutate(root: Path, data: list[bytes], seq: int, kind: str) -> None:
    path = entry_file(root, seq)
    if kind in BREAKING:
        path.write_bytes(BREAKING[kind](data[seq - 1]))
    elif kind == "middle-byte-deleted":
        middle = len(data[seq - 1]) // 2
        path.write_bytes(data[seq - 1][:middle] + data[seq - 1][middle + 1 :])
    elif kind == "replaced":
        path.write_bytes(_other(root, data, seq))
    elif kind == "removed":
        path.unlink()
    else:  # "foreign-name"
        (root / QUEUE / ".DS_Store").write_bytes(b"x")


EVERY = [*BREAKING, "middle-byte-deleted", "replaced", "removed", "foreign-name"]


@pytest.mark.parametrize("kind", EVERY)
@pytest.mark.parametrize("seq", [1, 2, 3, 4])
def test_a_change_of_entries_1_to_n_minus_1_is_detected(root: Path, seq: int, kind: str) -> None:
    data = seed(root, 5)
    mutate(root, data, seq, kind)
    code, findings, _ = verify(root)
    assert code == 2
    assert guards(findings) == findings != []
    for finding in findings:
        assert finding.location is not None and finding.location.path is not None
        assert finding.location.path.startswith(".infra/pending-log/shop")


@pytest.mark.parametrize("kind", [*BREAKING, "foreign-name"])
def test_a_change_of_the_last_entry_that_breaks_its_format_is_detected(
    root: Path, kind: str
) -> None:
    data = seed(root, 5)
    mutate(root, data, 5, kind)
    code, findings, _ = verify(root)
    assert code == 2 and guards(findings) == findings != []
    if kind != "foreign-name":
        assert {f.location.path for f in findings if f.location} == {rel(5)}


@pytest.mark.parametrize("kind", ["replaced", "removed"])
def test_the_last_entry_and_the_end_are_seen_only_with_the_anchor(root: Path, kind: str) -> None:
    data = seed(root, 5)
    anchor = Anchor(5, entry_hash(data[4]))
    mutate(root, data, 5, kind)
    assert verify(root)[0] == 0  # "Limits of the chain": without an anchor this passes
    code, findings, _ = verify(root, "bootstrap", anchor)
    assert code == 2
    assert [(f.code, f.location.path if f.location else None) for f in findings] == [
        (GUARD_LOG, rel(5))
    ]
    assert all(anchor.entry_hash not in f.model_dump_json() for f in findings)


def test_an_anchor_on_an_intact_chain_passes(root: Path) -> None:
    data = seed(root, 5)
    for anchor in (Anchor(5, entry_hash(data[4])), Anchor(3, entry_hash(data[2]))):
        code, findings, result = verify(root, "bootstrap", anchor)
        assert (code, findings) == (0, [])
        assert result is not None and result.text().endswith("5 entries, anchor checked\n")
    entry_file(root, 6).write_bytes(entry_bytes(approval(BOOT, op=6), 6, data[4], queued=True))
    assert verify(root, "bootstrap", Anchor(5, entry_hash(data[4])))[:2] == (0, [])


def test_an_anchor_with_the_hash_of_another_chain_is_a_hit(root: Path) -> None:
    seed(root, 5)
    code, findings, _ = verify(root, "bootstrap", Anchor(3, "7" * 64))
    assert code == 2 and [f.location.path for f in findings if f.location] == [rel(3)]
    assert "7" * 64 not in str([f.model_dump() for f in findings])


# --- scope, anchor and the copy that exists (conditions 5, 11, 12) -------------------------


def test_no_queue_is_exit_code_0_and_writes_nothing(root: Path) -> None:
    before = tree(root)
    code, findings, result = verify(root)
    assert (code, findings) == (0, [])
    assert result is not None and result.data() == {"project": "shop", "copies": []}
    assert result.text() == "No local copy of the decision log of project shop.\n"
    assert tree(root) == before


def test_an_empty_queue_directory_is_no_copy(root: Path) -> None:
    (root / QUEUE).mkdir(parents=True)
    code, _, result = verify(root, "bootstrap")
    assert code == 0 and result is not None and result.data()["copies"] == []
    code, findings, _ = verify(root, "bootstrap", Anchor(1, "1" * 64))
    assert code == 2
    # Z1.11.7f, D10: after the sending of the queue there is no local copy to hold the anchor.
    assert [f.message for f in findings] == [
        "the chain has no entry at the anchor's position; the queue may have been sent to the log"
        " bucket already, and this command checks only the local copy"
    ]
    (root / QUEUE / ".DS_Store").write_bytes(b"x")
    _, findings, _ = verify(root, "bootstrap", Anchor(1, "1" * 64))
    assert len(findings) == 2 and not any("may have been sent" in f.message for f in findings)


def test_an_entry_that_claims_to_come_from_the_bucket_is_found(root: Path) -> None:
    # Z1.11.7f, D6: 'queued' is false only in entries written to the log bucket.
    first, second = seed(root, 2)
    claimed = entry_bytes(approval(BOOT, op=1, spec=f"{1:064x}"), 2, first)
    entry_file(root, 2).write_bytes(claimed)
    code, findings, _ = verify(root)
    assert code == 2 and guards(findings) == findings
    assert [(f.location.path, "'queued' true" in f.message) for f in findings if f.location] == [
        (rel(2), True)
    ]
    # R8: an entry of a kind this version does not know passes, whatever its 'queued' says.
    for data in (claimed, second):
        entry_file(root, 2).write_bytes(data.replace(b'"kind":"approval"', b'"kind":"incident"'))
        assert verify(root)[:2] == (0, [])


def test_a_foreign_name_beside_the_chain_has_no_row(root: Path) -> None:
    (root / ".infra/pending-log/shop/prod").mkdir(parents=True)
    found = discover(root / PROJECT, None)
    request = LogVerifyRequest(ContextRequest(), None, None)
    with pytest.raises(Blocked) as raised:
        run_log_verify(request, found, found.decision_queue)
    assert raised.value.data == {"project": "shop", "copies": []}  # no row of _bootstrap
    (root / QUEUE).mkdir()
    (root / QUEUE / ".DS_Store").write_bytes(b"x")
    with pytest.raises(Blocked) as raised:
        run_log_verify(request, found, found.decision_queue)
    assert raised.value.data is not None
    assert raised.value.data["copies"] == [
        {
            "source": "queue",
            "path": QUEUE,
            "environment": None,
            "stage": "bootstrap",
            "entries": 0,
            "anchor": False,
        }
    ]


@pytest.mark.parametrize("stage", [None, "bootstrap"])
def test_an_entry_that_goes_away_during_the_check(
    root: Path, monkeypatch: pytest.MonkeyPatch, stage: str | None
) -> None:
    # O10: entry 2 is listed, then its file goes away before it is read.
    data = seed(root, 3)
    found = discover(root / PROJECT, None)

    def queue_of(client: str, project: str) -> DecisionLog:
        log = found.decision_queue(client, project)
        name = "list_project" if stage is None else "list_chain"
        listed = getattr(log, name)

        def listing(*args: ChainRef) -> Listing:
            result: Listing = listed(*args)
            entry_file(root, 2).unlink()
            return result

        monkeypatch.setattr(log, name, listing)
        return log

    anchor = None if stage is None else Anchor(2, entry_hash(data[1]))
    request = LogVerifyRequest(ContextRequest(), stage, anchor)
    with pytest.raises(Blocked) as raised:
        run_log_verify(request, found, queue_of)
    findings = raised.value.findings
    assert exit_code_for(findings) == 2
    assert {f.code for f in findings} == {GUARD_LOG}
    gone = [
        f for f in findings if f.message == "the listed entry's file went away during the check"
    ]
    assert [f.location.path for f in gone if f.location] == [rel(2)]
    assert len(findings) > 1  # the chain reports the gap too


def test_the_data_of_a_copy(root: Path) -> None:
    seed(root, 3)
    _, _, result = verify(root)
    assert result is not None
    assert result.data() == {
        "project": "shop",
        "copies": [
            {
                "source": "queue",
                "path": QUEUE,
                "environment": None,
                "stage": "bootstrap",
                "entries": 3,
                "anchor": False,
            }
        ],
    }
    assert result.text() == f"queue {QUEUE}: 3 entries\n"


@pytest.mark.parametrize(
    ("stage", "anchor", "where", "flags", "expected"),
    [
        ("bootstrap-dev", None, PROJECT, {}, (LOG_VERIFY, "STAGE")),
        ("prod", None, PROJECT, {}, (LOG_VERIFY, "STAGE")),
        ("bad\x1bqq", None, PROJECT, {}, (LOG_VERIFY, "STAGE")),
        (None, Anchor(1, "1" * 64), PROJECT, {}, (LOG_VERIFY, "--anchor")),
        (None, Anchor(1, "1" * 64), f"{PROJECT}/bootstrap", {}, (LOG_VERIFY, "--anchor")),
        (None, None, PROJECT, {"environment": "dev"}, (LOG_VERIFY, "--env")),
        (None, None, "", {}, ("CONTEXT-PROJECT-001", "--project")),
    ],
    ids=["env-stage", "other-stage", "no-identifier", "anchor", "anchor-in-dir", "env", "project"],
)
def test_calls_that_are_errors(
    root: Path,
    stage: str | None,
    anchor: Anchor | None,
    where: str,
    flags: dict[str, str],
    expected: tuple[str, str],
) -> None:
    seed(root, 1)
    code, findings, _ = verify(root, stage, anchor, where, **flags)
    (finding,) = findings
    assert code == 1
    assert finding.location is not None
    assert (finding.code, finding.location.field) == expected
    assert stage is None or stage not in finding.message
    assert "qq" not in finding.message


def test_the_directory_does_not_change_the_scope(root: Path) -> None:
    data = seed(root, 2)
    (root / ".infra/pending-log/shop/prod").mkdir()
    mutate(root, data, 1, "replaced")
    results = [verify(root, where=where) for where in (PROJECT, f"{PROJECT}/envs/dev/stages/net")]
    assert results[0] == results[1]
    assert results[0][0] == 2 and len(results[0][1]) == 2  # entry 2's link, the stage "prod"


# --- foreign names (conditions 4, 9) -------------------------------------------------------


def test_a_foreign_name_shows_where_it_is(root: Path) -> None:
    seed(root, 1)
    (root / QUEUE / ".DS_Store").write_bytes(b"x")
    (root / QUEUE / "00000002.json").mkdir()  # not entry 2: a name, never parsed as a key
    (root / ".infra/pending-log/shop/prod").mkdir()
    code, findings, _ = verify(root)
    assert code == 2
    assert [(f.location.path, f.location.address) for f in findings if f.location] == [
        (".infra/pending-log/shop", "prod"),
        (QUEUE, ".DS_Store"),
        (QUEUE, "00000002.json"),
    ]
    assert verify(root, "bootstrap")[1] == findings[1:]  # the chain's scope: no "prod"


def test_many_foreign_names_end_with_a_summary(root: Path) -> None:
    seed(root, 1)
    for n in range(MAX_FOREIGN + 3):
        (root / QUEUE / f"junk-{n:02d}").write_bytes(b"x")
    _, findings, _ = verify(root)
    assert len(findings) == MAX_FOREIGN + 1
    assert any(f.message == "3 more names outside the queue's scheme" for f in findings)


def test_a_foreign_name_is_sanitized(root: Path) -> None:
    if os.name == "nt":
        pytest.skip("Windows file names cannot hold control characters")
    seed(root, 1)
    (root / QUEUE / "bad\x1bname").write_bytes(b"x")
    (finding,) = verify(root)[1]
    assert finding.location is not None and finding.location.address == "bad\\u001bname"


def test_another_letter_case_of_the_queue_is_never_the_queue(root: Path) -> None:
    seed(root, 1)
    (root / QUEUE).rename(root / ".infra/pending-log/shop/_Bootstrap")
    before = tree(root)
    # With or without STAGE: rename it (it holds a real queue), never "remove it".
    for stage in ("bootstrap", None):
        code, findings, _ = verify(root, stage)
        assert (code, [f.code for f in findings]) == (1, ["CONTEXT-PATH-001"])
        (finding,) = findings
        assert finding.location is not None and finding.location.path == QUEUE
        assert "Rename it" in finding.message and "remove" not in finding.message
    assert tree(root) == before


# --- CRLF, nothing written, the second link (D13; conditions 8, 10) ------------------------


def test_crlf_gets_its_advice_only_at_its_file(root: Path) -> None:
    data = seed(root, 3)
    mutate(root, data, 2, "crlf")
    _, findings, _ = verify(root)
    advised = {f.location.path for f in findings if f.location and "CRLF" in f.message}
    assert advised == {rel(2)}
    assert {f.location.path for f in findings if f.location} == {rel(2), rel(3)}


def _old_temp(root: Path) -> None:
    temp = root / QUEUE / ".00000009.json.infra-tmp-0123456789abcdef"
    temp.write_bytes(b"partial")
    os.utime(temp, (1, 1))


@pytest.mark.parametrize("expected", [0, 1, 2])
def test_verify_writes_and_removes_nothing(root: Path, expected: int) -> None:
    data = seed(root, 3)
    _old_temp(root)
    if expected == 1:
        entry_file(root, 2).write_bytes(b"x" * (64 * 1024 + 1))
    elif expected == 2:
        mutate(root, data, 1, "middle-byte")
    before = tree(root)
    assert verify(root)[0] == verify(root, "bootstrap")[0] == expected
    assert tree(root) == before


def test_a_temporary_file_left_as_a_second_link_is_read(root: Path) -> None:
    data = seed(root, 2)
    hardlink(root / QUEUE / ".00000002.json.infra-tmp-0123456789abcdef", entry_file(root, 2))
    before = tree(root)
    code, findings, result = verify(root, "bootstrap", Anchor(2, entry_hash(data[1])))
    assert (code, findings) == (0, [])
    assert result is not None and result.copies[0].entries == 2
    assert tree(root) == before and entry_file(root, 2).stat().st_nlink == 2
