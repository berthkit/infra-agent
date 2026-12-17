"""The decision log queue in the client repository (plan Z1.11.7d, D1-D5, D12; acceptance
"a failed write to the queue gives exit code 1"; conditions 1, 2, 4, 6, 7).

Failures of the file system are injected with ``monkeypatch`` (the pattern of
``test_repo_files.py``); nothing here needs links except the tests of links, which use
``fs_links`` and fail instead of skipping in CI.
"""

import errno
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from fs_links import hardlink, junction, symlink, tree
from infra.adapters.fs import decision_queue, repo_files
from infra.adapters.fs.decision_queue import LOG_FILE, LocalDecisionQueue
from infra.adapters.fs.paths import PATH_CODE, RepoRoot
from infra.app.decision_log import LOG_WRITE, Independent, Recorded, append_entry, record_then
from infra.cli.exit_codes import exit_code_for
from infra.domain.log.codec import GUARD_LOG, MAX_ENTRY_BYTES
from infra.domain.log.entry import EntryDraft
from infra.domain.log.keys import ChainRef
from infra.domain.results import Blocked, Failed, Location
from infra.ports.decision_log import CreateOutcome, DecisionQueue
from log_fakes import BOOT, PROD, approval, chain_bytes, entry_bytes, transition
from log_port_contract import CONTRACT, CONTRACT_IDS, Harness

QUEUE = ".infra/pending-log/shop/_bootstrap"
LEVELS = [".infra", ".infra/pending-log", ".infra/pending-log/shop", QUEUE]
TEMP_1 = ".00000001.json.infra-tmp-0123456789abcdef"


@pytest.fixture
def root(tmp_path: Path) -> RepoRoot:
    repo = tmp_path / "repo"
    repo.mkdir()
    return RepoRoot.resolve(repo)


def queue(root: RepoRoot) -> LocalDecisionQueue:
    return LocalDecisionQueue(root, "acme", "shop")


def boot(op: int) -> EntryDraft:
    return transition(BOOT, from_="planned", to="package-ready", op=op)


def chain(count: int) -> list[bytes]:
    return chain_bytes([approval(BOOT, op=n, spec=f"{n:064x}") for n in range(count)], queued=True)


def seed(root: RepoRoot, count: int) -> list[bytes]:
    data = chain(count)
    directory = root.path / QUEUE
    directory.mkdir(parents=True, exist_ok=True)
    for seq, entry in enumerate(data, start=1):
        (directory / f"{seq:08d}.json").write_bytes(entry)
    return data


def entry_path(root: RepoRoot, seq: int) -> Path:
    return root.path / QUEUE / f"{seq:08d}.json"


def codes(error: Failed | Blocked) -> list[str]:
    return [finding.code for finding in error.findings]


def nothing_at(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError, NotADirectoryError:  # POSIX: ENOTDIR below a regular file
        return True
    return False


def temp_files(root: RepoRoot) -> list[str]:
    return sorted(p.name for p in (root.path / QUEUE).iterdir() if ".infra-tmp-" in p.name)


def test_the_queue_is_a_port(root: RepoRoot) -> None:
    log: DecisionQueue = queue(root)
    assert log.local_queue


def test_the_reader_gets_the_bytes_on_disk(root: RepoRoot) -> None:
    every_byte = bytes(range(256)) + b"\xef\xbb\xbf\r\n"
    (root.path / QUEUE).mkdir(parents=True)
    entry_path(root, 1).write_bytes(every_byte)
    assert queue(root).read(BOOT, 1) == every_byte


def test_writes_create_the_directories_and_exact_bytes(root: RepoRoot) -> None:
    first = append_entry(queue(root), boot(1), Independent())
    second = append_entry(queue(root), approval(BOOT, op=2), Independent())
    assert (first.seq, second.seq) == (1, 2)
    assert entry_path(root, 1).read_bytes() == first.data
    assert entry_path(root, 2).read_bytes() == second.data
    assert b'"queued":true' in first.data
    assert temp_files(root) == []
    assert sorted(tree(root.path)) == [*LEVELS, f"{QUEUE}/00000001.json", f"{QUEUE}/00000002.json"]


def test_an_empty_queue_has_no_directories_and_creates_none(root: RepoRoot) -> None:
    log = queue(root)
    assert log.list_chain(BOOT).entries == log.list_project().entries == ()
    assert log.read(BOOT, 1) is None
    (root.path / QUEUE).mkdir(parents=True)
    assert log.list_project().entries == () and log.list_project().foreign == ()
    assert log.read(BOOT, 1) is None
    assert tree(root.path) == dict.fromkeys(LEVELS, "dir")


def test_another_chain_or_project_is_a_bug_of_the_caller(root: RepoRoot) -> None:
    log = queue(root)
    for other in (PROD, ChainRef("acme", "other", None, "bootstrap")):
        for call in (
            log.list_chain,
            lambda c: log.read(c, 1),
            lambda c: log.create(c, 1, b"x"),
            lambda c: log.remove(c, 1, b"x"),
        ):
            with pytest.raises(ValueError, match=r"another project|only the chain"):
                call(other)
    assert tree(root.path) == {}


def test_a_read_above_the_limit_fails(root: RepoRoot) -> None:
    (root.path / QUEUE).mkdir(parents=True)
    entry_path(root, 1).write_bytes(b"x" * (MAX_ENTRY_BYTES + 1))
    with pytest.raises(Failed) as raised:
        queue(root).read(BOOT, 1)
    assert codes(raised.value) == [LOG_FILE]


# --- acceptance: a failed write to the queue gives exit code 1 -----------------------------


def _deny_temp_open(monkeypatch: pytest.MonkeyPatch) -> None:
    real = Path.open

    def opening(self: Path, *args: Any, **kwargs: Any) -> Any:
        if ".infra-tmp-" in self.name:
            raise PermissionError(errno.EACCES, "denied")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", opening)


def _link_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def link(*_args: Any, **_kwargs: Any) -> None:
        raise OSError(errno.EIO, "input/output error")

    monkeypatch.setattr(os, "link", link)


def _file_at_project_dir(root: RepoRoot) -> None:
    (root.path / ".infra/pending-log").mkdir(parents=True)
    (root.path / ".infra/pending-log/shop").write_bytes(b"not a directory\n")


@pytest.mark.parametrize(
    "fault",
    ["file-where-a-directory-goes", "temporary-file", "link"],
)
def test_eval_scenario_c_failed_write_to_the_queue_gives_exit_code_1(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    if fault == "file-where-a-directory-goes":
        _file_at_project_dir(root)
    else:
        seed(root, 1)
        if fault == "temporary-file":
            _deny_temp_open(monkeypatch)
        else:
            _link_error(monkeypatch)
    before = tree(root.path)
    called: list[Recorded] = []
    with pytest.raises(Failed) as raised:
        record_then(queue(root), approval(BOOT, op=9), Independent(), called.append)
    assert codes(raised.value) == [LOG_WRITE, LOG_FILE]
    assert exit_code_for(raised.value.findings) == 1
    assert called == []
    assert tree(root.path) == before
    assert nothing_at(entry_path(root, 2))


@pytest.mark.parametrize("level", LEVELS)
def test_a_file_where_the_queue_needs_a_directory(root: RepoRoot, level: str) -> None:
    # Condition 1: the same code on every system, for listing, reading and writing.
    path = root.path / level
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x")
    log = queue(root)
    calls: list[Callable[[], object]] = [
        lambda: log.list_chain(BOOT),
        log.list_project,
        lambda: log.read(BOOT, 1),
        lambda: log.create(BOOT, 1, b"x"),
    ]
    for call in calls:
        with pytest.raises(Failed) as raised:
            call()
        assert codes(raised.value) == [LOG_FILE]
        (finding,) = raised.value.findings
        assert finding.location is not None and finding.location.path == level
    assert path.read_bytes() == b"x"


@pytest.mark.parametrize("level", LEVELS)
def test_another_letter_case_of_a_level_is_never_the_queue(root: RepoRoot, level: str) -> None:
    # Decision of 2026-12-02: the same on every system, with or without letter case.
    seed(root, 1)
    path = root.path / level
    spelled = path.with_name(path.name.upper())
    path.rename(spelled)
    log = queue(root)
    for call in (lambda: log.list_chain(BOOT), log.list_project, lambda: log.read(BOOT, 1)):
        with pytest.raises(Failed) as raised:
            call()
        assert codes(raised.value) == ["CONTEXT-PATH-001"]
        assert raised.value.findings[0].location == Location(path=level)
    with pytest.raises(Failed) as raised:
        append_entry(log, approval(BOOT, op=9), Independent())
    assert codes(raised.value) == [LOG_WRITE, "CONTEXT-PATH-001"]
    assert sorted(p.name for p in spelled.parent.iterdir()) == [spelled.name]


@pytest.mark.parametrize("kind", ["symlink", "junction"])
def test_a_link_on_the_way_is_a_path_error(root: RepoRoot, tmp_path: Path, kind: str) -> None:
    elsewhere = tmp_path / "elsewhere"
    (elsewhere / "shop/_bootstrap").mkdir(parents=True)
    (root.path / ".infra").mkdir()
    if kind == "symlink":
        symlink(root.path / ".infra/pending-log", elsewhere, directory=True)
    else:
        junction(root.path / ".infra/pending-log", elsewhere)
    log = queue(root)
    calls: list[Callable[[], object]] = [
        lambda: log.list_chain(BOOT),
        log.list_project,
        lambda: log.read(BOOT, 1),
    ]
    for call in calls:
        with pytest.raises(Failed) as raised:
            call()
        assert codes(raised.value) == [PATH_CODE]
    with pytest.raises(Failed) as raised:
        append_entry(log, boot(1), Independent())
    assert codes(raised.value) == [LOG_WRITE, PATH_CODE]
    assert list((elsewhere / "shop/_bootstrap").iterdir()) == []


# --- the outcome of create (D3; condition 6) ------------------------------------------------


def _fail_fsync(call: int, *, truncate: bool = False) -> Callable[[int], None]:
    count = 0
    real = os.fsync

    def fsync(fd: int) -> None:
        nonlocal count
        count += 1
        if count == call:
            if truncate:
                os.ftruncate(fd, 5)  # a partial file
            raise OSError(errno.ENOSPC, "no space")
        real(fd)

    return fsync


def test_a_write_error_of_the_temporary_file_is_failed(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(root, 1)
    monkeypatch.setattr(os, "fsync", _fail_fsync(1))
    with pytest.raises(Failed) as raised:
        queue(root).create(BOOT, 2, b"x\n")
    assert codes(raised.value) == [LOG_FILE]
    assert nothing_at(entry_path(root, 2)) and temp_files(root) == []


def test_an_existing_name_is_exists_without_a_change(root: RepoRoot) -> None:
    (first,) = seed(root, 1)
    assert queue(root).create(BOOT, 1, b"other\n") is CreateOutcome.EXISTS
    assert entry_path(root, 1).read_bytes() == first
    assert temp_files(root) == []


def test_an_error_after_the_link_is_unknown(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(root, 1)

    def check(*_args: Any) -> None:
        raise OSError(errno.EIO, "lost")

    monkeypatch.setattr(repo_files, "_check_linked", check)
    assert queue(root).create(BOOT, 2, b"x\n") is CreateOutcome.UNKNOWN
    assert entry_path(root, 2).read_bytes() == b"x\n"  # the name is this write's


def test_an_unknown_outcome_is_settled_by_reading(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(root, 1)
    monkeypatch.setattr(repo_files, "_check_linked", _raise_once(OSError(errno.EIO, "lost")))
    recorded = append_entry(queue(root), approval(BOOT, op=9), Independent())
    assert recorded.seq == 2 and entry_path(root, 2).read_bytes() == recorded.data


def _raise_once(exc: Exception) -> Callable[..., None]:
    raised = False

    def check(*_args: Any) -> None:
        nonlocal raised
        if not raised:
            raised = True
            raise exc

    return check


def _no_hard_links(monkeypatch: pytest.MonkeyPatch) -> None:
    def link(*_args: Any, **_kwargs: Any) -> None:
        raise OSError(errno.EPERM, "no hard links here")

    monkeypatch.setattr(os, "link", link)


def test_the_fallback_writes_without_hard_links(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_hard_links(monkeypatch)
    recorded = append_entry(queue(root), boot(1), Independent())
    assert entry_path(root, 1).read_bytes() == recorded.data
    assert temp_files(root) == []


def test_a_fallback_error_with_the_partial_file_removed_is_failed(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(root, 1)
    _no_hard_links(monkeypatch)
    monkeypatch.setattr(os, "fsync", _fail_fsync(2, truncate=True))  # 1: temporary file
    with pytest.raises(Failed) as raised:
        queue(root).create(BOOT, 2, b"x" * 20 + b"\n")
    assert codes(raised.value) == [LOG_FILE]
    assert nothing_at(entry_path(root, 2)) and temp_files(root) == []


def test_a_partial_file_left_by_the_fallback_is_unknown_then_blocks(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed(root, 1)
    _no_hard_links(monkeypatch)
    monkeypatch.setattr(os, "fsync", _fail_fsync(2, truncate=True))
    real_unlink = Path.unlink

    def unlink(self: Path, *args: Any, **kwargs: Any) -> None:
        if self.name == "00000002.json":
            raise PermissionError(errno.EACCES, "in use")
        real_unlink(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", unlink)
    log = queue(root)
    with pytest.raises(Blocked) as raised:
        append_entry(log, approval(BOOT, op=9), Independent())
    assert codes(raised.value) == [GUARD_LOG]
    assert len(entry_path(root, 2).read_bytes()) == 5  # the partial file, kept for a human


def test_a_race_for_the_same_number_goes_to_the_next(root: RepoRoot) -> None:
    (first,) = seed(root, 1)
    other = entry_bytes(approval(BOOT, op=7), 2, first, queued=True)

    class Racing(LocalDecisionQueue):
        def create(self, chain: ChainRef, seq: int, data: bytes) -> CreateOutcome:
            if seq == 2 and nothing_at(entry_path(root, 2)):
                assert queue(root).create(chain, seq, other) is CreateOutcome.CREATED
            return super().create(chain, seq, data)

    recorded = append_entry(Racing(root, "acme", "shop"), approval(BOOT, op=9), Independent())
    assert recorded.seq == 3
    assert entry_path(root, 2).read_bytes() == other


def test_a_link_at_the_target_name_fails_and_stays(root: RepoRoot, tmp_path: Path) -> None:
    # Condition 6: a link that appears after the listing is never written through.
    seed(root, 1)
    target = tmp_path / "outside.json"
    target.write_bytes(b"outside\n")

    class Linking(LocalDecisionQueue):
        def create(self, chain: ChainRef, seq: int, data: bytes) -> CreateOutcome:
            symlink(entry_path(root, seq), target)
            return super().create(chain, seq, data)

    with pytest.raises(Failed) as raised:
        append_entry(Linking(root, "acme", "shop"), approval(BOOT, op=9), Independent())
    assert codes(raised.value) == [LOG_WRITE, PATH_CODE]
    assert entry_path(root, 2).is_symlink() and target.read_bytes() == b"outside\n"


# --- temporary files (D4; condition 2) -------------------------------------------------------


def _age(path: Path, seconds: float) -> None:
    then = time.time() - seconds
    os.utime(path, (then, then))


def test_temporary_files_are_skipped_and_only_old_ones_removed_before_a_create(
    root: RepoRoot,
) -> None:
    seed(root, 1)
    young = root.path / QUEUE / ".00000002.json.infra-tmp-0000000000000001"
    old = root.path / QUEUE / ".00000002.json.infra-tmp-0000000000000002"
    young.write_bytes(b"partial")
    old.write_bytes(b"partial")
    _age(old, repo_files.STALE_AFTER_SECONDS + 60)
    log = queue(root)
    assert [item.seq for item in log.list_chain(BOOT).entries] == [1]
    assert log.list_project().foreign == ()
    assert young.exists() and old.exists()  # reading removes nothing
    append_entry(log, approval(BOOT, op=9), Independent())
    assert young.exists() and not old.exists()


def _keep_the_temporary_file(monkeypatch: pytest.MonkeyPatch) -> None:
    real = Path.unlink

    def unlink(self: Path, *args: Any, **kwargs: Any) -> None:
        if ".infra-tmp-" in self.name:
            raise PermissionError(errno.EACCES, "held by an antivirus")
        real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", unlink)


@pytest.mark.parametrize("age", [0, repo_files.STALE_AFTER_SECONDS + 60], ids=["young", "old"])
def test_a_temporary_file_left_as_a_second_link(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch, age: int
) -> None:
    # Condition 2, variant (a); condition 10: reading accepts the second link.
    with monkeypatch.context() as patch:
        _keep_the_temporary_file(patch)
        first = append_entry(queue(root), boot(1), Independent())
    (left,) = temp_files(root)
    left_path = root.path / QUEUE / left
    _age(left_path, age)
    assert left_path.stat().st_nlink == 2
    log = queue(root)
    assert [item.seq for item in log.list_chain(BOOT).entries] == [1]
    assert log.list_project().foreign == ()
    assert log.read(BOOT, 1) == first.data
    assert temp_files(root) == [left]  # reading removes nothing
    append_entry(log, approval(BOOT, op=9), Independent())
    assert temp_files(root) == []
    assert entry_path(root, 1).read_bytes() == first.data
    assert entry_path(root, 1).stat().st_nlink == 1


def test_a_temporary_file_linked_to_something_else_is_never_removed(root: RepoRoot) -> None:
    seed(root, 1)
    other = root.path / "other"
    other.write_bytes(b"x")
    temp = root.path / QUEUE / TEMP_1
    hardlink(temp, other)
    _age(temp, repo_files.STALE_AFTER_SECONDS + 60)
    log = queue(root)
    append_entry(log, approval(BOOT, op=9), Independent())
    assert temp.exists() and other.read_bytes() == b"x"


def test_a_hard_link_of_an_entry_to_another_file_is_a_path_error(root: RepoRoot) -> None:
    seed(root, 1)
    hardlink(root.path / "copy", entry_path(root, 1))
    with pytest.raises(Failed) as raised:
        queue(root).read(BOOT, 1)
    assert codes(raised.value) == [PATH_CODE]


# --- foreign names (D4; conditions 4, 7) -----------------------------------------------------


def _plant(directory: Path, name: str, kind: str, tmp_path: Path) -> None:
    path = directory / name
    if kind == "file":
        path.write_bytes(b"x")
    elif kind == "dir":
        path.mkdir()
    else:
        (tmp_path / "target").write_bytes(b"x")
        symlink(path, tmp_path / "target")


FOREIGN = [
    (".DS_Store", "file"),
    ("Thumbs.db", "file"),
    ("sub", "dir"),
    ("1.json", "file"),
    ("00000001.JSON", "file"),
    ("00000000.json", "file"),
    ("000000001.json", "file"),
    ("0000001.json", "file"),
    ("00000002.json", "dir"),
    (".00000002.json.infra-tmp-0123456789abcdef", "dir"),
    (".00000002.json.infra-tmp-0123456789abcdee", "link"),
    ("00000002.json", "link"),
]


@pytest.mark.parametrize(("name", "kind"), FOREIGN, ids=[f"{n}-{k}" for n, k in FOREIGN])
def test_a_foreign_name_blocks_the_write_and_stays(
    root: RepoRoot, tmp_path: Path, name: str, kind: str
) -> None:
    seed(root, 1)
    if name == "00000001.JSON" and (root.path / QUEUE / name).exists():
        entry_path(root, 1).unlink()  # a file system without letter case: the entry is the name
    _plant(root.path / QUEUE, name, kind, tmp_path)
    if kind != "link":
        _age(root.path / QUEUE / name, repo_files.STALE_AFTER_SECONDS + 60)
    log = queue(root)
    assert log.list_chain(BOOT).foreign == (f"_bootstrap/{name}",)
    before = tree(root.path)
    with pytest.raises(Blocked) as raised:
        append_entry(log, approval(BOOT, op=9), Independent())
    assert codes(raised.value) == [GUARD_LOG]
    assert tree(root.path) == before


def test_the_scope_of_foreign_names(root: RepoRoot) -> None:
    # Condition 4: the chain sees its own directory, the project sees the whole queue.
    seed(root, 1)
    (root.path / ".infra/pending-log/shop/prod").mkdir()
    (root.path / ".infra/pending-log/shop/notes.txt").write_bytes(b"x")
    log = queue(root)
    assert log.list_chain(BOOT).foreign == ()
    assert log.list_project().foreign == ("notes.txt", "prod")
    assert [item.seq for item in log.list_project().entries] == [1]
    assert append_entry(log, approval(BOOT, op=9), Independent()).seq == 2


def test_too_many_names_fail(root: RepoRoot, monkeypatch: pytest.MonkeyPatch) -> None:
    seed(root, 3)
    monkeypatch.setattr(decision_queue, "MAX_QUEUE_NAMES", 2)
    with pytest.raises(Failed) as raised:
        queue(root).list_chain(BOOT)
    assert codes(raised.value) == [LOG_FILE]


def test_an_unlistable_directory_fails(root: RepoRoot, monkeypatch: pytest.MonkeyPatch) -> None:
    seed(root, 1)

    def scandir(*_args: Any) -> Any:
        raise PermissionError(errno.EACCES, "denied")

    monkeypatch.setattr(os, "scandir", scandir)
    with pytest.raises(Failed) as raised:
        queue(root).list_project()
    assert codes(raised.value) == [LOG_FILE]
    assert "PermissionError" in raised.value.findings[0].message


def test_foreign_names_are_sanitized(root: RepoRoot) -> None:
    if os.name == "nt":
        pytest.skip("Windows file names cannot hold control characters")
    seed(root, 1)
    (root.path / QUEUE / "bad\x1bname").write_bytes(b"x")
    assert queue(root).list_chain(BOOT).foreign == ("_bootstrap/bad\\u001bname",)


# --- removing a copy that is in the log bucket (plan Z1.11.7f, D5; condition 4, R5) ------------

TEMP_2 = ".00000002.json.infra-tmp-0123456789abcdef"


def _kept(root: RepoRoot, seq: int, data: bytes) -> str:
    """``remove`` fails with ``LOG-FILE-001`` at the file and changes nothing; the message."""
    before = tree(root.path)
    with pytest.raises(Failed) as raised:
        queue(root).remove(BOOT, seq, data)
    (finding,) = raised.value.findings
    assert (finding.code, finding.severity) == (LOG_FILE, "error")
    assert finding.location == Location(path=f"{QUEUE}/{seq:08d}.json")
    assert "run the command again" in finding.message
    assert tree(root.path) == before
    return finding.message


def test_remove_takes_the_entry_and_nothing_else(root: RepoRoot) -> None:
    data = seed(root, 2)
    (root.path / QUEUE / ".DS_Store").write_bytes(b"x")
    (root.path / QUEUE / "00000003.json").mkdir()
    (root.path / QUEUE / TEMP_1).write_bytes(b"partial")  # a write may still be using it
    before = tree(root.path)
    queue(root).remove(BOOT, 2, data[1])
    del before[f"{QUEUE}/00000002.json"]
    assert tree(root.path) == before
    queue(root).remove(BOOT, 2, data[1])  # no file: done already
    queue(root).remove(BOOT, 1, data[0])
    assert entry_path(root, 3).is_dir() and (root.path / QUEUE / TEMP_1).exists()


def test_remove_without_a_queue_is_done(root: RepoRoot) -> None:
    queue(root).remove(BOOT, 1, b"x\n")
    assert tree(root.path) == {}


def test_remove_keeps_a_file_with_other_bytes(root: RepoRoot) -> None:
    data = seed(root, 1)
    entry_path(root, 1).write_bytes(data[0][:-1] + b"\r\n")
    assert "other bytes" in _kept(root, 1, data[0])


def test_remove_takes_the_tools_temporary_file_of_the_entry_first(root: RepoRoot) -> None:
    # FP4: a write interrupted after ``link`` left a second link; ``create`` no longer runs on
    # a queue that is being sent, so nothing else would remove it.
    data = seed(root, 2)
    hardlink(root.path / QUEUE / TEMP_2, entry_path(root, 2))
    hardlink(root.path / QUEUE / TEMP_1, entry_path(root, 1))
    queue(root).remove(BOOT, 2, data[1])
    assert temp_files(root) == [TEMP_1]
    assert nothing_at(entry_path(root, 2)) and entry_path(root, 1).read_bytes() == data[0]


@pytest.mark.parametrize("name", ["copy", TEMP_2], ids=["outside", "temporary-file-of-another"])
def test_remove_keeps_a_file_with_another_link(root: RepoRoot, name: str) -> None:
    data = seed(root, 1)
    hardlink(root.path / QUEUE / name, entry_path(root, 1))
    assert "another hard link" in _kept(root, 1, data[0])


@pytest.mark.parametrize("kind", ["link", "dir"])
def test_remove_keeps_a_name_that_is_no_regular_file(
    root: RepoRoot, tmp_path: Path, kind: str
) -> None:
    (root.path / QUEUE).mkdir(parents=True)
    _plant(root.path / QUEUE, "00000001.json", kind, tmp_path)
    assert "not a regular file" in _kept(root, 1, b"x")


@pytest.mark.parametrize("twin", [False, True])
def test_remove_reports_an_error_of_the_file_system(
    root: RepoRoot, monkeypatch: pytest.MonkeyPatch, twin: bool
) -> None:
    data = seed(root, 1)
    if twin:
        hardlink(root.path / QUEUE / TEMP_1, entry_path(root, 1))

    def unlink(self: Path, *_args: Any, **_kwargs: Any) -> None:
        raise PermissionError(errno.EACCES, "in use")

    monkeypatch.setattr(Path, "unlink", unlink)
    assert "PermissionError" in _kept(root, 1, data[0])


@pytest.mark.skipif(os.name != "nt", reason="POSIX removes a read-only or an open file")
@pytest.mark.parametrize("state", ["read-only", "open"])
def test_remove_keeps_a_file_that_windows_holds(root: RepoRoot, state: str) -> None:
    data = seed(root, 1)
    path = entry_path(root, 1)
    if state == "open":
        with path.open("rb"):
            assert "PermissionError" in _kept(root, 1, data[0])
        return
    path.chmod(0o444)
    try:
        assert "PermissionError" in _kept(root, 1, data[0])
        assert not path.stat().st_mode & 0o200  # the attribute is the user's
    finally:
        path.chmod(0o644)


def test_remove_keeps_a_file_replaced_after_its_bytes_were_compared(root: RepoRoot) -> None:
    (data,) = seed(root, 1)

    class Replaced(LocalDecisionQueue):
        def read(self, chain: ChainRef, seq: int) -> bytes | None:
            found = super().read(chain, seq)
            entry_path(root, 1).write_bytes(b"edited by hand\n")
            return found

    with pytest.raises(Failed) as raised:
        Replaced(root, "acme", "shop").remove(BOOT, 1, data)
    assert codes(raised.value) == [LOG_FILE]
    assert entry_path(root, 1).read_bytes() == b"edited by hand\n"


# --- the contract of the port (D14; condition 4) ---------------------------------------------


def _harness(root: RepoRoot) -> Harness:
    def plant(rel: str, data: bytes) -> None:
        path = root.path / ".infra/pending-log/shop" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    return Harness(
        log=queue(root),
        plant=plant,
        shown=lambda rel: rel,
        chains=(BOOT,),
        unsupported=(PROD, ChainRef("acme", "shop", "dev", "bootstrap-dev")),
        local_queue=True,
    )


@pytest.mark.parametrize("check", CONTRACT, ids=CONTRACT_IDS)
def test_the_queue_keeps_the_contract(root: RepoRoot, check: Callable[[Harness], None]) -> None:
    check(_harness(root))
