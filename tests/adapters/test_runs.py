"""``HomeRunStore``: directories of runs for their owner only, on the real file system.

Every test works below ``tmp_path``; none touches the real ``~/.infra``. On POSIX the modes
and the owner, on Windows the protected DACL that ``os.mkdir(path, 0o700)`` sets.
"""

import os
import secrets
import stat
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from fs_links import junction, symlink, tree
from infra.adapters.fs.runs import RUN_DIR, RUN_ID, RUN_WRITE, HomeRunStore
from infra.domain.digests import HEX16
from infra.domain.results import Failed
from infra.domain.run.report import MAX_REPORT_BYTES, REPORT_FILE, RUN_REPORT

WINDOWS = sys.platform == "win32"
posix_only = pytest.mark.skipif(WINDOWS, reason="modes and owners of POSIX")
windows_only = pytest.mark.skipif(not WINDOWS, reason="the DACL of Windows")
DATA = b'{"report":1}\n'
OTHER_ID = "0123456789abcdef"


def where(call: Callable[[], object]) -> tuple[str, str]:
    """The code and the place of the one finding of the ``Failed`` that ``call`` raises;
    always ``error``, with the place in the fixed form ``~/.infra/...``."""
    with pytest.raises(Failed) as raised:
        call()
    [found] = raised.value.findings
    assert found.severity == "error"
    assert found.location is not None and str(found.location.field).startswith("~/.infra")
    return found.code, str(found.location.field)


def code(call: Callable[[], object]) -> str:
    return where(call)[0]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return tmp_path / "home" / ".infra" / "runs"


@pytest.fixture
def store(root: Path) -> HomeRunStore:
    root.parent.parent.mkdir()
    return HomeRunStore(root)


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def _sddl(path: Path, saved: Path) -> str:
    icacls = Path(os.environ["SYSTEMROOT"]) / "System32" / "icacls.exe"
    subprocess.run(  # noqa: S603 (a constant argument list)
        [str(icacls), str(path), "/save", str(saved)], check=True, capture_output=True, timeout=30
    )
    return saved.read_bytes().decode("utf-16-le").splitlines()[1].strip()


# --- create_run --------------------------------------------------------------------------


def test_a_new_run_has_a_new_identifier_and_directory(store: HomeRunStore, root: Path) -> None:
    first, second = store.create_run(), store.create_run()
    assert HEX16.fullmatch(first.run_id) and first.run_id != second.run_id
    assert first.path == root / first.run_id and first.path.is_dir()
    assert sorted(p.name for p in root.iterdir()) == sorted([first.run_id, second.run_id])


@posix_only
@pytest.mark.parametrize("umask", [0o022, 0o277], ids=oct)
def test_the_modes_are_owner_only_whatever_the_umask(
    store: HomeRunStore, root: Path, umask: int
) -> None:
    # 0o277 takes the owner's bits away too, so only the chmod after mkdir gives 0o700.
    old = os.umask(umask)
    try:
        made = store.create_run()
        store.write_report(made.run_id, DATA)
    finally:
        os.umask(old)
    assert (_mode(root.parent), _mode(root), _mode(made.path)) == (0o700, 0o700, 0o700)
    assert _mode(made.path / REPORT_FILE) == 0o600
    owners = {p.lstat().st_uid for p in (root.parent, root, made.path, made.path / REPORT_FILE)}
    assert sys.platform == "win32" or owners == {os.geteuid()}


OWNER_ONLY_DACL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"


@windows_only
def test_the_directories_have_a_protected_dacl_and_the_report_gets_its_entries(
    store: HomeRunStore, root: Path, tmp_path: Path
) -> None:
    made = store.create_run()
    store.write_report(made.run_id, DATA)
    for level in (root.parent, root, made.path):
        assert _sddl(level, tmp_path / "dir.acl") == OWNER_ONLY_DACL
    # Windows computes the file's DACL from the directory: the same three entries, marked
    # inherited (ID) on Windows 11 and unmarked on the CI runner (Server 2025, elevated).
    report = _sddl(made.path / REPORT_FILE, tmp_path / "file.acl")
    aces = report[report.index("(") + 1 : -1].split(")(")
    assert {ace.replace(";ID;", ";;") for ace in aces} == {
        f"A;;FA;;;{who}" for who in ("SY", "BA", "OW")
    } and len(aces) == 3, report


def test_a_taken_identifier_is_one_failed_try(
    store: HomeRunStore, root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store.create_run()
    taken = root / OTHER_ID
    taken.mkdir()
    (taken / "kept").write_bytes(b"x")
    calls: list[int] = []

    def token_hex(size: int) -> str:
        calls.append(size)
        return OTHER_ID

    monkeypatch.setattr(secrets, "token_hex", token_hex)
    assert code(store.create_run) == RUN_WRITE
    assert calls == [8] and (taken / "kept").read_bytes() == b"x"


def _link(link: Path, target: Path, how: str) -> None:
    target.mkdir(parents=True, exist_ok=True)
    if how == "junction":
        junction(link, target)
    else:
        symlink(link, target, directory=True)


@pytest.mark.parametrize("how", ["symlink", "junction"])
@pytest.mark.parametrize("level", ["infra", "runs"])
def test_a_level_that_is_a_link_is_refused(
    store: HomeRunStore, root: Path, tmp_path: Path, level: str, how: str
) -> None:
    link = root.parent if level == "infra" else root
    link.parent.mkdir(parents=True, exist_ok=True)
    _link(link, tmp_path / "elsewhere", how)
    assert code(store.create_run) == RUN_DIR
    assert list((tmp_path / "elsewhere").iterdir()) == []


@posix_only
@pytest.mark.parametrize(
    ("level", "mode"),
    [("infra", 0o777), ("infra", 0o775), ("infra", 0o757), ("runs", 0o755)],  # 0o757: others only
)
def test_an_existing_level_open_to_others_is_refused_unchanged(
    store: HomeRunStore, root: Path, level: str, mode: int
) -> None:
    # Only the level under test is open: for "infra" no runs/ exists to be refused instead.
    for level_path in (root.parent, root) if level == "runs" else (root.parent,):
        level_path.mkdir()
        level_path.chmod(0o700)
    path, shown = (root.parent, "~/.infra") if level == "infra" else (root, "~/.infra/runs")
    path.chmod(mode)
    assert where(store.create_run) == (RUN_DIR, shown)
    assert _mode(path) == mode
    assert (list(root.iterdir()) == []) if level == "runs" else not root.exists()


@posix_only
def test_an_infra_directory_of_another_user_is_refused(
    store: HomeRunStore, root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root.parent.mkdir(mode=0o700)
    monkeypatch.setattr(os, "geteuid", lambda: root.parent.lstat().st_uid + 1)
    assert code(store.create_run) == RUN_DIR
    assert not root.exists()


@pytest.mark.parametrize("home", ["", "relative", "a/.."])
def test_a_home_that_is_not_absolute_touches_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, home: str
) -> None:
    # "a/..": absolute and existing, but a ".." would hide the root of a file system ("/..").
    monkeypatch.chdir(tmp_path)
    (tmp_path / "trap").write_bytes(b"x")
    (tmp_path / "a").mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path / home) if ".." in home else home)
    before = tree(tmp_path)
    store = HomeRunStore()
    assert code(store.create_run) == RUN_WRITE
    assert code(lambda: store.read_report(OTHER_ID)) == RUN_WRITE
    assert tree(tmp_path) == before


# --- write_report and read_report -----------------------------------------------------------


def test_a_report_is_written_once(store: HomeRunStore) -> None:
    made = store.create_run()
    assert store.read_report(made.run_id) is None
    store.write_report(made.run_id, DATA)
    assert code(lambda: store.write_report(made.run_id, b"other")) == RUN_WRITE
    assert store.read_report(made.run_id) == DATA


def test_a_report_that_appears_after_the_check_is_not_replaced(
    store: HomeRunStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    made = store.create_run()
    (made.path / REPORT_FILE).write_bytes(DATA)
    real = os.lstat

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path).name == REPORT_FILE:
            raise FileNotFoundError(path)  # as if the file came between lstat and open
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    assert code(lambda: store.write_report(made.run_id, b"other")) == RUN_WRITE
    monkeypatch.undo()
    assert (made.path / REPORT_FILE).read_bytes() == DATA


def test_no_report_without_the_directory_of_its_run(store: HomeRunStore, tmp_path: Path) -> None:
    assert store.read_report(OTHER_ID) is None  # no ~/.infra yet
    store.create_run()
    before = tree(tmp_path)
    assert code(lambda: store.write_report(OTHER_ID, DATA)) == RUN_WRITE
    assert store.read_report(OTHER_ID) is None
    assert tree(tmp_path) == before


def test_a_dangling_link_in_place_of_the_report_is_not_followed(
    store: HomeRunStore, tmp_path: Path
) -> None:
    made = store.create_run()
    target = tmp_path / "target.json"
    symlink(made.path / REPORT_FILE, target)
    assert code(lambda: store.write_report(made.run_id, DATA)) == RUN_WRITE
    assert not target.exists()


@pytest.mark.parametrize("how", ["symlink", "junction"])
def test_a_run_directory_that_is_a_link_is_refused(
    store: HomeRunStore, root: Path, tmp_path: Path, how: str
) -> None:
    store.create_run()
    elsewhere = tmp_path / "elsewhere"
    _link(root / OTHER_ID, elsewhere, how)
    assert code(lambda: store.write_report(OTHER_ID, DATA)) == RUN_DIR
    assert list(elsewhere.iterdir()) == []
    (elsewhere / REPORT_FILE).write_bytes(DATA)
    assert code(lambda: store.read_report(OTHER_ID)) == RUN_DIR


@pytest.mark.parametrize("how", ["symlink", "junction"])
@pytest.mark.parametrize("level", ["infra", "runs"])
def test_a_level_made_a_link_after_the_run_began_is_refused(
    store: HomeRunStore, root: Path, level: str, how: str
) -> None:
    made = store.create_run()
    link, shown = (root.parent, "~/.infra") if level == "infra" else (root, "~/.infra/runs")
    moved = link.with_name(link.name + "-moved")
    link.rename(moved)
    _link(link, moved, how)
    assert where(lambda: store.write_report(made.run_id, DATA)) == (RUN_DIR, shown)
    assert where(lambda: store.read_report(made.run_id)) == (RUN_DIR, shown)
    assert list((moved / "runs" if level == "infra" else moved).glob("*/*")) == []


@posix_only
@pytest.mark.parametrize("level", ["runs", "run"])
def test_a_run_directory_open_to_others_is_refused_unchanged(
    store: HomeRunStore, root: Path, level: str
) -> None:
    # "runs": runs/ itself opened after the run began, one level above the run's directory.
    made = store.create_run()
    run_shown = f"~/.infra/runs/{made.run_id}"
    path, shown = (root, "~/.infra/runs") if level == "runs" else (made.path, run_shown)
    path.chmod(0o755)
    assert where(lambda: store.write_report(made.run_id, DATA)) == (RUN_DIR, shown)
    assert where(lambda: store.read_report(made.run_id)) == (RUN_DIR, shown)
    assert _mode(path) == 0o755 and list(made.path.iterdir()) == []


def test_a_report_swapped_between_the_check_and_the_open_is_refused(
    store: HomeRunStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    made = store.create_run()
    store.write_report(made.run_id, DATA)
    other = tmp_path / "other.json"
    other.write_bytes(DATA)
    real = os.lstat

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        swapped = Path(path).name == REPORT_FILE  # as if lstat saw another file than open
        return real(other if swapped else path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    assert code(lambda: store.read_report(made.run_id)) == RUN_REPORT


def _report_in_place(store: HomeRunStore, make: Callable[[Path], object]) -> str:
    made = store.create_run()
    make(made.path / REPORT_FILE)
    return made.run_id


def _fifo(path: Path) -> None:
    os.mkfifo(path)  # type: ignore[attr-defined,unused-ignore]


@pytest.mark.parametrize(
    "make",
    [
        pytest.param(lambda p: p.mkdir(), id="directory"),
        pytest.param(lambda p: symlink(p, p.parent.parent / "x"), id="link"),
        pytest.param(lambda p: p.write_bytes(b" " * (MAX_REPORT_BYTES + 1)), id="too large"),
        pytest.param(_fifo, id="fifo", marks=posix_only),
    ],
)
def test_a_report_that_is_not_a_small_regular_file_is_refused(
    store: HomeRunStore, make: Callable[[Path], object]
) -> None:
    run_id = _report_in_place(store, make)
    done = threading.Event()
    found: list[str] = []

    def read() -> None:
        found.append(code(lambda: store.read_report(run_id)))
        done.set()

    threading.Thread(target=read, daemon=True).start()
    assert done.wait(10), "reading the report hung"
    assert found == [RUN_REPORT]


@posix_only
@pytest.mark.skipif(sys.platform != "win32" and os.geteuid() == 0, reason="root reads all")
def test_a_report_without_the_right_to_read_it_is_refused(store: HomeRunStore, root: Path) -> None:
    run_id = _report_in_place(store, lambda p: p.write_bytes(DATA))
    assert store.read_report(run_id) == DATA
    (root / run_id / REPORT_FILE).chmod(0)
    assert code(lambda: store.read_report(run_id)) == RUN_REPORT


# --- run_id ------------------------------------------------------------------------------

BAD_IDS: list[Any] = [
    "..",
    "../x",
    "a\\b",
    "CON",
    "3F9A0C1D2E4B5A69",
    "3f9a0c1d2e4b5a6",
    "3f9a0c1d2e4b5a690",
    "3f9a0c1d2e4b5a69\n",
    "3f9a0c1d2e4b5a6٩",  # an Arabic-Indic digit
    16,
    None,
    b"3f9a0c1d2e4b5a69",
]


@pytest.mark.parametrize("run_id", BAD_IDS, ids=repr)
def test_a_bad_run_id_is_refused_before_any_path(
    store: HomeRunStore, root: Path, monkeypatch: pytest.MonkeyPatch, run_id: Any
) -> None:
    trap = root.parent / "x" / REPORT_FILE
    trap.parent.mkdir(parents=True)
    trap.write_bytes(DATA)
    calls: list[str] = []
    for name in ("lstat", "open", "mkdir", "stat"):
        real = getattr(os, name)

        def probe(*args: Any, _real: Any = real, _name: str = name, **kwargs: Any) -> Any:
            calls.append(_name)
            return _real(*args, **kwargs)

        monkeypatch.setattr(os, name, probe)
    assert code(lambda: store.read_report(run_id)) == RUN_ID
    assert code(lambda: store.write_report(run_id, DATA)) == RUN_ID
    monkeypatch.undo()
    assert calls == [] and trap.read_bytes() == DATA
    assert sorted(p.name for p in root.parent.iterdir()) == ["x"]
