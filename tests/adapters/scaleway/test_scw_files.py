"""The user's Scaleway configuration file on disk (plan Z1.2.5k, K2, K9; W-P9, W-K7, FK4)."""

import os
import sys
import threading
from pathlib import Path

import pytest

from fs_links import symlink
from infra.adapters.scaleway import files
from infra.adapters.scaleway.files import GO_NOT_EXIST, MAX_PATH, ScwConfigReader
from infra.domain.results import Finding

WINDOWS = sys.platform == "win32"


def read(path: Path | str, seconds: float = 5.0) -> bytes | Finding | None:
    """The read in a thread: a read that waits (a pipe without a writer) fails the test."""
    result: list[bytes | Finding | None] = []
    reader = ScwConfigReader(WINDOWS)
    worker = threading.Thread(target=lambda: result.append(reader.read_config(str(path))))
    worker.daemon = True
    worker.start()
    worker.join(seconds)
    assert not worker.is_alive(), "the read waited"
    return result[0]


def unreadable(result: bytes | Finding | None) -> None:
    assert isinstance(result, Finding), result
    assert (result.code, result.severity) == ("GUARD-PROFILE-001", "error")
    assert result.location is not None
    assert result.location.field == "scw-config"


def test_a_regular_file_and_a_missing_one(tmp_path: Path) -> None:
    config = tmp_path / "config.yaml"
    config.write_bytes(b"access_key: x\n")
    assert read(config) == b"access_key: x\n"
    assert read(tmp_path / "config.yml") is None
    assert read(tmp_path / "missing" / "config.yaml") is None


def test_a_file_over_1_mib(tmp_path: Path) -> None:
    big = tmp_path / "config.yaml"
    big.write_bytes(b"#" * ((1 << 20) + 1))
    result = read(big)
    assert isinstance(result, Finding)
    assert (result.code, result.severity) == ("GUARD-PROFILE-005", "blocked")
    big.write_bytes(b"#" * (1 << 20))
    assert read(big) == b"#" * (1 << 20)


def test_a_directory_is_not_a_file(tmp_path: Path) -> None:
    unreadable(read(tmp_path))


def test_links_are_followed_as_the_sdk_follows_them(tmp_path: Path) -> None:
    target = tmp_path / "real.yaml"
    target.write_bytes(b"x: 1\n")
    symlink(tmp_path / "config.yaml", target)
    assert read(tmp_path / "config.yaml") == b"x: 1\n"
    # W-P9: a dangling link is no file, as os.IsNotExist after os.Stat.
    symlink(tmp_path / "dangling.yaml", tmp_path / "nowhere.yaml")
    assert read(tmp_path / "dangling.yaml") is None
    (tmp_path / "dir").mkdir()
    symlink(tmp_path / "dir-link.yaml", tmp_path / "dir", directory=True)
    unreadable(read(tmp_path / "dir-link.yaml"))


@pytest.mark.skipif(WINDOWS, reason="named pipes from mkfifo exist only on POSIX")
def test_a_named_pipe_without_a_writer_does_not_wait(tmp_path: Path) -> None:
    fifo = tmp_path / "config.yaml"
    if sys.platform != "win32":
        os.mkfifo(fifo)
    unreadable(read(fifo))


@pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0, reason="POSIX permissions, which root ignores"
)
def test_a_file_without_read_permission(tmp_path: Path) -> None:
    config = tmp_path / "config.yaml"
    config.write_bytes(b"x: 1\n")
    config.chmod(0)
    try:
        unreadable(read(config))
    finally:
        config.chmod(0o600)


@pytest.mark.parametrize("path", ["config\x00.yaml", "config\udc80.yaml"], ids=["nul", "surrogate"])
def test_a_path_the_system_does_not_take_is_never_an_exception(tmp_path: Path, path: str) -> None:
    # FK4: ValueError (NUL; a lone surrogate on POSIX) or no file (a lone surrogate on Windows).
    result = read(str(tmp_path) + os.sep + path)
    assert result is None or (isinstance(result, Finding) and result.code == "GUARD-PROFILE-001")
    if "\x00" in path:
        unreadable(result)


def test_a_path_over_the_windows_limit_is_unreadable_there(tmp_path: Path) -> None:
    # W-K7: never a silent read of config.yml next to a config.yaml Python cannot open.
    long = "C:\\" + "d" * (MAX_PATH - len("C:\\") - len("\\config.yaml")) + "\\config.yaml"
    assert len(long) == MAX_PATH
    unreadable(ScwConfigReader(windows=True).read_config(long))
    # The limit counts UTF-16 units, as Windows does: a character outside the BMP is two.
    wide = "C:\\" + "\U0001f600" + long[5:]
    assert (len(wide), files._utf16_units(wide)) == (MAX_PATH - 1, MAX_PATH)
    unreadable(ScwConfigReader(windows=True).read_config(wide))


class _Stat:
    def __init__(self, winerror: int) -> None:
        self.winerror = winerror

    def __call__(self, *args: object, **kwargs: object) -> os.stat_result:
        error = FileNotFoundError(2, "not found")
        error.winerror = self.winerror  # type: ignore[attr-defined, unused-ignore]
        raise error


@pytest.mark.parametrize("winerror", [2, 3, 15, 18, 53, 67, 161, 206])
def test_on_windows_no_file_only_where_go_sees_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, winerror: int
) -> None:
    # W-K7: the C runtime maps all eight to ENOENT; Go's ErrNotExist only 2, 3 and 53.
    monkeypatch.setattr(os, "stat", _Stat(winerror))
    result = ScwConfigReader(windows=True).read_config(str(tmp_path / "config.yaml"))
    if winerror in GO_NOT_EXIST:
        assert result is None
    else:
        unreadable(result)


def test_on_windows_a_file_that_appears_after_the_open_is_unreadable(tmp_path: Path) -> None:
    config = tmp_path / "config.yaml"
    config.write_bytes(b"x: 1\n")
    unreadable(files._missing_on_windows(str(config)))
