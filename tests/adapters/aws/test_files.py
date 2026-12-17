"""The user's AWS files: where they are and how they are read (plan Z1.2.4, D16, S7; B37)."""

import os
import sys
import threading
from pathlib import Path

import pytest

from infra.adapters.aws.files import (
    UserFilesReader,
    _cleanup_finding,
    read_regular,
    user_file_path,
)
from infra.domain.results import Finding

WINDOWS = sys.platform == "win32"
HOME = "USERPROFILE" if WINDOWS else "HOME"


def _home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    (home / ".aws").mkdir(parents=True)
    return home


def test_the_files_in_the_home_directory(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / ".aws" / "config").write_bytes(b"[profile a]\n")
    (home / ".aws" / "credentials").write_bytes(b"[a]\n")
    read = UserFilesReader(WINDOWS).read_user_files({HOME: str(home)})
    assert (read.config, read.credentials, read.findings) == (b"[profile a]\n", b"[a]\n", ())


def test_the_variables_win_over_the_home_directory(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / ".aws" / "config").write_bytes(b"home\n")
    own = tmp_path / "own-config"
    own.write_bytes(b"own\n")
    creds = tmp_path / "own-credentials"
    creds.write_bytes(b"creds\n")
    environ = {
        HOME: str(home),
        "AWS_CONFIG_FILE": str(own),
        "AWS_SHARED_CREDENTIALS_FILE": str(creds),
    }
    read = UserFilesReader(WINDOWS).read_user_files(environ)
    assert (read.config, read.credentials) == (b"own\n", b"creds\n")


def test_a_tilde_in_the_variable_is_the_home_directory(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "cfg").write_bytes(b"x\n")
    environ = {HOME: str(home), "AWS_CONFIG_FILE": "~/cfg"}
    assert user_file_path(environ, "config", WINDOWS) == home / "cfg"


def test_variable_names_ignore_letter_case_on_windows(tmp_path: Path) -> None:
    environ = {"userprofile": str(tmp_path), "aws_config_file": str(tmp_path / "c")}
    assert user_file_path(environ, "config", windows=True) == tmp_path / "c"
    assert user_file_path(environ, "config", windows=False) is None


def test_missing_files_are_no_files(tmp_path: Path) -> None:
    read = UserFilesReader(WINDOWS).read_user_files({HOME: str(_home(tmp_path))})
    assert (read.config, read.credentials, read.findings) == (None, None, ())


def test_without_a_home_directory_the_files_cannot_be_found() -> None:
    read = UserFilesReader(WINDOWS).read_user_files({})
    assert [f.code for f in read.findings] == ["GUARD-PROFILE-001", "GUARD-PROFILE-001"]


def test_a_file_over_1_mib(tmp_path: Path) -> None:
    big = tmp_path / "config"
    big.write_bytes(b"#" * ((1 << 20) + 1))
    result = read_regular(big, "config")
    assert isinstance(result, Finding)
    assert result.code == "GUARD-PROFILE-005"
    exact = tmp_path / "exact"
    exact.write_bytes(b"#" * (1 << 20))
    assert read_regular(exact, "config") == b"#" * (1 << 20)


def _read_within(path: Path, seconds: float = 5.0) -> bytes | Finding | None:
    """read_regular in a thread: a read that waits (a pipe without a writer) fails the test."""
    result: list[bytes | Finding | None] = []
    worker = threading.Thread(target=lambda: result.append(read_regular(path, "config")))
    worker.daemon = True
    worker.start()
    worker.join(seconds)
    assert not worker.is_alive(), "the read waited"
    return result[0]


def _unreadable(result: bytes | Finding | None) -> None:
    assert isinstance(result, Finding), result
    assert (result.code, result.severity) == ("GUARD-PROFILE-001", "error")
    assert result.location is not None
    assert result.location.field == "config"


def test_a_directory_is_not_a_file(tmp_path: Path) -> None:
    _unreadable(_read_within(tmp_path))


@pytest.mark.skipif(WINDOWS, reason="named pipes from mkfifo exist only on POSIX")
def test_a_named_pipe_without_a_writer_does_not_wait(tmp_path: Path) -> None:
    fifo = tmp_path / "config"
    if sys.platform != "win32":
        os.mkfifo(fifo)
    _unreadable(_read_within(fifo))


@pytest.mark.skipif(not WINDOWS, reason="NUL is the Windows null device")
def test_the_windows_null_device_is_not_a_file() -> None:
    _unreadable(_read_within(Path("NUL")))


@pytest.mark.skipif(WINDOWS, reason="/dev/null is the POSIX null device")
def test_the_posix_null_device_is_not_a_file() -> None:
    _unreadable(_read_within(Path("/dev/null")))


def test_the_reader_reports_through_aws_config_file(tmp_path: Path) -> None:
    home = _home(tmp_path)
    environ = {HOME: str(home), "AWS_CONFIG_FILE": str(tmp_path)}
    read = UserFilesReader(WINDOWS).read_user_files(environ)
    assert read.config is None
    assert [f.code for f in read.findings] == ["GUARD-PROFILE-001"]
    assert str(tmp_path) not in read.findings[0].message


def test_the_cleanup_finding_escapes_the_directory() -> None:
    # impl-rv r1, note 2: the temporary directory comes from TMP/TMPDIR, so its path is
    # untrusted text; a control character is escaped instead of failing in Finding.
    finding = _cleanup_finding(Path("/scratch/x\x1by/infra-aws-1"))
    assert finding.code == "GUARD-CLEANUP-001"
    assert finding.location is not None
    assert finding.location.field is not None
    assert "x\\u001by" in finding.location.field
    assert "\x1b" not in finding.location.field


@pytest.mark.parametrize(
    ("value", "windows"),
    [
        ("$HOME/cfg", False),
        ("${HOME}/cfg", False),
        ("~jan/cfg", False),
        ("~\\cfg", False),
        ("$HOME/cfg", True),
        ("%USERPROFILE%\\cfg", True),
        ("~jan\\cfg", True),
    ],
)
def test_a_value_the_aws_cli_would_expand_is_its_own_finding(
    value: str, windows: bool, tmp_path: Path
) -> None:
    # impl-rv Z1.2.4b r1, note 5: botocore expands $NAME, ${NAME}, %NAME% (Windows) and
    # ~user in these variables; the tool does not, so it would read another file.
    home = "USERPROFILE" if windows else "HOME"
    environ = {home: str(tmp_path), "AWS_SHARED_CREDENTIALS_FILE": value}
    read = UserFilesReader(windows).read_user_files(environ)
    assert read.credentials is None
    (finding,) = read.findings
    assert (finding.code, finding.severity) == ("GUARD-PROFILE-001", "error")
    assert "AWS_SHARED_CREDENTIALS_FILE" in finding.message
    assert "expands" in finding.message
    assert value not in finding.message
    assert finding.location is not None
    assert finding.location.field == "credentials"


@pytest.mark.parametrize(
    ("value", "windows"),
    [("~/cfg", False), ("~/cfg", True), ("~\\cfg", True)],
)
def test_a_tilde_before_a_separator_is_the_home_directory(
    value: str, windows: bool, tmp_path: Path
) -> None:
    home = "USERPROFILE" if windows else "HOME"
    environ = {home: str(tmp_path), "AWS_CONFIG_FILE": value}
    read = UserFilesReader(windows).read_user_files(environ)
    assert read.findings == ()


TILDE_CASES = [
    "~",
    "~/cfg",
    "~//etc/hosts",
    "~///etc/hosts",
    *(
        ["~\\cfg", "~/D:/x/config", "~\\D:\\x\\config", "~///server/share/config"]
        if WINDOWS
        else []
    ),
]


@pytest.mark.parametrize("value", TILDE_CASES)
def test_a_tilde_is_expanded_like_the_aws_cli(
    value: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # impl-rv Z1.2.4b r2, note 1: an absolute rest after ~/ stays under the home directory,
    # as in os.path.expanduser of botocore; Path(home) / "/etc/hosts" was /etc/hosts.
    home = tmp_path / "home"
    monkeypatch.setenv(HOME, str(home))
    path = user_file_path({HOME: str(home), "AWS_CONFIG_FILE": value}, "config", WINDOWS)
    assert path == Path(os.path.expanduser(value))  # noqa: PTH111 (botocore's expansion)
    assert path is not None
    assert path.is_relative_to(home), path


def test_a_tilde_with_an_absolute_rest_reads_the_file_under_home(tmp_path: Path) -> None:
    home = _home(tmp_path)
    (home / "etc").mkdir()
    (home / "etc" / "hosts").write_bytes(b"[profile under-home]\n")
    environ = {HOME: str(home), "AWS_CONFIG_FILE": "~//etc/hosts"}
    read = UserFilesReader(WINDOWS).read_user_files(environ)
    assert (read.config, read.findings) == (b"[profile under-home]\n", ())


def test_a_percent_sign_is_literal_on_posix(tmp_path: Path) -> None:
    environ = {"HOME": str(tmp_path), "AWS_CONFIG_FILE": str(tmp_path / "100%")}
    assert UserFilesReader(windows=False).read_user_files(environ).findings == ()
