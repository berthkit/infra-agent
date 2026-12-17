"""The directory and the file of tofu's Scaleway profile (plan Z1.2.5i, D3, D5, D9; W-I1-W-I3,
W-I7, W-I11, W-I12)."""

import os
import shutil
import stat
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from infra.adapters.scaleway.store import TempScwConfigStore
from infra.domain.guard.scw_env import ConfigPaths, config_paths
from infra.domain.guard.scw_tool_profile import tool_config
from infra.domain.results import Finding, LeftBehind
from infra.ports.aws_identity import ToolEnv
from infra.ports.scaleway import ScwToolPaths
from scw_guard_fixtures import ACCESS_KEY, SECRET_KEY, TOOL_PROFILE_OF_PLAN

WINDOWS = sys.platform == "win32"
CONFIG = tool_config(TOOL_PROFILE_OF_PLAN)
posix_only = pytest.mark.skipif(WINDOWS, reason="POSIX modes and owners")


def written(paths: ScwToolPaths | Finding) -> ScwToolPaths:
    assert isinstance(paths, ScwToolPaths), paths
    return paths


def refused(paths: ScwToolPaths | Finding) -> Finding:
    assert isinstance(paths, Finding), paths
    assert (paths.code, paths.severity) == ("GUARD-TEMP-001", "blocked")
    for name in ("TMPDIR", "TEMP", "TMP"):
        assert name in paths.message
    return paths


def no_secret(*values: object) -> None:
    """W-I7: neither key in the text, ``repr`` or JSON of any value."""
    for value in values:
        shown = f"{value} {value!r}"
        if isinstance(value, Finding):
            shown += value.model_dump_json()
        assert SECRET_KEY not in shown and ACCESS_KEY not in shown


@pytest.fixture
def removals(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[list[str]]]:
    """What each directory held when it was removed (W-I12)."""
    held: list[list[str]] = []
    real = shutil.rmtree

    def rmtree(path: Path, *args: Any, **kwargs: Any) -> None:
        held.append(sorted(entry.name for entry in Path(path).iterdir()))
        real(path, *args, **kwargs)

    monkeypatch.setattr("infra.adapters.scaleway.store.shutil.rmtree", rmtree)
    yield held
    monkeypatch.undo()


def test_the_file_lives_in_the_block_only(tmp_path: Path, removals: list[list[str]]) -> None:
    with TempScwConfigStore(tmp_path).materialize(CONFIG) as materialized:
        paths = written(materialized.paths)
        assert paths.directory.parent == tmp_path
        assert paths.directory.name.startswith("infra-scw-")
        assert list(paths.directory.iterdir()) == [paths.config_file]
        assert paths.config_file.read_bytes() == CONFIG.text.encode("ascii")
        no_secret(materialized)
    assert (list(tmp_path.iterdir()), materialized.cleanup_findings) == ([], [])
    assert removals == [["config.yaml"]]


def test_the_path_is_the_one_the_guard_accepts(tmp_path: Path) -> None:
    # W-I11: the rule gets the very text of SCW_CONFIG_PATH.
    store = TempScwConfigStore(tmp_path)
    with store.materialize(CONFIG) as materialized:
        env = store.tool_env(ToolEnv((), {}), written(materialized.paths), CONFIG.profile)
        value = env.set_env["SCW_CONFIG_PATH"]
        assert config_paths({"SCW_CONFIG_PATH": value}, WINDOWS) == ConfigPaths(
            value, None, "SCW_CONFIG_PATH"
        )


def test_the_directory_goes_also_after_an_exception(tmp_path: Path) -> None:
    with (
        pytest.raises(RuntimeError),
        TempScwConfigStore(tmp_path).materialize(CONFIG) as materialized,
    ):
        assert written(materialized.paths).config_file.exists()
        raise RuntimeError
    assert (list(tmp_path.iterdir()), materialized.cleanup_findings) == ([], [])


@pytest.mark.skipif(not WINDOWS, reason="the ACL of mkdtemp exists only on Windows")
def test_the_directory_is_owner_only_on_windows(tmp_path: Path) -> None:
    saved = tmp_path / "acl"
    with TempScwConfigStore(tmp_path).materialize(CONFIG) as materialized:
        directory = written(materialized.paths).directory
        icacls = Path(os.environ["SYSTEMROOT"]) / "System32" / "icacls.exe"
        subprocess.run(  # noqa: S603 (a constant argument list)
            [str(icacls), str(directory), "/save", str(saved)],
            check=True,
            capture_output=True,
            timeout=30,
        )
    sddl = saved.read_bytes().decode("utf-16-le").splitlines()[1].strip()
    assert sddl == "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"


@posix_only
@pytest.mark.parametrize("umask", [0o277, 0o000, 0o022], ids=oct)
def test_the_modes_do_not_depend_on_the_umask(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, umask: int
) -> None:
    # W-I1: exact modes; the file's is set on the descriptor before the first byte.
    seen: list[tuple[int, int]] = []
    if sys.platform != "win32":
        real = os.fchmod

        def fchmod(fd: int, mode: int) -> None:
            real(fd, mode)
            seen.append((stat.S_IMODE(os.fstat(fd).st_mode), os.fstat(fd).st_size))

        monkeypatch.setattr(os, "fchmod", fchmod)
    previous = os.umask(umask)
    try:
        with TempScwConfigStore(tmp_path).materialize(CONFIG) as materialized:
            paths = written(materialized.paths)
            assert stat.S_IMODE(paths.directory.lstat().st_mode) == 0o700
            assert stat.S_IMODE(paths.config_file.lstat().st_mode) == 0o600
    finally:
        os.umask(previous)
    assert seen == [(0o600, 0)]


# --- a directory not fit for a secret (D9) -----------------------------------------------------


@posix_only
@pytest.mark.parametrize(
    ("index", "value"),
    [(stat.ST_UID, 12345678), (stat.ST_MODE, stat.S_IFDIR | 0o755), (stat.ST_MODE, 0o120700)],
    ids=["owner", "mode", "link"],
)
def test_a_directory_of_another_owner_or_mode_gets_no_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    removals: list[list[str]],
    index: int,
    value: int,
) -> None:
    # W-I2 (the miss is every test above).
    real = Path.lstat

    def lstat(self: Path) -> os.stat_result:
        fields = list(real(self))
        fields[index] = value
        return os.stat_result(fields)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "lstat", lstat)
        with TempScwConfigStore(tmp_path).materialize(CONFIG) as materialized:
            finding = refused(materialized.paths)
    no_secret(materialized, finding)
    assert (removals, list(tmp_path.iterdir())) == ([[]], [])


@posix_only
def test_a_failed_chmod_gets_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def chmod(self: Path, mode: int) -> None:
        raise PermissionError(1, "denied")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "chmod", chmod)
        with TempScwConfigStore(tmp_path).materialize(CONFIG) as materialized:
            refused(materialized.paths)
    assert list(tmp_path.iterdir()) == []


@posix_only
def test_a_path_the_guard_does_not_accept_gets_no_file(
    tmp_path: Path, removals: list[list[str]]
) -> None:
    # W-I3, W-I11, FI20: a TMPDIR that starts with // stays so after abspath.
    with TempScwConfigStore(Path("/" + str(tmp_path))).materialize(CONFIG) as materialized:
        finding = refused(materialized.paths)
    assert finding.location is not None and finding.location.field is not None
    assert finding.location.field.startswith("//")
    assert (removals, list(tmp_path.iterdir())) == ([[]], [])


def test_the_rule_gets_the_path_of_the_system_of_the_store(
    tmp_path: Path, removals: list[list[str]]
) -> None:
    # The same refusal on every system: a path of this system is not one of the other.
    with TempScwConfigStore(tmp_path, windows=not WINDOWS).materialize(CONFIG) as materialized:
        refused(materialized.paths)
    assert (removals, list(tmp_path.iterdir())) == ([[]], [])


@pytest.mark.skipif(not WINDOWS, reason="UNC paths exist only on Windows")
def test_a_unc_path_gets_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, removals: list[list[str]]
) -> None:
    # W-I11: TEMP on a share. The local directory through its \\?\ form: a UNC-shaped path
    # that works without a share.
    made = tmp_path / "infra-scw-x"
    made.mkdir()
    monkeypatch.setattr("tempfile.mkdtemp", lambda **_: "\\\\?\\" + str(made))
    with TempScwConfigStore(tmp_path).materialize(CONFIG) as materialized:
        finding = refused(materialized.paths)
    assert finding.location is not None and finding.location.field is not None
    assert finding.location.field.startswith("\\\\")
    assert (removals, list(tmp_path.iterdir())) == ([[]], [])


# --- failures (D5, W-I7) -----------------------------------------------------------------------


def test_a_directory_that_cannot_be_removed_gives_a_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tries: list[object] = []

    def refuse(path: object, *args: Any, **kwargs: Any) -> None:
        tries.append(path)
        raise PermissionError(13, "denied")

    with monkeypatch.context() as patch:
        patch.setattr("infra.adapters.scaleway.store.shutil.rmtree", refuse)
        patch.setattr("infra.adapters.scaleway.store._REMOVE_PAUSE", 0)
        with TempScwConfigStore(tmp_path).materialize(CONFIG) as materialized:
            directory = written(materialized.paths).directory
            assert materialized.cleanup_findings == []
    (finding,) = materialized.cleanup_findings
    assert (finding.code, finding.severity) == ("GUARD-CLEANUP-002", "warning")
    assert finding.location is not None and finding.location.field == str(directory)
    assert "secret" in finding.message and "Remove it now" in finding.message
    assert len(tries) > 1
    no_secret(materialized, finding)


@pytest.mark.parametrize("held", [True, False], ids=["still-there", "gone-on-the-last-try"])
def test_ctrl_c_during_the_removal_never_leaves_the_secret_unnoticed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, held: bool
) -> None:
    real, tries = shutil.rmtree, 0

    def rmtree(path: Path, ignore_errors: bool = False) -> None:
        nonlocal tries
        tries += 1
        if tries == 1:
            raise KeyboardInterrupt
        assert ignore_errors
        if not held:
            real(path)

    with monkeypatch.context() as patch:
        patch.setattr("infra.adapters.scaleway.store.shutil.rmtree", rmtree)
        with (
            pytest.raises(LeftBehind if held else KeyboardInterrupt) as caught,
            TempScwConfigStore(tmp_path).materialize(CONFIG) as materialized,
        ):
            directory = written(materialized.paths).directory
    assert (tries, directory.exists()) == (2, held)
    if isinstance(caught.value, LeftBehind):
        (finding,) = caught.value.findings
        assert isinstance(caught.value.cause, KeyboardInterrupt)
        assert finding.code == "GUARD-CLEANUP-002"
        assert finding.location is not None and finding.location.field == str(directory)
        no_secret(caught.value, finding)


def test_a_failed_write_leaves_no_directory_and_no_secret_in_the_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.fdopen

    def fdopen(fd: int, *args: Any, **kwargs: Any) -> Any:
        handle = real(fd, "rb")  # a descriptor the write fails on, with io's own error
        return handle

    monkeypatch.setattr("infra.adapters.scaleway.store.os.fdopen", fdopen)
    with (
        pytest.raises(OSError) as caught,
        TempScwConfigStore(tmp_path).materialize(CONFIG),
    ):
        pytest.fail("the body ran without a file")
    no_secret(caught.value)
    assert list(tmp_path.iterdir()) == []
