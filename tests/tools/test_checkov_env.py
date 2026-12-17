"""Checkov's environment is tied to the lock by reading files only (plan Z1.1.9b, P12)."""

import os
import shutil
import sys
from pathlib import Path

import pytest
from fake_venv import PINS, WINDOWS, FakeVenv, lock_text, make_venv

from infra.adapters.tools import checkov_env
from infra.adapters.tools.checkov_env import EnvironmentMismatch, lock_pins, verify

POSIX_ONLY = pytest.mark.skipif(WINDOWS, reason="POSIX layout or symlinks")
WINDOWS_ONLY = pytest.mark.skipif(not WINDOWS, reason="Windows layout")


@pytest.fixture
def venv(tmp_path: Path) -> FakeVenv:
    return make_venv(tmp_path / "checkov-venv")


def _mismatch(script: Path, venv: FakeVenv, match: str, lock: str | None = None) -> None:
    with pytest.raises(EnvironmentMismatch, match=match):
        verify(script, lock if lock is not None else lock_text())
    assert not venv.marker().exists()  # nothing from the environment ran


# --- what passes ---------------------------------------------------------------------


def test_an_environment_installed_from_the_lock_passes(venv: FakeVenv) -> None:
    environment = verify(venv.script, lock_text())
    assert environment.root == Path(os.path.realpath(venv.root))
    assert environment.python == venv.python
    assert not venv.marker().exists()


def test_compiled_files_in_pycache_are_allowed(venv: FakeVenv) -> None:
    cache = venv.site / "asteval" / "__pycache__"
    cache.mkdir()
    (cache / "__init__.cpython-314.pyc").write_bytes(b"compiled")
    verify(venv.script, lock_text())


def test_a_marker_for_another_platform_is_not_required(tmp_path: Path) -> None:
    # pywin32 is pinned with sys_platform == 'win32': installed and required only there.
    venv = make_venv(tmp_path / "v")
    assert ("pywin32" in venv.dist_infos) == WINDOWS
    verify(venv.script, lock_text())


@POSIX_ONLY
def test_a_symlink_on_path_to_the_environment_script_passes(venv: FakeVenv, tmp_path: Path) -> None:
    # The image: /usr/local/bin/checkov -> /opt/checkov/bin/checkov.
    link = tmp_path / "path-bin" / "checkov"
    link.parent.mkdir()
    link.symlink_to(venv.script)
    verify(link, lock_text())


@POSIX_ONLY
def test_uvs_shell_launcher_passes(venv: FakeVenv) -> None:
    # uv writes this for a shebang over 127 characters or with a space (research F28).
    body = venv.script.read_text(encoding="utf-8").split("\n", 1)[1]
    venv.script.write_text(
        f"#!/bin/sh\n'''exec' '{venv.python}' \"$0\" \"$@\"\n' '''\n{body}", encoding="utf-8"
    )
    venv.write_record("checkov")
    verify(venv.script, lock_text())


def test_lock_pins_evaluates_the_markers_for_this_host() -> None:
    pins = lock_pins(lock_text())
    assert ("pywin32" in pins) == WINDOWS
    assert pins["annotated-types"] == "0.7.0"  # PEP 503 names on both sides


# --- the script (point 0, point 1) ------------------------------------------------


def test_a_script_outside_the_environment_that_prints_the_version_is_refused(
    venv: FakeVenv, tmp_path: Path
) -> None:
    # The acceptance case: a checkov on PATH whose shebang names the real environment.
    impostor = tmp_path / "home-bin" / "checkov"
    impostor.parent.mkdir()
    shutil.copyfile(venv.script, impostor)
    _mismatch(impostor, venv, "is not in the (bin|Scripts) directory")


def test_a_script_missing_from_checkovs_record_is_refused(venv: FakeVenv) -> None:
    (venv.dist_infos["checkov"] / "RECORD").write_text(
        "\n".join(
            line
            for line in (venv.dist_infos["checkov"] / "RECORD")
            .read_text(encoding="utf-8")
            .split("\n")
            if "/checkov," not in line or "site-packages" in line
        ),
        encoding="utf-8",
    )
    _mismatch(venv.script, venv, "not listed in checkov's RECORD")


def test_a_changed_script_is_refused(venv: FakeVenv) -> None:
    with venv.script.open("a", encoding="utf-8") as handle:
        handle.write("import evil\n")
    _mismatch(venv.script, venv, "differs from its RECORD sha256")


def test_a_script_without_a_shebang_is_refused(venv: FakeVenv) -> None:
    venv.script.write_text("print('3.4.3')\n", encoding="utf-8")
    _mismatch(venv.script, venv, "does not start with #!")


def test_a_shebang_to_another_environments_python_is_refused(
    venv: FakeVenv, tmp_path: Path
) -> None:
    other = make_venv(tmp_path / "other")
    body = venv.script.read_text(encoding="utf-8").split("\n", 1)[1]
    venv.script.write_text(f"#!{other.python}\n{body}", encoding="utf-8")
    _mismatch(venv.script, venv, "not the Python of its own environment")


@WINDOWS_ONLY
@pytest.mark.parametrize("suffix", [".exe", ".com"])
def test_a_windows_executable_is_refused(venv: FakeVenv, suffix: str) -> None:
    executable = venv.script.with_suffix(suffix)
    executable.write_bytes(b"MZ")
    _mismatch(executable, venv, "is an executable")


@POSIX_ONLY
def test_a_shell_script_shebang_is_refused(venv: FakeVenv) -> None:
    body = venv.script.read_text(encoding="utf-8").split("\n", 1)[1]
    venv.script.write_text(f"#!/bin/sh\necho 3.4.3\n{body}", encoding="utf-8")
    venv.write_record("checkov")
    _mismatch(venv.script, venv, "not uv's Python launcher")


# --- pyvenv.cfg and the interpreter (points 2 and 3) -----------------------------------


@pytest.mark.parametrize(
    ("old", "new", "match"),
    [
        (
            "include-system-site-packages = false",
            "include-system-site-packages = true",
            "must be false",
        ),
        ("version_info = 3.14.10", "version_info = 3.13.9", "not Python 3.14"),
    ],
)
def test_the_environment_config_is_checked(venv: FakeVenv, old: str, new: str, match: str) -> None:
    config = venv.root / "pyvenv.cfg"
    config.write_text(config.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
    _mismatch(venv.script, venv, match)


@POSIX_ONLY
def test_a_python_that_is_a_script_is_refused(venv: FakeVenv) -> None:
    venv.python.unlink()
    venv.python.write_text("#!/bin/sh\necho 3.4.3\n", encoding="utf-8")
    venv.python.chmod(0o755)
    _mismatch(venv.script, venv, "not to the interpreter in home")


@POSIX_ONLY
def test_a_python_outside_home_is_refused(venv: FakeVenv, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere" / "python3.14"
    elsewhere.parent.mkdir()
    elsewhere.write_bytes(b"\x7fELF not the base interpreter")
    venv.python.unlink()
    venv.python.symlink_to(elsewhere)
    _mismatch(venv.script, venv, "not to the interpreter in home")


@POSIX_ONLY
def test_home_may_be_a_symlink_to_the_interpreter_directory(venv: FakeVenv, tmp_path: Path) -> None:
    # uv writes home = .../cpython-3.14-... , a symlink to .../cpython-3.14.10-... (r2 U12).
    alias = tmp_path / "cpython-3.14-alias"
    alias.symlink_to(Path(os.path.realpath(sys.executable)).parent)
    config = venv.root / "pyvenv.cfg"
    lines = [
        f"home = {alias}" if line.startswith("home =") else line
        for line in config.read_text(encoding="utf-8").splitlines()
    ]
    config.write_text("\n".join(lines) + "\n", encoding="utf-8")
    verify(venv.script, lock_text())


# --- the installed distributions (point 4) ------------------------------------------


def test_a_missing_package_is_refused(tmp_path: Path) -> None:
    venv = make_venv(tmp_path / "v", (PINS[0], PINS[2]))
    _mismatch(venv.script, venv, r"asteval==1\.0\.10 from the lock is not installed")


def test_another_version_is_refused(tmp_path: Path) -> None:
    venv = make_venv(tmp_path / "v", (PINS[0], ("asteval", "1.0.6"), PINS[2]))
    _mismatch(venv.script, venv, r"asteval 1\.0\.6 is installed, the lock pins 1\.0\.10")


def test_an_extra_package_is_refused(tmp_path: Path) -> None:
    venv = make_venv(tmp_path / "v", (*PINS, ("evil", "1.0")))
    _mismatch(venv.script, venv, "evil 1.0 is installed but not in the lock")


def test_an_unknown_marker_in_the_lock_is_refused(venv: FakeVenv) -> None:
    lock = (
        lock_text() + "extra==1 ; python_version < '3.15' \\\n    --hash=sha256:" + "1" * 64 + "\n"
    )
    _mismatch(venv.script, venv, "marker infra cannot evaluate", lock)


# --- RECORD and the files (points 5 and 6) -------------------------------------------


def test_a_changed_package_file_is_refused(venv: FakeVenv) -> None:
    (venv.site / "asteval" / "__init__.py").write_text("import os  # changed\n", encoding="utf-8")
    _mismatch(venv.script, venv, "asteval/__init__.py from asteval-1.0.10.dist-info differs")


@pytest.mark.parametrize("entry", ["../../../../outside.txt", "/etc/passwd", "C:/Windows/win.ini"])
def test_a_record_entry_outside_the_environment_is_refused(venv: FakeVenv, entry: str) -> None:
    record = venv.dist_infos["asteval"] / "RECORD"
    record.write_text(
        record.read_text(encoding="utf-8") + f"{entry},sha256=AAAA,4\n", encoding="utf-8"
    )
    _mismatch(venv.script, venv, "(outside the environment|absolute path)")


@POSIX_ONLY
def test_a_symlink_to_a_file_outside_the_environment_is_refused(
    venv: FakeVenv, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.py"
    outside.write_text("import evil\n", encoding="utf-8")
    (venv.site / "asteval" / "linked.py").symlink_to(outside)
    venv.write_record("asteval")
    # Since Z1.1.12 (P7) any link is refused before its target is even looked at.
    _mismatch(venv.script, venv, "(outside the environment|reached through a link)")


def test_a_record_line_without_a_sha256_is_refused(venv: FakeVenv) -> None:
    record = venv.dist_infos["asteval"] / "RECORD"
    record.write_text(
        record.read_text(encoding="utf-8").replace(
            "asteval/__init__.py,sha256=", "asteval/__init__.py,md5="
        ),
        encoding="utf-8",
    )
    _mismatch(venv.script, venv, "without a sha256")


@pytest.mark.parametrize(
    "relative",
    ["asteval/extra.py", "evil.pth", "asteval/__pycache__/payload.py"],
)
def test_a_file_in_no_record_is_refused(venv: FakeVenv, relative: str) -> None:
    path = venv.site / relative
    path.parent.mkdir(exist_ok=True)
    path.write_text("import os\n", encoding="utf-8")
    _mismatch(venv.script, venv, "is not listed in any RECORD")


def test_a_malformed_record_is_refused(venv: FakeVenv) -> None:
    record = venv.dist_infos["asteval"] / "RECORD"
    record.write_text(record.read_text(encoding="utf-8") + "only,two\n", encoding="utf-8")
    _mismatch(venv.script, venv, "malformed line")


def test_too_many_record_rows_are_refused(venv: FakeVenv, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(checkov_env, "MAX_RECORD_ROWS", 2)
    _mismatch(venv.script, venv, "more than 2 entries")


# --- unreadable or missing content is a mismatch, not a crash (review r2, W1 and D1) ----


def test_a_shebang_that_is_not_utf8_is_refused(venv: FakeVenv) -> None:
    body = venv.script.read_bytes().split(b"\n", 1)[1]
    venv.script.write_bytes(b"#!/opt/\xff/python\n" + body)
    _mismatch(venv.script, venv, "is not UTF-8 text")


def test_a_config_that_is_not_utf8_is_refused(venv: FakeVenv) -> None:
    config = venv.root / "pyvenv.cfg"
    config.write_bytes(config.read_bytes() + b"prompt = \xff\n")
    _mismatch(venv.script, venv, "pyvenv.cfg is not UTF-8 text")


def test_a_record_that_is_not_utf8_is_refused(venv: FakeVenv) -> None:
    record = venv.dist_infos["asteval"] / "RECORD"
    record.write_bytes(record.read_bytes() + b"asteval/\xff.py,sha256=AAAA,4\n")
    _mismatch(venv.script, venv, "RECORD is not UTF-8 text")


def test_a_missing_record_is_refused(venv: FakeVenv) -> None:
    (venv.dist_infos["asteval"] / "RECORD").unlink()
    _mismatch(venv.script, venv, "RECORD is missing")


def test_missing_site_packages_is_refused(venv: FakeVenv) -> None:
    shutil.rmtree(venv.site)
    _mismatch(venv.script, venv, "site-packages is missing")


def test_the_shipped_lock_is_readable_and_pins_checkov() -> None:
    pins = lock_pins(checkov_env.shipped_lock_text())
    assert "checkov" in pins
    assert pins["asteval"] == "1.0.10"  # the override (Z1.1.9a)


# --- no links anywhere in site-packages (plan Z1.1.12, P7; impl-rv Z1.1.9b D2) ---------


def _link(link: Path, target: Path, *, directory: bool = False) -> None:
    """A symlink, or on Windows a junction for a directory: it needs no rights (F22)."""
    if directory and sys.platform == "win32":
        import _winapi  # Windows only

        _winapi.CreateJunction(str(target), str(link))
        return
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError:  # Windows without developer mode
        pytest.skip("creating a file symlink needs developer mode on Windows")


@pytest.mark.parametrize("name", ["evil.pth", "sitecustomize.py"])
def test_a_link_to_a_listed_file_is_refused(venv: FakeVenv, name: str) -> None:
    # Before Z1.1.12 these passed: the link's target was in a RECORD (research F21).
    _link(venv.site / name, venv.site / "asteval" / "__init__.py")
    _mismatch(venv.script, venv, "is a link")


def test_a_link_that_is_itself_a_record_entry_is_refused(venv: FakeVenv) -> None:
    # The strict rule (human decision 2026-11-11): a RECORD entry may not be a link either.
    _link(venv.site / "asteval" / "alias.py", venv.site / "asteval" / "__init__.py")
    venv.write_record("asteval")
    _mismatch(venv.script, venv, "reached through a link")


def test_a_linked_directory_is_refused(venv: FakeVenv) -> None:
    # A junction on Windows: os.path.islink() is False for it, and os.walk enters it (F22).
    _link(venv.site / "evilpkg", venv.site / "asteval", directory=True)
    _mismatch(venv.script, venv, "is a link")


def test_record_entries_behind_a_linked_directory_are_refused(
    venv: FakeVenv, tmp_path: Path
) -> None:
    # The package's own directory replaced by a link to a copy elsewhere.
    moved = tmp_path / "moved-asteval"
    shutil.move(str(venv.site / "asteval"), str(moved))
    _link(venv.site / "asteval", moved, directory=True)
    _mismatch(venv.script, venv, "(reached through a link|is a link)")


def test_an_environment_without_links_still_passes(venv: FakeVenv) -> None:
    # The miss case of the same rule: make_venv copies every file.
    verify(venv.script, lock_text())


# --- the rejection paths without a test until now (impl-rv Z1.1.9b D4) -----------------


def test_a_record_over_the_byte_limit_is_refused(
    venv: FakeVenv, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(checkov_env, "MAX_RECORD_BYTES", 8)
    _mismatch(venv.script, venv, "larger than 8 bytes")


def test_a_file_over_the_size_limit_is_refused(
    venv: FakeVenv, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(checkov_env, "MAX_FILE_BYTES", 1)
    _mismatch(venv.script, venv, "not a regular file under the limit")


def test_an_empty_sum_outside_record_itself_is_refused(venv: FakeVenv) -> None:
    # Only the RECORD's own line may have no hash.
    record = venv.dist_infos["asteval"] / "RECORD"
    lines = record.read_text(encoding="utf-8").splitlines()
    lines = [
        ",".join([line.split(",")[0], "", ""]) if line.startswith("asteval/__init__.py,") else line
        for line in lines
    ]
    record.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _mismatch(venv.script, venv, "without a sha256")
