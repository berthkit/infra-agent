"""Reading readiness.yaml and writing the report beside it (plan Z2.7b.2a, conditions 25, 37).

Every refusal leaves the directory as it was: the tests compare all of it before and after.
"""

import os
import stat
import sys
from pathlib import Path

import pytest

from fs_links import hardlink, junction, symlink, tree
from infra.adapters.fs.readiness_files import ReadinessFiles
from infra.domain.readiness.html import HEADER
from infra.domain.results import Failed

OLD = HEADER.encode() + b" old"
NEW = HEADER.encode() + b" new"


@pytest.fixture
def files(tmp_path: Path) -> ReadinessFiles:
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "r.yaml").write_text("a: 1\n", encoding="utf-8", newline="\n")
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "kept").write_bytes(OLD)
    return ReadinessFiles(tmp_path / "work" / "r.yaml")


def refused(files: ReadinessFiles, root: Path, code: str = "READINESS-WRITE-001") -> str:
    before = tree(root)
    with pytest.raises(Failed) as raised:
        files.write(NEW)
    assert tree(root) == before
    [finding] = raised.value.findings
    assert finding.code == code and str(root) not in finding.message
    return finding.message


def test_a_new_and_an_older_report_are_written(files: ReadinessFiles, tmp_path: Path) -> None:
    result = tmp_path / "work" / "r.html"
    for data in (OLD, NEW):
        files.write(data)
        assert result.read_bytes() == data
        assert sorted(p.name for p in result.parent.iterdir()) == ["r.html", "r.yaml"]
        if sys.platform != "win32":
            assert stat.S_IMODE(result.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    "content", [b"", b"notes", b" " + OLD, HEADER.encode()[:-1], b"x" * 5000 + OLD]
)
def test_another_file_is_kept(files: ReadinessFiles, tmp_path: Path, content: bytes) -> None:
    (tmp_path / "work" / "r.html").write_bytes(content)
    assert "It was not changed" in refused(files, tmp_path)


def test_a_directory_is_kept(files: ReadinessFiles, tmp_path: Path) -> None:
    (tmp_path / "work" / "r.html").mkdir()
    refused(files, tmp_path)


@pytest.mark.parametrize("target", ["kept", "missing"])
def test_a_link_at_the_name_is_not_followed(
    files: ReadinessFiles, tmp_path: Path, target: str
) -> None:
    symlink(tmp_path / "work" / "r.html", tmp_path / "other" / target)
    refused(files, tmp_path)


def test_a_junction_at_the_name_is_not_followed(files: ReadinessFiles, tmp_path: Path) -> None:
    junction(tmp_path / "work" / "r.html", tmp_path / "other")
    refused(files, tmp_path)


def test_another_name_of_an_old_report_keeps_its_content(
    files: ReadinessFiles, tmp_path: Path
) -> None:
    hardlink(tmp_path / "work" / "r.html", tmp_path / "other" / "kept")
    files.write(NEW)
    assert (tmp_path / "work" / "r.html").read_bytes() == NEW
    assert (tmp_path / "other" / "kept").read_bytes() == OLD


def test_a_link_at_the_temporary_name_is_not_followed(
    files: ReadinessFiles, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("secrets.token_hex", lambda size: "ab" * size)
    symlink(tmp_path / "work" / (".r.html.infra-tmp-" + "ab" * 8), tmp_path / "other" / "kept")
    assert "FileExistsError" in refused(files, tmp_path)


def test_a_directory_named_by_a_link_is_the_one_of_the_data(
    files: ReadinessFiles, tmp_path: Path
) -> None:
    symlink(tmp_path / "link", tmp_path / "work", directory=True)
    linked = ReadinessFiles(tmp_path / "link" / "r.yaml")
    assert linked.read() == "a: 1\n"
    linked.write(NEW)
    assert (tmp_path / "work" / "r.html").read_bytes() == NEW


@pytest.mark.parametrize("call", ["fsync", "replace"])
@pytest.mark.parametrize("old", [None, OLD])
def test_a_failed_write_leaves_the_old_state(
    files: ReadinessFiles,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    call: str,
    old: bytes | None,
) -> None:
    def fail(*_: object) -> None:
        raise PermissionError(str(tmp_path))

    if old is not None:
        (tmp_path / "work" / "r.html").write_bytes(old)
    monkeypatch.setattr(*((os, "fsync", fail) if call == "fsync" else (Path, "replace", fail)))
    assert "PermissionError" in refused(files, tmp_path)


def test_an_old_report_that_cannot_be_read_is_kept(
    files: ReadinessFiles, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def locked(_: Path) -> None:
        raise PermissionError(str(tmp_path))

    (tmp_path / "work" / "r.html").write_bytes(OLD)
    monkeypatch.setattr("infra.adapters.fs.readiness_files.open_regular", locked)
    assert "PermissionError" in refused(files, tmp_path)


def test_a_file_that_appears_during_the_write_is_kept(
    files: ReadinessFiles, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, sync = tmp_path / "work" / "r.html", os.fsync

    def appears(descriptor: int) -> None:
        sync(descriptor)
        result.write_bytes(b"notes")

    monkeypatch.setattr(os, "fsync", appears)
    with pytest.raises(Failed, match="Something else"):
        files.write(NEW)
    assert result.read_bytes() == b"notes" and len(list(result.parent.iterdir())) == 2


def test_an_interrupted_write_leaves_no_temporary_file(
    files: ReadinessFiles, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupt(_: int) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "fsync", interrupt)
    before = tree(tmp_path)
    with pytest.raises(KeyboardInterrupt):
        files.write(NEW)
    assert tree(tmp_path) == before


@pytest.mark.skipif(sys.platform == "win32", reason="named pipes of POSIX")
def test_a_pipe_does_not_hold_the_command(files: ReadinessFiles, tmp_path: Path) -> None:
    if sys.platform != "win32":
        os.mkfifo(tmp_path / "work" / "r.html")
    with pytest.raises(Failed, match="Something else"):
        files.write(NEW)
    assert len(list((tmp_path / "work").iterdir())) == 2


def test_what_the_reader_refuses(files: ReadinessFiles, tmp_path: Path) -> None:
    source = tmp_path / "work" / "r.yaml"
    source.write_bytes(b"#" * (1 << 20))
    assert len(files.read()) == 1 << 20
    source.write_bytes(b"#" * ((1 << 20) + 1))
    with pytest.raises(Failed, match="larger than 1 MiB"):
        files.read()
    source.unlink()
    symlink(source, tmp_path / "other" / "kept")
    with pytest.raises(Failed, match="link"):
        files.read()
    with pytest.raises(Failed, match="directory of the file does not exist"):
        ReadinessFiles(tmp_path / "none" / "r.yaml")
