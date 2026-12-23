"""T1 of plan Z1.5.1a: the reader of ``src/infra/modules.lock.yaml``.

A broken file is a bug of infra: always ``ValueError`` with a message of its own, never an
empty lock and never a value of the file (Security W5, W7; Architect condition 3)."""

import base64
import inspect
from collections.abc import Mapping
from pathlib import Path

import pytest
from ruamel.yaml import YAML

import infra
from infra.adapters import modules_lock
from infra.adapters.modules_lock import (
    LOCK_FILE,
    REPOSITORY,
    load_modules_lock,
    parse_modules_lock,
)
from infra.domain.render import ModulePackage

SRC = Path(infra.__file__).resolve().parent  # also where the package is installed (image)
TAG = "aws/s3-bucket/v0.1.0"
COMMIT = "1f" * 20
DIGEST = "sha256:" + "ab" * 32
HEAD = f'apiVersion: "infra/v0"\nkind: "ModulesLock"\nrepository: "{REPOSITORY}"\n'
ENTRY = f'  "aws/s3-bucket":\n    tag: "{TAG}"\n    commit: "{COMMIT}"\n    digest: "{DIGEST}"\n'
VALID = HEAD + "modules:\n" + ENTRY


@pytest.fixture(autouse=True)
def _fresh() -> object:
    load_modules_lock.cache_clear()
    yield
    load_modules_lock.cache_clear()


def test_an_empty_lock_has_no_package() -> None:
    assert dict(parse_modules_lock((HEAD + "modules: {}\n").encode())) == {}


def test_an_entry_is_a_package_of_its_module() -> None:
    found = parse_modules_lock(VALID.encode())
    assert dict(found) == {"aws/s3-bucket": ModulePackage(REPOSITORY, DIGEST, TAG, COMMIT)}
    with pytest.raises(TypeError):
        found["aws/x"] = found["aws/s3-bucket"]  # type: ignore[index]


def test_the_entries_come_sorted() -> None:
    other = ENTRY.replace("s3-bucket", "a-vpc")
    assert list(parse_modules_lock((HEAD + "modules:\n" + ENTRY + other).encode())) == [
        "aws/a-vpc",
        "aws/s3-bucket",
    ]


BROKEN = {
    "not-yaml": "modules: [\n",
    "duplicate-module": HEAD + "modules:\n" + ENTRY + ENTRY,
    "duplicate-field": VALID + f'    tag: "{TAG}"\n',
    "unknown-field": VALID + '    path: "x"\n',
    "unknown-top-field": VALID + 'extra: "x"\n',
    "missing-field": VALID.replace(f'    commit: "{COMMIT}"\n', ""),
    "missing-modules": HEAD,
    "number": VALID.replace(f'"{COMMIT}"', "1" * 40),
    # Bytes are no text: strict fields take only strings (a lax str would decode them).
    "binary": VALID.replace(
        f'"{COMMIT}"', "!!binary " + base64.b64encode(COMMIT.encode()).decode()
    ),
    "key-not-tag": VALID.replace('"aws/s3-bucket":', '"aws/vpc-baseline":'),
    "tag-pattern": VALID.replace(TAG, "aws/s3-bucket/v0.1"),
    "tag-newline": VALID.replace(f'"{TAG}"', f'"{TAG}\\n"'),
    "tag-platform": VALID.replace(TAG, "gcp/s3-bucket/v0.1.0").replace('"aws/', '"gcp/'),
    "commit-short": VALID.replace(COMMIT, COMMIT[:-1]),
    "commit-upper": VALID.replace(COMMIT, COMMIT.upper()),
    "commit-newline": VALID.replace(f'"{COMMIT}"', f'"{COMMIT}\\n"'),
    "digest": VALID.replace(DIGEST, "sha512:" + "ab" * 32),
    "digest-newline": VALID.replace(f'"{DIGEST}"', f'"{DIGEST}\\n"'),
    "other-repository": VALID.replace(REPOSITORY, "ghcr.io/someone/infra-modules"),
    "repository-longer": VALID.replace(REPOSITORY, REPOSITORY + "-someone"),
    "repository-below": VALID.replace(REPOSITORY, REPOSITORY + "/someone"),
    "port": VALID.replace(REPOSITORY, "ghcr.io:443/berthkit/infra-modules"),
    "api-version": VALID.replace("infra/v0", "infra/v1"),
    "kind": VALID.replace("ModulesLock", "ToolsLock"),
    "empty-file": "",
    "null": "~\n",
    "modules-without-value": HEAD + "modules:\n",
    "list": "- " + TAG + "\n",
    "modules-list": HEAD + f'modules:\n  - "{TAG}"\n',
    "two-documents": VALID + "---\n" + VALID,
    "tab": VALID.replace("    tag:", "\ttag:"),
    # Errors of the library itself, whose text may quote the file (Security S1, W5).
    "bool-tag": HEAD + 'modules: !!bool "someone"\n',
    "int-tag": HEAD + 'modules: !!int "someone"\n',
    "date-out-of-range": HEAD + "modules: 2001-13-45\n",
    "deep": HEAD + "modules: " + "[" * 4000 + "]" * 4000 + "\n",
}


@pytest.mark.parametrize("text", BROKEN.values(), ids=BROKEN.keys())
def test_a_broken_lock_is_an_error_without_its_values(text: str) -> None:
    with pytest.raises(ValueError, match=r"^the lock of modules of infra ") as caught:
        parse_modules_lock(text.encode())
    message = str(caught.value)
    file_values = ("s3-bucket", "ghcr", "1f1f", "abab", "someone", "2001", "[[")
    assert not any(value in message for value in file_values)
    error = caught.value
    assert error.__cause__ is None and (error.__context__ is None or error.__suppress_context__)


def test_bytes_that_are_no_utf8_are_an_error() -> None:
    with pytest.raises(ValueError, match=r"^the lock of modules of infra "):
        parse_modules_lock(VALID.encode() + b"\xff\n")


def test_the_reader_takes_the_file_of_the_package() -> None:
    # Whatever the file holds, it is the file of the package and it parses (condition 3).
    packaged = (SRC / LOCK_FILE).read_bytes()
    assert load_modules_lock() == parse_modules_lock(packaged)
    assert all(package.repository == REPOSITORY for package in load_modules_lock().values())
    assert load_modules_lock() is load_modules_lock()


def test_a_lock_in_the_working_directory_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Security S2, W11: a client repository cannot bring its own packages.
    packaged = parse_modules_lock((SRC / LOCK_FILE).read_bytes())
    planted = VALID.replace(DIGEST, "sha256:" + "cd" * 32).encode()
    for place in (tmp_path, tmp_path / "infra", tmp_path / "src" / "infra"):
        place.mkdir(parents=True, exist_ok=True)
        (place / LOCK_FILE).write_bytes(planted)
    monkeypatch.chdir(tmp_path)
    assert load_modules_lock() == packaged != parse_modules_lock(planted)


def test_an_interruption_is_not_a_broken_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    # Security S7: Ctrl+C passes the reader.
    def interrupted(*_: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(YAML, "load", interrupted)
    with pytest.raises(KeyboardInterrupt):
        parse_modules_lock(VALID.encode())


def test_a_missing_file_is_an_error_and_is_not_remembered(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(modules_lock, "LOCK_FILE", "missing.lock.yaml")
    with pytest.raises(ValueError, match=r"^the lock of modules of infra is missing"):
        load_modules_lock()
    monkeypatch.undo()
    assert isinstance(load_modules_lock(), Mapping)


def test_nothing_points_the_reader_at_another_file() -> None:
    # Security W11: no flag, variable or parameter with a path of the lock in src/.
    assert inspect.signature(load_modules_lock).parameters == {}
    # The name as a value of the code, in one place; docstrings may mention the file.
    named = sorted(
        path.relative_to(SRC).as_posix()
        for path in SRC.rglob("*.py")
        if any(f"{q}modules.lock" in path.read_text(encoding="utf-8") for q in "\"'")
    )
    assert named == ["adapters/modules_lock.py"]
    source = (SRC / "adapters" / "modules_lock.py").read_text(encoding="utf-8")
    assert "environ" not in source and "getenv" not in source
