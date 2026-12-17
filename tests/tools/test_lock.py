"""tools.lock.yaml: the shipped file and the model that reads it (plan Z1.1.5, P1, P8)."""

import pytest
from pydantic import ValidationError
from ruamel.yaml.constructor import DuplicateKeyError

from infra.adapters.tools.lock import PLATFORMS, TOOL_NAMES, current_platform, load_lock, parse_lock
from infra.domain.results import Failed

EXPECTED_VERSIONS = {
    "checkov": "3.4.3",
    "conftest": "0.71.1",
    "infracost": "0.10.49",
    "tflint": "0.66.0",
    "tflint-ruleset-aws": "0.50.0",
    "tofu": "1.13.12",
}


def test_shipped_lock_is_valid_and_pins_the_planned_versions() -> None:
    lock = load_lock()
    assert {name: entry.version for name, entry in lock.tools.items()} == EXPECTED_VERSIONS


def test_every_binary_tool_covers_every_platform() -> None:
    lock = load_lock()
    for name in TOOL_NAMES:
        entry = lock.tools[name]
        if entry.install == "pypi":
            assert entry.wheel is not None
            assert entry.release.startswith("https://pypi.org/")
        else:
            assert entry.platforms is not None
            assert set(entry.platforms) == set(PLATFORMS)
            assert entry.release.startswith("https://github.com/")


def test_archive_names_follow_the_publishers() -> None:
    lock = load_lock()
    tofu = lock.tools["tofu"].platforms
    infracost = lock.tools["infracost"].platforms
    assert tofu is not None and infracost is not None
    version = lock.tools["tofu"].version  # independent of the pinned version (plan Z1.1.6c, P2)
    assert tofu["windows_amd64"].archive.name == f"tofu_{version}_windows_amd64.zip"
    assert tofu["windows_amd64"].binary.member == "tofu.exe"
    assert infracost["linux_arm64"].binary.member == "infracost-linux-arm64"


# --- model ------------------------------------------------------------------

SHA = "a" * 64
VALID_TOOL = f"""
    install: "archive"
    version: "1.13.8"
    release: "https://github.com/opentofu/opentofu/releases/tag/v1.13.8"
    platforms:
{
    "".join(
        f'''      {p}:
        archive: {{name: "a.zip", sha256: "{SHA}"}}
        binary: {{member: "tofu", sha256: "{SHA}"}}
'''
        for p in PLATFORMS
    )
}"""
VALID_PYPI = f"""
    install: "pypi"
    version: "3.4.3"
    release: "https://pypi.org/project/checkov/3.4.3/"
    wheel: {{name: "checkov-3.4.3-py3-none-any.whl", sha256: "{SHA}"}}
"""


def _lock(
    tofu: str = VALID_TOOL, header: str = 'apiVersion: "infra/v0"\nkind: "ToolsLock"\n'
) -> str:
    others = "".join(
        f"  {name}:{VALID_PYPI if name == 'checkov' else VALID_TOOL}"
        for name in TOOL_NAMES
        if name != "tofu"
    )
    return f"{header}tools:\n  tofu:{tofu}{others}"


def test_the_test_lock_is_valid() -> None:
    assert parse_lock(_lock()).tools["tofu"].version == "1.13.8"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('version: "1.13.8"', "version: 1.10"),
        (f'sha256: "{SHA}"}}\n        binary', "sha256: 0123e4}\n        binary"),
        (
            f'archive: {{name: "a.zip", sha256: "{SHA}"}}',
            f'archive: {{name: "a.zip", sha256: "{SHA[:-1]}"}}',
        ),
        (
            f'archive: {{name: "a.zip", sha256: "{SHA}"}}',
            f'archive: {{name: "a.zip", sha256: "{"A" * 64}"}}',
        ),
        ('install: "archive"', 'install: "archive"\n    extra: "x"'),
        ('install: "archive"', 'install: "pypi"'),
        (
            "    platforms:\n",
            '    wheel: {name: "checkov-3.4.3-py3-none-any.whl", sha256: "' + SHA + '"}\n'
            "    platforms:\n",
        ),
        ("https://github.com/", "https://example.com/"),
        ('archive: {name: "a.zip"', 'archive: {name: "../a.zip"'),
    ],
    ids=[
        "number-version",
        "number-sha",
        "short-sha",
        "upper-sha",
        "extra-field",
        "pypi-with-platforms",
        "archive-with-wheel",
        "other-host",
        "path-in-name",
    ],
)
def test_invalid_locks_are_rejected(old: str, new: str) -> None:
    text = _lock(VALID_TOOL.replace(old, new, 1))
    assert text != _lock()
    with pytest.raises(ValidationError):
        parse_lock(text)


def test_missing_platform_is_rejected() -> None:
    tofu = VALID_TOOL.split("      windows_amd64:")[0]
    with pytest.raises(ValidationError, match="platforms must be exactly"):
        parse_lock(_lock(tofu))


def test_missing_tool_is_rejected() -> None:
    text = _lock().replace("  conftest:", "  unknown:", 1)
    with pytest.raises(ValidationError):
        parse_lock(text)


def test_duplicate_keys_are_rejected() -> None:
    with pytest.raises(DuplicateKeyError):
        parse_lock(
            _lock(
                VALID_TOOL.replace('version: "1.13.8"', 'version: "1.13.8"\n    version: "1.13.7"')
            )
        )


# --- platform ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("system", "machine", "expected"),
    [
        ("win32", "AMD64", "windows_amd64"),
        ("win32", "x86_64", "windows_amd64"),
        ("linux", "x86_64", "linux_amd64"),
        ("linux", "aarch64", "linux_arm64"),
        ("linux", "arm64", "linux_arm64"),
        ("darwin", "arm64", "darwin_arm64"),  # plan Z1.1.10a
    ],
)
def test_current_platform(
    monkeypatch: pytest.MonkeyPatch, system: str, machine: str, expected: str
) -> None:
    monkeypatch.setattr("sys.platform", system)
    monkeypatch.setattr("platform.machine", lambda: machine)
    assert current_platform() == expected


@pytest.mark.parametrize(
    ("system", "machine"), [("darwin", "x86_64"), ("win32", "ARM64"), ("linux", "riscv64")]
)
def test_unsupported_platform(monkeypatch: pytest.MonkeyPatch, system: str, machine: str) -> None:
    monkeypatch.setattr("sys.platform", system)
    monkeypatch.setattr("platform.machine", lambda: machine)
    with pytest.raises(Failed) as error:
        current_platform()
    finding = error.value.findings[0]
    assert finding.code == "TOOL-PLATFORM-001"
    assert "Z1." not in finding.message


def test_every_self_reported_version_belongs_to_the_locked_release() -> None:
    # A quirk of one release must not outlive it (plan Z1.1.14, deviation): after the next
    # bump this fails until the entry is removed.
    from self_reported import SELF_REPORTED

    lock = load_lock()
    for (tool, version), printed in SELF_REPORTED.items():
        assert lock.tools[tool].version == version, (tool, version, printed)
