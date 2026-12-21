"""T11: the environment ``isolated_tofu.init`` gives ``tofu``, in every pull request and
without ``tofu`` (plan Z1.5.3c, D8, S1; plan-rv-security, R1 and R2).

The expected values are written out here, not taken from the helper, and the shell of the
tests is hostile first: so dropping or weakening any layer of the helper, or a change in
``init`` behind ``isolated_env``, fails this test.
"""

import hashlib
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import isolated_tofu
import pytest

from fs_links import symlink
from infra.adapters.templates import load_templates
from infra.adapters.tools.doctor import Launch
from infra.adapters.tools.lock import current_platform
from infra.adapters.tools.runner import ALWAYS_SET, BASE_ENV, build_env
from infra.domain.render.providers import (
    AWS_PROVIDER,
    PROVIDER_LOCK_FILE,
    ProviderLock,
    lock_file,
)
from infra.domain.render.stack import INPUTS_FILE
from infra.domain.render.state import state_files
from render.stack_data import example_files
from render.state_data import BOOTSTRAP, DEV

_HOSTILE = {
    "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
    "AWS_SECRET_ACCESS_KEY": "invented",
    "AWS_SESSION_TOKEN": "invented",
    "AWS_PROFILE": "default",
    "AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/invented",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.2/invented",
    "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
    "TF_ENCRYPTION": "invented",
    **{name: "invented" for name in BASE_ENV if name.upper() != "SYSTEMROOT"},
    **{name.lower(): "invented" for name in BASE_ENV if name.upper() != "SYSTEMROOT"},
}


def _expected(home: Path) -> dict[str, str]:
    missing, closed = str(home / "missing"), "http://127.0.0.1:1"
    env = {
        "HOME": str(home),
        "USERPROFILE": str(home),
        "TF_CLI_CONFIG_FILE": str(home / "tofurc"),
        "AWS_CONFIG_FILE": missing,
        "AWS_SHARED_CONFIG_FILE": missing,
        "AWS_SHARED_CREDENTIALS_FILE": missing,
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_EC2_METADATA_SERVICE_ENDPOINT": closed,
        "AWS_ENDPOINT_URL": closed,
        "AWS_ENDPOINT_URL_STS": closed,
        "AWS_ENDPOINT_URL_KMS": closed,
        "AWS_ENDPOINT_URL_S3": closed,
        "AWS_ENDPOINT_URL_IAM": closed,
        "AWS_ENDPOINT_URL_DYNAMODB": closed,
        "HTTPS_PROXY": closed,
        "HTTP_PROXY": closed,
        "NO_PROXY": "",
    }
    if sys.platform == "win32":
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    return env | ALWAYS_SET


def _calls(monkeypatch: pytest.MonkeyPatch, code: int = 1) -> list[dict[str, Any]]:
    """Replace ``tofu`` by a recorder of what the helper hands the runner."""
    calls: list[dict[str, Any]] = []
    launch = Launch(Path("tofu"), Path("tofu"))
    monkeypatch.setattr(
        isolated_tofu, "check_tools", lambda names: [SimpleNamespace(launch=launch)]
    )

    def run_tool(executable: Path, args: list[str], **kwargs: Any) -> SimpleNamespace:
        calls.append({"args": args, **kwargs})
        return SimpleNamespace(returncode=code, stdout_text=lambda: "", stderr_text=lambda: "")

    monkeypatch.setattr(isolated_tofu, "run_tool", run_tool)
    return calls


def _write(directory: Path, names: tuple[str, ...], *edits: tuple[str, str, str]) -> Path:
    """``names`` of the files infra renders into ``directory``, each edit applied once."""
    directory.mkdir(exist_ok=True)
    for name in names:
        text = example_files().get(name, "")
        for file, old, new in edits:
            text = text.replace(old, new, 1) if file == name else text
        (directory / name).write_text(text, encoding="utf-8", newline="\n")
    return directory


def test_the_child_gets_exactly_the_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in _HOSTILE.items():
        monkeypatch.setenv(name, value)
    calls = _calls(monkeypatch)
    home = tmp_path / "home"
    isolated_tofu.init(_write(tmp_path, ("backend.tf",)), home)
    (call,) = calls
    assert call.keys() <= {"args", "cwd", "timeout", "inherit", "set_env", "base_env", "stdin_data"}
    assert call["args"] == ["init", "-input=false", "-no-color"] and call["stdin_data"] is None
    assert _env(call) == _expected(home)


def _env(call: dict[str, Any]) -> dict[str, str]:
    return build_env(call.get("inherit", ()), call.get("set_env"), call.get("base_env", BASE_ENV))


@pytest.mark.parametrize(
    "name", ["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_PROFILE", "HOME", "aws_access_key_id"]
)
def test_a_leak_outside_the_invented_keys_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    calls = _calls(monkeypatch)
    with pytest.raises(ValueError, match="leak"):
        isolated_tofu.init(tmp_path, tmp_path / "home", {name: "x"})
    assert calls == []


def test_a_used_home_the_home_of_the_tests_or_other_files_are_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _calls(monkeypatch)
    used = tmp_path / "used"
    (used / ".aws").mkdir(parents=True)
    with pytest.raises(ValueError, match="empty home"):
        isolated_tofu.init(tmp_path, used)
    assert [path.name for path in used.iterdir()] == [".aws"]  # no tofurc (D3)
    # Any other file may hold key_provider "external"; here it is the directory used (D2).
    with pytest.raises(ValueError, match="files infra wrote"):
        isolated_tofu.init(tmp_path, tmp_path / "home")
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "backend.tf").write_text('key_provider external "x" {}', encoding="utf-8")
    with pytest.raises(ValueError, match="files infra wrote"):
        isolated_tofu.init(stage, tmp_path / "home")
    mine = tmp_path / "mine"
    mine.mkdir()
    monkeypatch.setenv("HOME", str(mine))
    monkeypatch.setenv("USERPROFILE", str(mine))
    with pytest.raises(ValueError, match="home of the tests"):
        isolated_tofu.init(tmp_path, mine)
    assert calls == [] and list(mine.iterdir()) == [] and not (tmp_path / "home").exists()


def test_the_backend_shows_its_sts_call_refused() -> None:
    # Without tofu (impl-rv DevOps, 2): the refused call is the proof that the backend ran.
    keys = "Error: No valid credential sources found\n"
    sts = 'Error: Retrieving AWS account details: Post "http://127.0.0.1:1/": refused\n'
    check = isolated_tofu.without_credentials
    assert check(keys + sts) and check(keys, backend=False) and not check(keys)
    assert not check(keys + sts.replace("127.0.0.1:1", "sts.amazonaws.com"), backend=False)


_B, _E = ("backend.tf",), ("encryption.tf",)
_FALSE, _BRACE = ("backend.tf", "= true", "= false"), ("backend.tf", "= true", "= {")
_TWICE, _AES = ("encryption.tf", "enforced", "enforcd"), ("encryption.tf", "AES_256", "AES_257")
_ONE = ("encryption.tf", "= true", "= 1")
_KEYS = ("encryption.tf", "# Written", 'key_provider "x" "y" # Written')
# Each refused before the home and before tofu (T14): a line outside the grammar, a file of
# another function, a change outside BROKEN, outside the characters, twice, with a second
# change, and a key provider that the grammar cannot see in the text taken back.
_REFUSED = [
    (_B, [_FALSE], None, False),
    ((*_B, "main.tf"), [], None, False),
    (_B, [_FALSE], _FALSE, False),
    (_B, [_BRACE], _BRACE, True),
    (_E, [_TWICE, _TWICE], _TWICE, False),
    (_E, [_AES, _ONE], _AES, False),
    (_E, [_KEYS], _KEYS, True),
]


@pytest.mark.parametrize(("names", "edits", "broken", "add"), _REFUSED)
def test_a_file_outside_the_grammar_never_reaches_tofu(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    names: tuple[str, ...],
    edits: list[tuple[str, str, str]],
    broken: tuple[str, str, str] | None,
    add: bool,
) -> None:
    calls = _calls(monkeypatch)
    if add and broken:
        monkeypatch.setattr(isolated_tofu, "BROKEN", isolated_tofu.BROKEN | {broken})
    with pytest.raises(ValueError, match=r"files infra wrote|BROKEN"):
        isolated_tofu.init(_write(tmp_path, names, *edits), tmp_path / "home", broken=broken)
    assert calls == [] and not (tmp_path / "home").exists()


def test_one_change_of_broken_reaches_tofu(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _calls(monkeypatch)
    isolated_tofu.init(_write(tmp_path, (*_B, *_E), _TWICE), tmp_path / "home", broken=_TWICE)
    assert len(calls) == 1


# --- validate, console and the mirror of the provider (plan Z1.5.3a, T14) ------------------

_STUB = Path(__file__).resolve().parents[1] / "fixtures" / "modules" / "aws" / "s3-bucket"
_ALL = tuple(sorted(example_files()))
_PROVIDER = ("providers.tf", "versions.tf", PROVIDER_LOCK_FILE)
_NO_PROVIDER = tuple(name for name in _ALL if name not in _PROVIDER)
_CONSOLE = ("variables.tf", INPUTS_FILE)
_NULLABLE = ("variables.tf", "nullable = false", "nullable = true")


def _run(function: str, directory: Path, home: Path, expression: str = "var.region") -> object:
    if function == "init":
        return isolated_tofu.init(directory, home)
    if function == "provider_mirror":
        isolated_tofu.provider_mirror(directory, home)
        return None
    if function == "console":
        return isolated_tofu.console(directory, home, expression)
    if function == "validate":
        return isolated_tofu.validate(directory, _STUB, home, home.parent / "mirror")
    return isolated_tofu.validate_without_provider(directory, _STUB, home)


_FILES = {"init": _B, "validate": _ALL, "validate_without_provider": _NO_PROVIDER}


@pytest.mark.parametrize("function", [*_FILES, "console", "provider_mirror"])
def test_every_function_refuses_a_used_home_and_the_home_of_the_tests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, function: str
) -> None:
    calls, used, mine = _calls(monkeypatch), tmp_path / "used", tmp_path / "mine"
    (used / ".aws").mkdir(parents=True)
    mine.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(mine))
    found = tmp_path / "new"  # the new mirror of provider_mirror
    if function != "provider_mirror":
        found = _write(tmp_path / "stage", _FILES.get(function, _CONSOLE))
    for home, error in ((used, "empty home"), (mine, "home of the tests")):
        with pytest.raises(ValueError, match=error):
            _run(function, found, home)
    assert calls == [] and list(mine.iterdir()) == [] and list(used.iterdir()) == [used / ".aws"]


@pytest.mark.parametrize(
    ("function", "names", "edit", "expression"),
    [
        ("validate", _ALL, ("main.tf", '"oci://', '"git::https://'), "var.region"),
        ("validate", (*_ALL, "override.tf"), _NULLABLE, "var.region"),
        ("validate_without_provider", _ALL, _NULLABLE, "var.region"),
        ("validate_without_provider", _NO_PROVIDER, _NULLABLE, "var.region"),
        ("console", (*_CONSOLE, "backend.tf"), ("", "", ""), "var.region"),
        ("console", _CONSOLE, _NULLABLE, "var.region"),
        ("console", _CONSOLE, ("", "", ""), 'file("x")'),
        ("console", _CONSOLE, ("", "", ""), 'var.region\nfile("x")'),
    ],
)
def test_validate_and_console_refuse_before_the_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    function: str,
    names: tuple[str, ...],
    edit: tuple[str, str, str],
    expression: str,
) -> None:
    calls = _calls(monkeypatch)
    with pytest.raises(ValueError, match=r"files infra wrote|alone|variable"):
        _run(function, _write(tmp_path / "stage", names, edit), tmp_path / "home", expression)
    assert calls == [] and not (tmp_path / "home").exists()


def test_a_module_with_a_link_or_a_used_mirror_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls, module = _calls(monkeypatch), tmp_path / "module"
    (module / "sub").mkdir(parents=True)
    (module / ".terraform").mkdir()
    symlink(module / ".terraform" / "provider", _STUB / "main.tf")
    stage, mirror = _write(tmp_path / "stage", _ALL), _pinned(tmp_path / "mirror", monkeypatch)
    # .terraform of an init in the module is not copied, so its links are not checked.
    isolated_tofu.validate(stage, module, tmp_path / "one", mirror)
    assert len(calls) == 1 and not (tmp_path / "one" / "module" / ".terraform").exists()
    symlink(module / "sub" / "main.tf", _STUB / "main.tf")
    with pytest.raises(ValueError, match="no links"):
        isolated_tofu.validate(stage, module, tmp_path / "home", mirror)
    with pytest.raises(ValueError, match="new directory"):
        isolated_tofu.provider_mirror(module, tmp_path / "home")
    assert len(calls) == 1 and not (tmp_path / "home").exists()


def test_validate_refuses_a_mirror_without_the_pinned_archive_before_the_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls, stage = _calls(monkeypatch), _write(tmp_path / "stage", _ALL)
    for mirror in (tmp_path / "none", _mirror(tmp_path / "other", current_platform())):
        with pytest.raises(ValueError, match=r"alone|pinned one"):
            isolated_tofu.validate(stage, _STUB, tmp_path / "home", mirror)
    assert calls == [] and not (tmp_path / "home").exists()


def test_a_source_outside_infra_is_refused_also_past_the_grammar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _calls(monkeypatch)
    monkeypatch.setattr(isolated_tofu, "shape_problems", lambda name, text, variant: [])
    stage = _write(tmp_path / "stage", _ALL, ("main.tf", '"oci://', '"git::https://'))
    with pytest.raises(ValueError, match="source of infra"):
        isolated_tofu.validate(stage, _STUB, tmp_path / "home", tmp_path / "mirror")
    assert calls == [] and not (tmp_path / "home").exists()


def test_each_run_gets_exactly_its_isolation_its_commands_and_its_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in _HOSTILE.items():
        monkeypatch.setenv(name, value)
    calls = _calls(monkeypatch, code=0)
    homes = [tmp_path / name for name in ("one", "two", "three", "four")]
    mirror = _pinned(tmp_path / "mirror", monkeypatch)
    isolated_tofu.validate(_write(tmp_path / "all", _ALL), _STUB, homes[0], mirror)
    isolated_tofu.validate_without_provider(
        _write(tmp_path / "some", _NO_PROVIDER), _STUB, homes[1]
    )
    isolated_tofu.console(_write(tmp_path / "console", _CONSOLE), homes[2], "var.region")
    with pytest.raises(ValueError, match="signature"):  # the recorder prints nothing
        isolated_tofu.provider_mirror(tmp_path / "new", homes[3])
    readonly = ["init", "-backend=false", "-input=false", "-no-color", "-lockfile=readonly"]
    check = ["fmt", "-check", "-no-color"], readonly
    platform = f"-platform={current_platform()}"
    assert [call["args"] for call in calls] == [
        *(*check, ["validate", "-no-color"]) * 2,
        ["console", "-no-color"],
        ["providers", "mirror", platform, str(tmp_path / "new")],
    ]
    assert [call["stdin_data"] for call in calls] == [None] * 6 + [b"var.region\n", None]
    used = [homes[0]] * 3 + [homes[1]] * 3 + [homes[2]]
    assert [_env(call) for call in calls[:7]] == [_expected(home) for home in used]
    proxies = {"HTTPS_PROXY", "HTTP_PROXY"}
    network = {k: v for k, v in _expected(homes[3]).items() if k not in proxies}
    assert _env(calls[7]) == network | {"OPENTOFU_ENFORCE_GPG_VALIDATION": "true"}
    for home, found in ((homes[0], mirror), (homes[1], homes[1] / "no-providers")):
        assert (home / "tofurc").read_text(encoding="utf-8") == (
            f'provider_installation {{\n  filesystem_mirror {{\n    path = "{found.as_posix()}"\n'
            "  }\n}\n"
        )
        main = (home / "stage" / "main.tf").read_text(encoding="utf-8")
        assert main.count('  source = "../module"\n') == 2 and "oci://" not in main
    # T10 of plan Z1.5.7: the lock of the render reaches init; none without the provider.
    lock = (homes[0] / "stage" / PROVIDER_LOCK_FILE).read_text(encoding="utf-8")
    assert (
        lock == lock_file(AWS_PROVIDER) and not (homes[1] / "stage" / PROVIDER_LOCK_FILE).exists()
    )
    assert (homes[2] / "tofurc").read_text(encoding="utf-8") == ""
    assert (homes[3] / "tofurc").read_text(encoding="utf-8") == ""
    assert [path.name for path in (homes[3] / "synthetic").iterdir()] == ["versions.tf"]
    versions = (homes[3] / "synthetic" / "versions.tf").read_text(encoding="utf-8")
    assert versions == isolated_tofu.synthetic_versions() == example_files()["versions.tf"]


_ARCHIVE = "terraform-provider-aws_6.74.0_{}.zip"
_SIGNED = "- Downloading hashicorp/aws 6.74.0 ...\n  - Package authenticated: signed\n"


def _mirror(directory: Path, *platforms: str) -> Path:
    for platform in platforms:
        archive = (
            directory / "registry.opentofu.org" / "hashicorp" / "aws" / _ARCHIVE.format(platform)
        )
        archive.parent.mkdir(parents=True, exist_ok=True)
        archive.write_bytes(b"archive")
    return directory


def _locked(monkeypatch: pytest.MonkeyPatch, kind: str = "zh:") -> None:
    """For this test, the lock of the provider holds the sum of ``b"archive"`` as ``kind``."""
    found = kind + hashlib.sha256(b"archive").hexdigest()
    lock = ProviderLock("6.74.0", tuple(sorted(("zh:" + "0" * 64, found))))
    monkeypatch.setattr(isolated_tofu, "PROVIDER_LOCKS", {AWS_PROVIDER: lock})


def _pinned(directory: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A mirror whose archive for this platform is, for this test, a pinned one."""
    _locked(monkeypatch)
    return _mirror(directory, current_platform())


def test_the_mirror_needs_the_line_of_a_signed_package_and_the_pinned_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    check, mirror = isolated_tofu.checked_mirror, _mirror(tmp_path / "one", "linux_amd64")
    with pytest.raises(ValueError, match="not the pinned one"):
        check(mirror, _SIGNED, "linux_amd64")
    # T9 of plan Z1.5.7 (C5): the sum counts only as a zh: of the lock, not as other text.
    _locked(monkeypatch, "h1:")
    with pytest.raises(ValueError, match="not the pinned one"):
        check(mirror, _SIGNED, "linux_amd64")
    _locked(monkeypatch)
    check(mirror, _SIGNED, "linux_amd64")
    for output in (
        "Providers are signed by their developers.\n",
        "  - Package authenticated: signing skipped\n",
        "  - Package authenticated: verified checksum (signed)\n",
        "  - Package authenticated: signed, then not\n",
    ):
        with pytest.raises(ValueError, match="signature"):
            check(mirror, output, "linux_amd64")
    for found, platform in (
        (_mirror(tmp_path / "two", "freebsd_amd64"), "linux_amd64"),
        (_mirror(tmp_path / "three", "linux_amd64", "windows_amd64"), "linux_amd64"),
    ):
        with pytest.raises(ValueError, match="alone"):
            check(found, _SIGNED, platform)


@pytest.mark.parametrize("warning", ["Warning: x", "  Warning: Provider lock file not updated"])
def test_a_warning_alone_makes_the_runs_not_valid(warning: str) -> None:
    # C3 of plan Z1.5.7 without the network: every code 0 and a success, only the warning.
    done = ("validate", 0, "Success! The configuration is valid.\n")
    assert isolated_tofu.valid([("fmt", 0, ""), ("init", 0, "ok\n"), done])
    assert not isolated_tofu.valid([("fmt", 0, ""), ("init", 0, f"ok\n{warning}\n"), done])
    assert not isolated_tofu.valid([("fmt", 0, ""), ("init", 0, "ok\n"), (*done[:2], "")])


# --- the variant of a file (plan Z1.5.3b, W10, R4) ------------------------------------------

_PROJECT = {"encryption.tf": "project"}
_BOOTSTRAP = ("backend.tf", "encryption.tf", *_PROVIDER, "variables.tf", INPUTS_FILE)


def _bootstrap(directory: Path, names: tuple[str, ...], key_of: str = "project") -> Path:
    """``names`` of the stage bootstrap: its files of the state with the key ``key_of``."""
    state = state_files(BOOTSTRAP if key_of == "project" else DEV, load_templates())
    directory.mkdir()
    for name in names:
        text = state.get(name, example_files()[name])
        (directory / name).write_text(text, encoding="utf-8", newline="\n")
    return directory


def test_the_stage_bootstrap_reaches_tofu_in_the_variant_of_the_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls, mirror = _calls(monkeypatch, code=0), _pinned(tmp_path / "mirror", monkeypatch)
    stage = _bootstrap(tmp_path / "stage", _BOOTSTRAP)
    isolated_tofu.validate(stage, _STUB, tmp_path / "one", mirror, variants=_PROJECT)
    isolated_tofu.init(_bootstrap(tmp_path / "state", _B + _E), tmp_path / "two", variants=_PROJECT)
    assert len(calls) == 4


@pytest.mark.parametrize(
    ("key_of", "variants", "error"),
    [
        ("project", {}, "files infra wrote"),  # the default variant is the environment
        ("environment", _PROJECT, "files infra wrote"),
        ("project", {"encryption.tf": "Project"}, "files infra wrote"),
        ("project", {**_PROJECT, "backend.tf": "project"}, "files infra wrote"),
        ("project", {**_PROJECT, "main.tf": "project"}, "not there"),
    ],
)
def test_a_file_outside_its_variant_never_reaches_tofu(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    key_of: str,
    variants: dict[str, str],
    error: str,
) -> None:
    # R4: the helper takes the variant of the test, never one that fits the text.
    calls, mirror = _calls(monkeypatch), _pinned(tmp_path / "mirror", monkeypatch)
    stage = _bootstrap(tmp_path / "stage", _BOOTSTRAP, key_of)
    state = _bootstrap(tmp_path / "state", _B + _E, key_of)
    with pytest.raises(ValueError, match=error):
        isolated_tofu.validate(stage, _STUB, tmp_path / "home", mirror, variants=variants)
    with pytest.raises(ValueError, match=error):
        isolated_tofu.init(state, tmp_path / "home", variants=variants)
    assert calls == [] and not (tmp_path / "home").exists()
