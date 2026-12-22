"""Checks on the real installed tools; opt-in with INFRA_REAL_TOOLS=1 (plan Z1.1.5, human steps).

Install the tools as described in docs/commands/doctor.md first. These tests run
the real binaries through the runner, so they also prove that Go binaries start
with the runner's reduced environment and that the probes parse the real output.
"""

import base64
import dataclasses
import hashlib
import importlib.resources
import json
import os
import shutil
import stat
import sys
from pathlib import Path

import pytest
from isolated_tofu import (
    BROKEN,
    console,
    init,
    provider_mirror,
    synthetic_versions,
    unexpected_errors,
    valid,
    validate,
    validate_without_provider,
    without_credentials,
)
from self_reported import SELF_REPORTED

# The contract test of the reader of plan.json, collected here as well: the CI step with the
# tools runs this file alone (review Z1.8.1, W1).
from test_plan_contract import (
    test_the_reader_takes_the_plan_of_the_tofu_of_the_lock,  # noqa: F401
)

from cloud_fuse import FUSE
from infra.adapters.templates import load_templates
from infra.adapters.tools import doctor
from infra.adapters.tools.doctor import PROBES, Launch, check_tools
from infra.adapters.tools.lock import ToolName, load_lock
from infra.adapters.tools.runner import resolve_executable, run_tool
from infra.domain.render import providers
from infra.domain.render.providers import (
    AWS_PROVIDER,
    AWS_PROVIDER_VERSION,
    PROVIDER_LOCK_FILE,
    PROVIDER_LOCKS,
    ProviderLock,
)
from infra.domain.render.stack import INPUTS_FILE
from infra.domain.render.state import StateBackend, state_files
from infra.domain.render.template import TEMPLATES
from render.render_data import bucket, stage
from render.render_repo import copied, run
from render.stack_data import example_files, files
from render.state_data import BOOTSTRAP
from render.test_hcl import WORDS
from render.test_stack import HOSTILE, render

pytestmark = pytest.mark.skipif(
    os.environ.get("INFRA_REAL_TOOLS") != "1",
    reason="set INFRA_REAL_TOOLS=1 after installing the tools",
)

PROBED: list[ToolName] = ["checkov", "conftest", "infracost", "tflint", "tofu"]
CHECKOV_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "checkov"


@pytest.fixture(autouse=True)
def _plugins_of_the_real_home(monkeypatch: pytest.MonkeyPatch) -> None:
    # The session's home is empty (plan Z1.11.7i, F1); the tools install tflint's ruleset
    # into the real one, as in ci.yml (the image sets TFLINT_PLUGIN_DIR itself).
    if not os.environ.get("TFLINT_PLUGIN_DIR"):
        monkeypatch.setenv("TFLINT_PLUGIN_DIR", str(FUSE.tflint_plugins))


def checkov_summary(report: object) -> dict[str, object]:
    """What a Checkov JSON report found, as sets: its list order varies (research Z1.1.9, F9)."""
    reports = report if isinstance(report, list) else [report]
    found: set[tuple[str, str, str]] = set()
    parsing_errors = 0
    for item in reports:
        assert isinstance(item, dict)
        for kind, outcome in (("passed_checks", "passed"), ("failed_checks", "failed")):
            for check in item["results"].get(kind, []):
                found.add((check["check_id"], check["resource"], outcome))
        parsing_errors += item["summary"]["parsing_errors"]
    return {"parsing_errors": parsing_errors, "results": [list(row) for row in sorted(found)]}


def test_the_installed_package_ships_the_checkov_lock() -> None:
    # In the image infra comes from the built wheel, so this proves the wheel has the
    # lock that doctor and the install instructions read (plan Z1.1.9, P2, R5).
    lock = importlib.resources.files("infra.adapters.tools").joinpath("checkov.requirements.txt")
    assert lock.is_file()
    assert "--hash=sha256:" in lock.read_text(encoding="utf-8")


def test_the_installed_package_ships_the_templates() -> None:
    # The same proof for the templates of the generated files (plan Z1.5.3c, T12; Z1.5.3a).
    assert list(load_templates()) == list(TEMPLATES)


def test_checkov_with_the_locked_asteval_matches_the_recorded_results(tmp_path: Path) -> None:
    # expected.json was recorded with asteval 1.0.6, before the override to a fixed
    # version (plan Z1.1.9, P1, P5): the override must not change what Checkov finds.
    (check,) = check_tools(names=["checkov"])
    assert check.launch is not None, check.finding
    # A copy on the drive of the working directory: Checkov fails on Windows when the
    # scanned directory and its cwd are on different drives (CI run 43030027559).
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    shutil.copy2(CHECKOV_FIXTURE / "main.tf", fixture / "main.tf")
    args = [*check.launch.prefix, "-d", str(fixture), "--framework", "terraform"]
    args += ["-o", "json", "--compact", "--skip-download"]
    run = run_tool(check.launch.executable, args, cwd=tmp_path, timeout=300.0)
    assert run.returncode in {0, 1}, run.stderr_text()  # 1: some checks failed
    expected = json.loads((CHECKOV_FIXTURE / "expected.json").read_text(encoding="utf-8"))
    assert checkov_summary(json.loads(run.stdout_text())) == expected


# --- Checkov's real environment (plan Z1.1.9b, P12; image: /opt/checkov) -----------


def _record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _copy_environment(tmp_path: Path) -> Path:
    """A copy of the installed Checkov environment that verifies on its own.

    The script's shebang names the copy's python, and checkov's RECORD gets the
    script's new sha256 (implementation review r2, U13): only then does a change
    below test the check of site-packages, not the check of the script.
    """
    (check,) = check_tools(names=["checkov"])
    assert check.launch is not None, check.finding
    # The script, not the interpreter: bin/python resolves into the base Python.
    source = Path(os.path.realpath(check.launch.path)).parent.parent
    copy = tmp_path / "checkov-copy"
    shutil.copytree(source, copy, symlinks=True)
    script = copy / "bin" / "checkov"
    lines = script.read_bytes().split(b"\n", 1)
    script.write_bytes(b"#!" + str(copy / "bin" / "python").encode() + b"\n" + lines[1])
    (record,) = (copy / "lib").glob("python3.14/site-packages/checkov-*.dist-info/RECORD")
    data = script.read_bytes()
    rows = record.read_text(encoding="utf-8").splitlines()
    fixed = [
        f"{row.split(',')[0]},{_record_hash(data)},{len(data)}"
        if row.split(",")[0].endswith("bin/checkov")
        else row
        for row in rows
    ]
    record.write_text("\n".join(fixed) + "\n", encoding="utf-8")
    return copy


def _checkov_status(monkeypatch: pytest.MonkeyPatch, scripts: Path) -> doctor.ToolCheck:
    monkeypatch.setenv("PATH", os.pathsep.join([str(scripts), os.environ.get("PATH", "")]))
    doctor.clear_cache()
    (check,) = check_tools(names=["checkov"])
    return check


@pytest.mark.skipif(sys.platform == "win32", reason="copies a POSIX environment with symlinks")
def test_the_real_environment_copy_verifies_and_one_change_blocks_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy = _copy_environment(tmp_path)
    check = _checkov_status(monkeypatch, copy / "bin")
    assert check.status == "ok", check.finding  # the copy itself is a valid environment
    assert check.launch is not None
    assert check.launch.executable == copy / "bin" / "python"

    site = next((copy / "lib").glob("python3.14/site-packages"))
    target = site / "asteval" / "asteval.py"
    original = target.read_bytes()
    target.write_bytes(original + b"# one more line\n")
    check = _checkov_status(monkeypatch, copy / "bin")
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert check.finding.code == "TOOL-ENV-001"
    assert "asteval/asteval.py" in check.finding.message
    target.write_bytes(original)

    (site / "evil.pth").write_text("import os\n", encoding="utf-8")
    check = _checkov_status(monkeypatch, copy / "bin")
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert "evil.pth" in check.finding.message


@pytest.mark.skipif(sys.platform == "win32", reason="a POSIX shebang script")
def test_a_checkov_outside_the_environment_is_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (real,) = check_tools(names=["checkov"])
    assert real.launch is not None
    impostor = tmp_path / "bin" / "checkov"
    impostor.parent.mkdir()
    impostor.write_text(f"#!{real.launch.executable}\nprint('3.4.3')\n", encoding="utf-8")
    impostor.chmod(0o755)
    check = _checkov_status(monkeypatch, impostor.parent)
    assert check.status == "wrong_environment"
    assert check.finding is not None
    assert check.finding.code == "TOOL-ENV-001"


def test_doctor_finds_every_tool_as_pinned() -> None:
    problems = [
        (c.name, c.status, c.finding.message if c.finding else "")
        for c in check_tools()
        if c.status != "ok"
    ]
    assert problems == []


@pytest.mark.parametrize("name", PROBED)
def test_probe_reads_the_real_version(name: ToolName) -> None:
    # A matching checksum skips the probe, so run it here (on Windows checkov goes
    # through the interpreter from its script, F45).
    (check,) = check_tools(names=[name])
    assert check.launch is not None, check.finding
    version, failure = doctor._probe(PROBES[name], check.launch)
    assert failure is None, failure
    locked = load_lock().tools[name].version
    assert version == SELF_REPORTED.get((name, locked), locked)


def _home_with_a_plugin(root: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A HOME whose ~/.tflint.hcl enables a fake plugin; returns the marker it creates."""
    home, marker = root / "home", root / "plugin-started"
    plugins = home / ".tflint.d" / "plugins"
    plugins.mkdir(parents=True)
    plugin = plugins / "tflint-ruleset-evil"
    plugin.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
    plugin.chmod(plugin.stat().st_mode | stat.S_IXUSR)
    (home / ".tflint.hcl").write_text(
        f'config {{\n  plugin_dir = "{plugins}"\n}}\n\nplugin "evil" {{\n  enabled = true\n}}\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("TFLINT_PLUGIN_DIR", raising=False)
    return marker


@pytest.mark.skipif(sys.platform == "win32", reason="the fake plugin is a shell script")
def test_tflint_without_isolation_starts_the_home_plugin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The control for the test below: without it, a scenario that never starts the
    # plugin would pass as isolation (implementation review r1, finding 1).
    marker = _home_with_a_plugin(tmp_path, monkeypatch)
    path = resolve_executable("tflint")
    assert path is not None
    work = tmp_path / "work"
    work.mkdir()
    run_tool(path, ["--version"], cwd=work, timeout=15.0)
    assert marker.exists(), "the scenario is empty: tflint never started the home plugin"


@pytest.mark.skipif(sys.platform == "win32", reason="the fake plugin is a shell script")
def test_tflint_probe_never_starts_plugins_from_the_home_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # plan review r2: an empty TFLINT_PLUGIN_DIR counts as unset, and ~/.tflint.hcl's
    # plugin_dir would then start plugins; the probe must use an explicit empty config.
    marker = _home_with_a_plugin(tmp_path, monkeypatch)
    path = resolve_executable("tflint")
    assert path is not None
    version, failure = doctor._probe(PROBES["tflint"], Launch(path, path))
    assert failure is None, failure
    assert version == load_lock().tools["tflint"].version
    assert not marker.exists()


# --- backend.tf and encryption.tf without credentials (plan Z1.5.3c, T7-T10, D8) ---------

_STATE = StateBackend(
    "acme-shop-project-state-012345678901-eu-central-1-an",
    "shop/dev/files.tfstate",
    "acme-shop-dev-state",
    "012345678901",
    "eu-central-1",
    "123456789012",
)
_BACKEND_ONLY, _BOTH = ("backend.tf",), ("backend.tf", "encryption.tf")
_INVENTED = {"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": "x" * 40}


def _stage(
    tmp_path: Path,
    names: tuple[str, ...],
    edit: tuple[str, str, str] = ("", "", ""),
    place: StateBackend = _STATE,
) -> Path:
    """A new directory with only the files infra rendered, ``edit`` applied to one of them."""
    directory = tmp_path / "stage"
    directory.mkdir()
    for name, text in state_files(place, load_templates()).items():
        if name in names:
            if name == edit[0]:
                assert edit[1] in text, "the change does not apply"
                text = text.replace(edit[1], edit[2], 1)
            (directory / name).write_text(text, encoding="utf-8", newline="\n")
    return directory


# encryption.tf stops init before the backend, so the backend also runs alone (research F5).
@pytest.mark.parametrize("names", [_BACKEND_ONLY, _BOTH])
def test_the_state_files_stop_at_the_credentials_only(
    tmp_path: Path, names: tuple[str, ...]
) -> None:
    code, output = init(_stage(tmp_path, names), tmp_path / "home")
    assert code == 1 and without_credentials(output, backend=names == _BACKEND_ONLY), output


@pytest.mark.parametrize("names", [_BACKEND_ONLY, _BOTH])
def test_a_credential_that_gets_in_fails_the_check(tmp_path: Path, names: tuple[str, ...]) -> None:
    # The proof that the check stops (T9): invented keys reach only 127.0.0.1:1.
    code, output = init(_stage(tmp_path, names), tmp_path / "home", _INVENTED)
    assert code == 1 and not without_credentials(output, backend=names == _BACKEND_ONLY), output


def test_the_shell_and_the_home_directory_do_not_reach_tofu(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # T10: the home of the tests is a temporary one, never the real one.
    parent = tmp_path / "parent"
    (parent / ".aws").mkdir(parents=True)
    keys = "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = x\n"
    (parent / ".aws" / "credentials").write_text(keys, encoding="utf-8")
    for name, value in {**_INVENTED, "AWS_PROFILE": "default"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("HOME", str(parent))
    monkeypatch.setenv("USERPROFILE", str(parent))
    home = tmp_path / "home"
    code, output = init(_stage(tmp_path, _BACKEND_ONLY), home)
    assert code == 1 and without_credentials(output), output
    assert home != parent and not (home / ".aws").exists()


# T8: one of each kind of mistake of P5; each case names the error it must give.
_BROKEN = [
    ("backend.tf", "use_lockfile ", "use_lock_file", '"use_lock_file" is not expected'),
    ("backend.tf", "    bucket  ", "    # bucket", "Invalid bucket value"),
    ("backend.tf", "    key  ", "    # key", '"key" attribute value must not be empty'),
    ("backend.tf", '"eu-central-1"', '"eu-centrl-1"', "Invalid region value"),
    ("backend.tf", '"shop/', '"/shop/', 'must not start or end with "/"'),
    ("backend.tf", "= true", '= "maybe"', '"use_lockfile": a bool is required'),
    ("backend.tf", '["123456789012"]', '"123456789012"', '"allowed_account_ids": set of'),
    ("encryption.tf", "      key_spec  ", "      # key_spec", '"key_spec" is required'),
    ("encryption.tf", "AES_256", "AES_257", "invalid key_spec AES_257"),
    ("encryption.tf", "      region  ", "      # region", 'the "region" attribute'),
    ("encryption.tf", "_alias ", "_aliaz ", '"encrypted_metadata_aliaz" is not expected'),
    ("encryption.tf", '"aws_kms" "state', '"aws_kmz" "state', "undeclared key provider"),
    ("encryption.tf", "aws_kms.state_environment", "aws_kms.other", '"aws_kms" "other" block'),
    ("encryption.tf", "enforced", "enforcd", '"enforcd" is not expected'),
]


@pytest.mark.parametrize(("name", "old", "new", "error"), _BROKEN)
def test_a_broken_file_stops_before_the_credentials(
    tmp_path: Path, name: str, old: str, new: str, error: str
) -> None:
    names = _BOTH if name == "encryption.tf" else _BACKEND_ONLY
    stage = _stage(tmp_path, names, (name, old, new))
    code, output = init(stage, tmp_path / "home", broken=(name, old, new))
    # Positive: an error outside the allowed list, the one of this case (plan, A1).
    assert code == 1 and any(error in found for found in unexpected_errors(output)), output


def test_every_broken_file_of_the_helper_is_a_case_here() -> None:
    assert {case[:3] for case in _BROKEN} == BROKEN


# T9 of plan Z1.5.3b: the files of the state of the stage bootstrap, encrypted by the key of
# the project, stop at the credentials only, and a broken one at its error of the schema
# (W7: the cases of BROKEN without a label).
_PROJECT = {"encryption.tf": "project"}
_WITHOUT_LABEL = [case for case in _BROKEN if case[2] in {"      # key_spec", "AES_257", "enforcd"}]


def test_the_state_files_of_the_bootstrap_stop_at_the_credentials_only(tmp_path: Path) -> None:
    stage = _stage(tmp_path, _BOTH, place=BOOTSTRAP)
    code, output = init(stage, tmp_path / "home", variants=_PROJECT)
    assert code == 1 and without_credentials(output, backend=False), output


@pytest.mark.parametrize(("name", "old", "new", "error"), _WITHOUT_LABEL)
def test_a_broken_file_of_the_bootstrap_stops_before_the_credentials(
    tmp_path: Path, name: str, old: str, new: str, error: str
) -> None:
    assert len(_WITHOUT_LABEL) == 3
    stage = _stage(tmp_path, _BOTH, (name, old, new), BOOTSTRAP)
    code, output = init(stage, tmp_path / "home", broken=(name, old, new), variants=_PROJECT)
    assert code == 1 and any(error in found for found in unexpected_errors(output)), output


# --- the stage with buckets under tofu validate (plan Z1.5.3a, part d, T10-T13, T16) ---------

_STUB = Path(__file__).resolve().parents[1] / "fixtures" / "modules" / "aws" / "s3-bucket"


@pytest.fixture(scope="session")
def mirror(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The provider, fetched once, signed and pinned, before any init (D11, C9)."""
    root = tmp_path_factory.mktemp("provider")
    provider_mirror(root / "mirror", root / "home")
    return root / "mirror"


def _written(directory: Path, found: dict[str, str], *names: str) -> Path:
    """``names`` of ``found``, every file when none, written into the new ``directory``."""
    directory.mkdir()
    for name in names or tuple(found):
        (directory / name).write_text(found[name], encoding="utf-8", newline="\n")
    return directory


def _no_provider(found: dict[str, str]) -> tuple[str, ...]:
    return tuple(
        name for name in found if name not in {"providers.tf", "versions.tf", PROVIDER_LOCK_FILE}
    )


def _with_outputs(found: dict[str, str], *words: str) -> dict[str, str]:
    """Both outputs of the contract of each module ``words`` as outputs of the stage."""
    found["outputs.tf"] += "".join(
        f'\noutput "{word}_{name}" {{\n  value = module.{word}.{name}\n}}\n'
        for word in words
        for name in ("bucket_name", "bucket_arn")
    )
    return found


@pytest.mark.parametrize("real", [False, True], ids=["stub", "real-module"])
def test_the_stage_with_buckets_is_valid_with_its_module(
    tmp_path: Path, mirror: Path, real: bool
) -> None:
    # T10 with the stub module; T11 with the real one when INFRA_MODULES_PATH is set.
    modules = os.environ.get("INFRA_MODULES_PATH", "")
    if real and not modules:
        pytest.skip("the stage was not checked with aws/s3-bucket: set INFRA_MODULES_PATH")
    module = Path(modules) / "aws" / "s3-bucket" if real else _STUB
    found = _with_outputs(example_files(), "assets", "logs-archive")
    assert found["versions.tf"] == synthetic_versions()  # the mirror has the provider of the stage
    runs = validate(_written(tmp_path / "stage", found), module, tmp_path / "home", mirror)
    assert valid(runs), runs


def test_the_stage_bootstrap_is_valid_in_the_variant_of_the_project(
    tmp_path: Path, mirror: Path
) -> None:
    # T7 of plan Z1.5.3b: the files of the state with the key of the project, the provider,
    # its lock and the variables, without modules; validate reads neither file of the state.
    found = example_files() | state_files(BOOTSTRAP, load_templates())
    names = ("backend.tf", "encryption.tf", "providers.tf", "versions.tf", PROVIDER_LOCK_FILE)
    stage_dir = _written(tmp_path / "stage", found, *names, "variables.tf", INPUTS_FILE)
    runs = validate(stage_dir, _STUB, tmp_path / "home", mirror, variants=_PROJECT)
    assert valid(runs), runs


def test_validate_checks_the_inputs_against_the_module(tmp_path: Path) -> None:
    # T12: without one input in the module, validate fails, so it checks the contract.
    module = tmp_path / "module"
    module.mkdir()
    lines = (_STUB / "main.tf").read_text(encoding="utf-8").splitlines(keepends=True)
    (module / "main.tf").write_text("".join(x for x in lines if '"versioning"' not in x), "utf-8")
    found = example_files()
    stage_dir = _written(tmp_path / "stage", found, *_no_provider(found))
    runs = validate_without_provider(stage_dir, module, tmp_path / "home")
    assert [run[:2] for run in runs] == [("fmt", 0), ("init", 0), ("validate", 1)], runs
    assert 'An argument named "versioning" is not expected here.' in runs[-1][2], runs


def test_every_word_of_hcl_names_a_module_its_variable_and_its_output(tmp_path: Path) -> None:
    # T13: the identifiers of T5 of plan Z1.5.2a, as labels and in module.<id>.<output>.
    found = _with_outputs(files(stage(*(bucket(word) for word in WORDS))), *WORDS)
    stage_dir = _written(tmp_path / "stage", found, *_no_provider(found))
    assert valid(validate_without_provider(stage_dir, _STUB, tmp_path / "home"))


def test_a_value_of_the_file_of_inputs_is_a_literal_for_tofu(tmp_path: Path) -> None:
    # T16 (ADR-045, assumptions): the value of T5 comes back as the shown form of the same
    # text, no file read and no template run (C20).
    case = stage(bucket("assets"))
    mapping = case.mapping()
    inputs = {"component_assets": {**mapping.inputs["component_assets"], "base_name": HOSTILE}}
    found = render(dataclasses.replace(mapping, inputs=inputs), case)
    directory = _written(tmp_path / "stage", found, "variables.tf", "inputs.auto.tfvars.json")
    code, output = console(directory, tmp_path / "home", "var.component_assets.base_name")
    assert code == 0 and output.strip() == '"' + HOSTILE.replace('"', '\\"') + '"', output


# --- the lock of the render under init -lockfile=readonly (plan Z1.5.7, T7, T8) -----------


_SUMS = PROVIDER_LOCKS[AWS_PROVIDER].hashes


def _locked(path: Path, sums: list[str], monkeypatch: pytest.MonkeyPatch) -> Path:
    """The stage of T10 in ``path``, its lock with ``sums`` written as infra writes a lock."""
    found = example_files()
    lock = ProviderLock(AWS_PROVIDER_VERSION, tuple(sorted(sums)))
    monkeypatch.setattr(providers, "PROVIDER_LOCKS", {AWS_PROVIDER: lock})
    found[PROVIDER_LOCK_FILE] = providers.lock_file(AWS_PROVIDER)
    return _written(path, found)


def test_a_lock_without_the_sum_of_the_package_warns_and_is_not_valid(
    tmp_path: Path, mirror: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # T7 (W3, C2): no h1: at all; the zh: of the archive admits it, so init gives 0 and the
    # warning, which a plain init would answer by writing the file (research F12-F14).
    stage = _locked(tmp_path / "stage", [s for s in _SUMS if s[:3] != "h1:"], monkeypatch)
    runs = validate(stage, _STUB, tmp_path / "home", mirror)
    assert runs[1][:2] == ("init", 0), runs
    assert "Provider lock file not updated" in runs[1][2], runs
    assert not valid(runs)


def test_a_lock_with_other_sums_of_the_package_stops_init(
    tmp_path: Path, mirror: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # T8 (W3): every h1: and the zh: of the archive of the mirror changed by one character.
    (archive,) = mirror.rglob("*.zip")
    pinned = "zh:" + hashlib.sha256(archive.read_bytes()).hexdigest()
    assert pinned in _SUMS
    changed = {s: s[:-2] + ("0" if s[-2] != "0" else "1") + s[-1] for s in _SUMS}
    sums = [changed[s] if s[:3] == "h1:" or s == pinned else s for s in _SUMS]
    stage = _locked(tmp_path / "stage", sums, monkeypatch)
    runs = validate(stage, _STUB, tmp_path / "home", mirror)
    shown = " ".join(runs[-1][2].split())
    assert [run[:2] for run in runs] == [("fmt", 0), ("init", 1)], runs
    assert "doesn't match any of the checksums previously recorded" in shown, runs


@pytest.mark.parametrize("real", [False, True], ids=["stub", "real-module"])
def test_the_render_of_a_stage_with_buckets_is_valid_for_tofu(
    tmp_path: Path, mirror: Path, real: bool
) -> None:
    # T10 of plan Z1.5.9a, the show: from the repository through render_stage to tofu
    # validate. Every file of the result but the lock of names, which tofu does not read (W1),
    # so also the lock of providers: init -lockfile=readonly gives no warning (S-4).
    modules = os.environ.get("INFRA_MODULES_PATH", "")
    if real and not modules:
        pytest.skip("the render was not checked with aws/s3-bucket: set INFRA_MODULES_PATH")
    module = Path(modules) / "aws" / "s3-bucket" if real else _STUB
    rendered = run(copied(tmp_path))
    stage_dir = tmp_path / "generated"
    stage_dir.mkdir()
    for name, data in rendered.files.items():
        if name != "names.lock.yaml":
            (stage_dir / name).write_bytes(data)
    runs = validate(stage_dir, module, tmp_path / "home", mirror)
    assert valid(runs), runs
