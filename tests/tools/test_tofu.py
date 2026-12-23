"""``run_tofu``: the closed list of commands, the environment and the working directory, with a
stand-in for ``tofu`` (``fake_tofu.py``)."""

import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from fs_links import junction, symlink
from infra.adapters.tools import tofu
from infra.adapters.tools.doctor import Launch
from infra.adapters.tools.runner import BASE_ENV, run_tool
from infra.adapters.tools.tofu import COMMANDS, Command, TofuWork, run_tofu, tofu_work
from infra.cli.exit_codes import exit_code_for
from infra.domain.results import Blocked, Failed, Finding, LeftBehind
from infra.domain.tofu import CLI_CONFIG
from infra.ports.aws_identity import ToolEnv

PYTHON = Path(sys.executable)
FAKE = Path(__file__).with_name("fake_tofu.py")
FILES = {"main.tf": b"# one\n", "versions.tf": b"# two\n"}
FMT = ("fmt", "-check", "-no-color")
INIT = ("init", "-backend=false", "-input=false", "-lockfile=readonly", "-no-color")
VALIDATE = ("validate", "-json", "-no-color", "-no-tests")
FULL_INIT = ("init", "-input=false", "-lockfile=readonly", "-no-color")
PULL = ("state", "pull", "-no-color")
ENV = ToolEnv(("PATH", "HOME", "SYSTEMROOT"), {"AWS_PROFILE": "infra", "SCW_PROFILE": "infra"})


class Tofu:
    """The stand-in in place of the checked binary, and what it saw."""

    def __init__(self, root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.plan = root / "plan.json"
        self.answer()
        launch = Launch(PYTHON, PYTHON, ("-I", str(FAKE), str(self.plan)))
        monkeypatch.setattr(tofu, "require_tool", lambda name: launch)

    def answer(self, **answers: dict[str, Any]) -> None:
        self.plan.write_text(json.dumps(answers), encoding="utf-8")

    @property
    def runs(self) -> list[dict[str, Any]]:
        log = self.plan.with_name("plan.json.log")
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Tofu:
    temporary = tmp_path / "temporary"
    temporary.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temporary))
    return Tofu(tmp_path, monkeypatch)


def _run(args: Any, env: ToolEnv | None = None) -> Any:
    with tofu_work(FILES) as work:
        return run_tofu(args, work=work, timeout=30.0, env=env)


def _code(stopped: pytest.ExceptionInfo[Blocked]) -> str:
    assert exit_code_for(stopped.value.findings) == 2
    return stopped.value.findings[0].code


# --- the list ---------------------------------------------------------------------------------

REFUSED: list[Any] = [
    *(("apply",), ("apply", "-auto-approve"), ("destroy",), ("import", "a.b", "c"), ("plan",)),
    *(("state", "push"), ("state", "rm", "a.b"), ("state", "mv", "a", "b"), ("state",)),
    *(("force-unlock", "1"), ("show", "-json"), ("providers",), ("version",), ("workspace",)),
    *((), ("",), "fmt", ("-chdir=x", *FMT), ("-no-color", "fmt", "-check"), ("FMT", "-check")),
    *(("fmt",), ("fmt", "--check"), ("fmt", "-check=true"), ("fmt", "-check", "-check")),
    *((*FMT, extra) for extra in ("-write=true", "-recursive", "-diff", "-list=false")),
    *((*FMT, extra) for extra in (".", "main.tf", "-", "")),
    *((*INIT, extra) for extra in ("-upgrade", "-plugin-dir=x", "-cloud=false", "-get=false")),
    *((*INIT, extra) for extra in ("-backend-config=x", "-from-module=x", "-var-file=x")),
    *((*INIT, extra) for extra in ("-var=a=b", "-test-directory=x", "-reconfigure", ".")),
    *((*INIT, extra) for extra in ("-migrate-state", "-force-copy", "-backend=0")),
    *(tuple(a for a in INIT if a != flag) for flag in ("-lockfile=readonly", "-input=false")),
    tuple("-backend=0" if a == "-backend=false" else a for a in INIT),
    *(("validate",), ("init",), ("init", "-input=false")),
    *((*VALIDATE, extra) for extra in ("-var=a=b", "-var-file=x", "-test-directory=x", ".")),
    *((*PULL, extra) for extra in ("-state=x", "x")),
]


@pytest.mark.parametrize("args", REFUSED, ids=str)
@pytest.mark.parametrize("env", [None, ENV], ids=["no-account", "account"])
def test_a_command_outside_the_list_starts_nothing(
    fake: Tofu, monkeypatch: pytest.MonkeyPatch, args: Any, env: ToolEnv | None
) -> None:
    monkeypatch.setattr(tofu, "require_tool", lambda name: pytest.fail("tofu was looked for"))
    with pytest.raises(Blocked) as stopped:
        _run(args, env)
    assert _code(stopped) == "TOFU-COMMAND-001" and fake.runs == []


@pytest.mark.parametrize(
    ("args", "env"),
    [
        *((args, None) for args in (FMT, FMT[:2], INIT, INIT[:4], ("init", *INIT[:0:-1]))),
        *((args, None) for args in (VALIDATE, VALIDATE[:2])),
        *((args, ENV) for args in (FULL_INIT, FULL_INIT[:3], PULL, PULL[:2])),
    ],
)
def test_every_row_of_the_list_runs(fake: Tofu, args: tuple[str, ...], env: ToolEnv | None) -> None:
    fake.answer(**{args[0]: {"code": 3, "stdout": "out", "stderr": "err"}})
    run = _run(args, env)
    assert (run.returncode, run.stdout, run.stderr) == (3, b"out", b"err")
    assert [(seen["args"], seen["files"]) for seen in fake.runs] == [(list(args), sorted(FILES))]


def test_a_row_needs_its_own_limit_of_output(fake: Tofu) -> None:
    with pytest.raises(TypeError):
        Command(("x",), frozenset())  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="limit"):
        Command(("x",), frozenset(), 0)
    limits = {row.words: row.stdout_limit for row in COMMANDS}
    assert limits[("validate",)] == 2**20 and limits[("state", "pull")] == 64 * 2**20
    fake.answer(fmt={"stdout": "x" * (2**20 + 1)})
    with pytest.raises(Failed) as stopped:
        _run(FMT)
    assert stopped.value.findings[0].code == "TOOL-OUTPUT-001"


def test_the_documentation_has_the_same_list() -> None:
    text = (Path(__file__).resolve().parents[2] / "docs" / "codes.md").read_text(encoding="utf-8")
    table = text.partition("| Command | Required | Allowed | Cloud |\n")[2].partition("\n\n")[0]
    rows = [
        tuple(cell.strip() for cell in line.strip("|").split("|"))
        for line in table.splitlines()[1:]
    ]
    listed = [
        (
            f"`{' '.join(row.words)}`",
            *(", ".join(f"`{f}`" for f in sorted(flags)) for flags in (row.required, row.optional)),
            "yes" if row.cloud else "no",
        )
        for row in COMMANDS
    ]
    assert sorted(rows) == sorted(listed) and len(rows) == 5


# --- the environment --------------------------------------------------------------------------


@pytest.mark.parametrize("args", [FULL_INIT, PULL])
def test_a_command_of_the_cloud_needs_the_guard(fake: Tofu, args: tuple[str, ...]) -> None:
    with pytest.raises(Blocked) as stopped:
        _run(args)
    assert _code(stopped) == "TOFU-COMMAND-002" and fake.runs == []


@pytest.mark.parametrize("args", [FMT, INIT, VALIDATE])
def test_a_command_without_an_account_takes_no_credentials(
    fake: Tofu, args: tuple[str, ...]
) -> None:
    with pytest.raises(ValueError, match="takes no environment"):
        _run(args, ENV)
    assert fake.runs == []


@pytest.mark.parametrize(
    "name",
    [
        *("TF_ENCRYPTION", "TF_CLI_CONFIG_FILE", "tf_plugin_cache_dir", "TERRAFORM_CONFIG"),
        *("OPENTOFU_ENFORCE_GPG_VALIDATION", "TOFU_X"),
    ],
)
def test_the_guard_never_sets_a_variable_of_tofu(fake: Tofu, name: str) -> None:
    with pytest.raises(ValueError, match="variables of tofu") as stopped:
        _run(PULL, ToolEnv(ENV.base_env, {**ENV.set_env, name: "s3cr3t"}))
    assert fake.runs == [] and "s3cr3t" not in str(stopped.value)


def test_a_command_of_the_cloud_gets_the_environment_of_the_guard(
    fake: Tofu, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        return run_tool(*args, **kwargs)

    monkeypatch.setattr(tofu, "run_tool", spy)
    _run(PULL, ENV)
    assert seen["base_env"] == ENV.base_env and "inherit" not in seen
    assert seen["set_env"] == {
        **ENV.set_env,
        "TF_CLI_CONFIG_FILE": str(seen["cwd"].with_name("tofurc")),
        "OPENTOFU_ENFORCE_GPG_VALIDATION": "true",
    }


def test_the_shell_does_not_reach_a_command_without_an_account(
    fake: Tofu, monkeypatch: pytest.MonkeyPatch
) -> None:
    hostile = {
        "TF_CLI_CONFIG_FILE": "hostile",
        "TF_CLI_ARGS": "-upgrade",
        "TF_VAR_x": "hostile",
        "TF_PLUGIN_CACHE_DIR": "hostile",
        "TF_ENCRYPTION": "hostile",
        "OPENTOFU_ENFORCE_GPG_VALIDATION": "false",
        "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
        "AWS_PROFILE": "hostile",
        "SCW_SECRET_KEY": "hostile",
        "SCW_CONFIG_PATH": "hostile",
    }
    for name, value in hostile.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1000")
    _run(INIT)
    (seen,) = fake.runs
    assert seen["config"] == CLI_CONFIG
    prefixes = ("TF_", "TOFU_", "OPENTOFU_", "AWS_", "SCW_")
    ours = {k: v for k, v in seen["env"].items() if k.upper().startswith(prefixes)}
    config = Path(ours.pop("TF_CLI_CONFIG_FILE"))
    assert config.name == "tofurc" and config.parent.name == Path(seen["cwd"]).parent.name
    missing = str(config.with_name("missing"))
    assert ours == {
        "OPENTOFU_ENFORCE_GPG_VALIDATION": "true",
        "AWS_CONFIG_FILE": missing,
        "AWS_SHARED_CONFIG_FILE": missing,
        "AWS_SHARED_CREDENTIALS_FILE": missing,
        "AWS_EC2_METADATA_DISABLED": "true",
        "SCW_CONFIG_PATH": missing,
        **{"TF_IN_AUTOMATION": "1", "TF_INPUT": "0"},
    }
    # The files of the credentials of a registry (ADR-005) can be below this directory.
    assert "XDG_RUNTIME_DIR" in BASE_ENV and seen["env"]["XDG_RUNTIME_DIR"] == "/run/user/1000"


# --- the configuration of the command line ----------------------------------------------------


def _removed(work: TofuWork, other: Path) -> None:
    work.config.unlink()


def _directory(work: TofuWork, other: Path) -> None:
    work.config.unlink()
    work.config.mkdir()


def _link(work: TofuWork, other: Path) -> None:
    other.write_bytes(CLI_CONFIG.encode())
    work.config.unlink()
    symlink(work.config, other)


def _changed(work: TofuWork, other: Path) -> None:
    work.config.write_bytes(CLI_CONFIG.replace("\n", "\r\n").encode())


@pytest.mark.parametrize("change", [_removed, _directory, _link, _changed])
def test_a_changed_configuration_starts_nothing(fake: Tofu, tmp_path: Path, change: Any) -> None:
    with pytest.raises(Blocked) as stopped, tofu_work(FILES) as work:
        change(work, tmp_path / "other")
        run_tofu(FMT, work=work, timeout=30.0)
    assert _code(stopped) == "TOFU-CONFIG-001" and fake.runs == []


@pytest.mark.parametrize(
    ("stderr", "code"),
    [
        ("There are some problems with the CLI\nconfiguration:\n", "TOFU-CONFIG-001"),
        ("x" * (2**20 + 1), "TOFU-OUTPUT-002"),
    ],
    ids=["warning", "cut"],
)
def test_a_run_with_a_warning_about_the_configuration_does_not_count(
    fake: Tofu, stderr: str, code: str
) -> None:
    fake.answer(fmt={"stderr": stderr})
    with pytest.raises(Blocked) as stopped:
        _run(FMT)
    assert _code(stopped) == code


# --- the working directory --------------------------------------------------------------------


def left() -> list[Path]:
    return list(Path(tempfile.gettempdir()).glob("infra-tofu-*"))


def test_the_working_copy_has_the_bytes_and_goes_away(fake: Tofu) -> None:
    with tofu_work(FILES) as work:
        assert {p.name: p.read_bytes() for p in work.stage.iterdir()} == FILES
        assert work.config.parent == work.stage.parent and left() == [work.stage.parent]
        if os.name == "posix":
            assert stat.S_IMODE(work.stage.parent.stat().st_mode) == 0o700
            assert stat.S_IMODE((work.stage / "main.tf").stat().st_mode) == 0o600
    assert left() == [] and work.cleanup_findings == []
    with pytest.raises(KeyError), tofu_work(FILES):
        raise KeyError
    assert left() == []


@pytest.mark.parametrize("name", ["evil.tf", "../main.tf", "a/main.tf", "main.tf.json", ""])
def test_only_names_of_a_render_are_written(fake: Tofu, name: str) -> None:
    with pytest.raises(ValueError, match="files of a render"), tofu_work({name: b""}):
        pytest.fail("the block ran")
    assert left() == []


@pytest.mark.parametrize("kind", ["file", "symlink"])
def test_a_file_of_the_working_copy_is_never_written_over(tmp_path: Path, kind: str) -> None:
    kept, path = tmp_path / "kept", tmp_path / "main.tf"
    kept.write_bytes(b"kept")
    if kind == "symlink":
        symlink(path, kept)
    else:
        path = kept
    with pytest.raises(FileExistsError):
        tofu._write_new(path, b"new")
    assert kept.read_bytes() == b"kept"


@pytest.mark.parametrize("kind", ["symlink", "junction"])
def test_the_clean_up_does_not_follow_a_link(fake: Tofu, tmp_path: Path, kind: str) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "kept").write_bytes(b"kept")
    with tofu_work(FILES) as work:
        modules = work.stage / ".terraform" / "modules"
        modules.mkdir(parents=True)
        if kind == "symlink":
            symlink(modules / "x", target, directory=True)
        else:
            junction(modules / "x", target)
    assert left() == [] and (target / "kept").read_bytes() == b"kept"


_STOP = Finding(source="tofu", severity="error", code="TEST-STOP-001", message="m")


@pytest.mark.parametrize(
    ("stop", "raised"),
    [
        (None, None),
        (Failed(_STOP), Failed),
        (Blocked(_STOP.model_copy(update={"severity": "blocked"})), Blocked),
        (KeyboardInterrupt(), LeftBehind),
    ],
)
def test_a_failed_clean_up_is_a_warning_without_the_path(
    fake: Tofu,
    monkeypatch: pytest.MonkeyPatch,
    stop: BaseException | None,
    raised: Any,
) -> None:
    def refuse(path: Path) -> None:
        raise PermissionError

    def block() -> tuple[Finding, ...]:
        with tofu_work(FILES) as work:
            if stop is not None:
                raise stop
        return tuple(work.cleanup_findings)

    monkeypatch.setattr(tofu, "_REMOVE_PAUSE", 0.0)
    with monkeypatch.context() as patch:
        patch.setattr(shutil, "rmtree", refuse)
        if raised is None:
            found = block()
        else:
            with pytest.raises(raised) as stopped:
                block()
            found = stopped.value.findings
    warning = found[-1]
    assert len(found) == (2 if raised in (Failed, Blocked) else 1)
    assert (warning.code, warning.severity) == ("TOFU-CLEANUP-001", "warning")
    assert "infra-tofu-*" in warning.message and warning.location is None
